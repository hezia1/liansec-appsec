"""Celery task for SCA upgrade plan generation.

Phase 5 (PR-N-1): Graph-aware upgrade plan with lever identification,
impact chain computation, three-tier classification, and cache support.
Falls back to flat plan when no dependency edges exist.
"""

import fnmatch
import json
import logging
import re
import subprocess
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func

from backend.core.celery_app import celery_app
from backend.services.registry_client import fetch_versions_batch
from backend.core.database import SessionLocal
from backend.core.trace_context import new_trace_id, reset_trace_id, set_trace_id
from backend.db.models import (
    DependencyEdge,
    Project,
    ProjectSBOM,
    SBOMComponent,
    SCAVulnerability,
    ScanTask,
    SystemSetting,
)
from backend.services.dependency_relation import (
    DependencyRelation,
    build_relation_index,
    component_relation,
)
from backend.services.package_credential_resolver import (
    find_auth_for_url,
    redact_package_secret_payload,
    resolve_package_credentials,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Pure helper functions (testable without DB)
# ---------------------------------------------------------------------------


def _load_adjacency(edges) -> tuple[dict, dict]:
    """Build (parent_to_children, child_to_parents) from edge list.

    Skips edges where parent_id is None (root/direct-dep marker edges).
    Returns (p2c, c2p) where both are defaultdict(list).
    """
    p2c: dict = defaultdict(list)
    c2p: dict = defaultdict(list)
    for e in edges:
        if e.parent_id is not None:
            p2c[e.parent_id].append(e.child_id)
            c2p[e.child_id].append(e.parent_id)
    return p2c, c2p


def _find_levers(adj_c2p: dict, comp_id: int, direct_set: set) -> list:
    """Walk up adjacency map from vuln comp; collect all direct-dep ancestor levers.

    Uses visited set to prevent cycles (including diamond dependencies).
    Returns deduplicated list of component IDs that are direct deps and ancestors
    of comp_id.
    """
    levers: list = []
    seen_levers: set = set()

    def _walk_up(current_id: int, visited: set):
        for parent_id in adj_c2p.get(current_id, []):
            if parent_id in visited:
                continue
            visited.add(parent_id)
            if parent_id in direct_set:
                if parent_id not in seen_levers:
                    seen_levers.add(parent_id)
                    levers.append(parent_id)
            else:
                _walk_up(parent_id, visited)

    visited: set = {comp_id}
    _walk_up(comp_id, visited)
    return levers


def _compute_lever_impact(adj_c2p: dict, lever_id: int, comp_map: dict) -> list:
    """Reverse BFS: find all components that depend on lever.

    Path direction: root → lever (first element is the root ancestor,
    last element is lever).

    Returns list of ImpactChain dicts:
    {component, version, relationship, path}
    """
    result = []
    visited: set = {lever_id}
    # queue: (node_id, path_so_far)  — path goes root→lever direction
    lever_label = _comp_label(comp_map.get(lever_id))
    queue = [(lever_id, [lever_label])]

    while queue:
        node_id, path = queue.pop(0)
        for parent_id in adj_c2p.get(node_id, []):
            if parent_id in visited:
                continue
            visited.add(parent_id)
            parent_comp = comp_map.get(parent_id)
            parent_label = _comp_label(parent_comp)
            # Root→lever: prepend parent so path reads root→...→lever
            new_path = [parent_label] + path
            result.append({
                "component": parent_comp.name if parent_comp else f"id:{parent_id}",
                "version": parent_comp.version if parent_comp else "",
                "relationship": "direct" if parent_comp and getattr(parent_comp, "is_direct", False) else "transitive",
                "path": new_path,
            })
            queue.append((parent_id, new_path))

    return result


def _comp_label(comp) -> str:
    """Return 'name@version' label for a component."""
    if comp is None:
        return "unknown"
    name = getattr(comp, "name", "?")
    ver = getattr(comp, "version", "")
    return f"{name}@{ver}" if ver else name


def _registry_candidates_from_package_context(context) -> dict[str, list[dict]]:
    candidates: dict[str, list[dict]] = defaultdict(list)
    for registry in getattr(context, "registries", []) or []:
        ecosystem = getattr(registry, "ecosystem", None)
        registry_url = getattr(registry, "registry_url", None)
        if not ecosystem or not registry_url:
            continue
        candidates[ecosystem].append({
            "registry_url": registry_url,
            "scope": getattr(registry, "scope", None),
        })
    return dict(candidates)


def _registry_lookup_context_for_sbom(db, sbom_id: int):
    try:
        sbom = db.query(ProjectSBOM).filter_by(id=sbom_id).first()
        project = getattr(sbom, "project", None) if sbom else None
        project_id = getattr(sbom, "project_id", None) if sbom else None
        if project is None and project_id is not None:
            project = db.query(Project).filter_by(id=project_id).first()
        local_path = getattr(project, "local_path", None) if project else None
        if not local_path:
            return None, None, []

        context = resolve_package_credentials(Path(local_path))
        registry_url_candidates = _registry_candidates_from_package_context(context)

        def auth_resolver(ecosystem: str, url: str, scope: str | None = None):
            return find_auth_for_url(context, ecosystem, url, scope)

        return registry_url_candidates, auth_resolver, []
    except Exception as exc:
        logger.debug(
            "upgrade_plan: package credential discovery skipped for sbom %s: %s",
            sbom_id,
            exc,
        )
        return None, None, []


def _redact_registry_diagnostics(diagnostics):
    redacted = redact_package_secret_payload(diagnostics)

    def restore_secret_present(original, sanitized) -> None:
        if isinstance(original, dict) and isinstance(sanitized, dict):
            for key, value in original.items():
                if key == "secret_present" and isinstance(value, bool):
                    sanitized[key] = value
                elif key in sanitized:
                    restore_secret_present(value, sanitized[key])
        elif isinstance(original, list) and isinstance(sanitized, list):
            for original_item, sanitized_item in zip(original, sanitized):
                restore_secret_present(original_item, sanitized_item)

    restore_secret_present(diagnostics, redacted)
    return redacted


def _extract_json(ai_output: str) -> dict:
    """Extract JSON from AI output.

    Priority:
    1. Markdown code block (```json ... ``` or ``` ... ```)
    2. Bare JSON object (first { to last })

    Raises ValueError if neither strategy yields valid JSON.
    """
    # Strategy 1: markdown code block
    m = re.search(r'```(?:json)?\s*(\{[\s\S]*?\})\s*```', ai_output)
    if m:
        return json.loads(m.group(1))

    # Strategy 2: bare JSON
    start = ai_output.find("{")
    end = ai_output.rfind("}") + 1
    if start != -1 and end > start:
        return json.loads(ai_output[start:end])

    raise ValueError("No valid JSON found in AI output")


def _is_internal(purl: str | None, pattern_list: list,
                  source_url: str | None = None,
                  internal_source_urls: list | None = None) -> bool:
    """Return True if purl matches any glob pattern in pattern_list.

    Maven purls use '/' to separate groupId from artifactId, so a pattern like
    'pkg:maven/com.example.*' is also tried as 'pkg:maven/com.example/*' to
    handle the common convention of specifying group namespaces.

    Strategy 2: source URL prefix matching against known internal registries.
    """
    # Strategy 1: purl glob matching
    if purl and pattern_list:
        for p in pattern_list:
            p = p.strip()
            if not p:
                continue
            if fnmatch.fnmatch(purl, p):
                return True
            # Also try replacing trailing '.*' with '/*' for Maven-style group patterns
            if p.endswith(".*"):
                if fnmatch.fnmatch(purl, p[:-2] + "/*"):
                    return True

    # Strategy 2: source URL prefix matching
    if source_url and internal_source_urls:
        for prefix in internal_source_urls:
            if source_url.startswith(prefix):
                return True

    return False


def _compute_version_gap(current, target):
    """Compare semver versions. Returns 'patch'|'minor'|'major' or None."""
    if not current or not target:
        return None
    try:
        cur_parts = current.lstrip("v").split(".")
        tgt_parts = target.lstrip("v").split(".")
        cur_major = int(cur_parts[0]) if cur_parts else 0
        tgt_major = int(tgt_parts[0]) if tgt_parts else 0
        if tgt_major != cur_major:
            return "major"
        cur_minor = int(cur_parts[1]) if len(cur_parts) > 1 else 0
        tgt_minor = int(tgt_parts[1]) if len(tgt_parts) > 1 else 0
        if tgt_minor != cur_minor:
            return "minor"
        return "patch"
    except (ValueError, IndexError):
        return None


def _classify_tier(lever_id: int, vuln_comp_id: int, is_internal: bool) -> str:
    """Classify a lever into tier1_force / tier2_proper / tier3_internal.

    Rules:
    - tier3_internal: is_internal=True (takes precedence)
    - tier1_force: lever_id == vuln_comp_id (direct dep of vuln, can pin directly)
    - tier2_proper: everything else
    """
    if is_internal:
        return "tier3_internal"
    if lever_id == vuln_comp_id:
        return "tier1_force"
    return "tier2_proper"


def _merge_levers(lever_list: list) -> list:
    """Merge multiple lever entries sharing the same lever_id.

    - fixes_vulns: union across all entries
    - impact_chains: union (deduplicated by component name)
    - lever_target_version: if all entries agree → keep; else → None
    - confidence: take lowest (high > medium > low)
    """
    CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}
    merged: dict = {}  # lever_id → merged entry

    for entry in lever_list:
        lid = entry["lever_id"]
        if lid not in merged:
            merged[lid] = dict(entry)
            merged[lid]["_versions"] = {entry.get("lever_target_version")}
        else:
            existing = merged[lid]
            # Union fixes_vulns
            existing_cves = {v["cve_id"] for v in existing.get("fixes_vulns", [])}
            for fv in entry.get("fixes_vulns", []):
                if fv["cve_id"] not in existing_cves:
                    existing.setdefault("fixes_vulns", []).append(fv)
                    existing_cves.add(fv["cve_id"])
            # Union impact_chains
            existing_comps = {c["component"] for c in existing.get("impact_chains", [])}
            for chain in entry.get("impact_chains", []):
                if chain["component"] not in existing_comps:
                    existing.setdefault("impact_chains", []).append(chain)
                    existing_comps.add(chain["component"])
            # Track versions for conflict detection
            existing["_versions"].add(entry.get("lever_target_version"))
            # Lowest confidence wins
            cur_rank = CONFIDENCE_RANK.get(existing.get("confidence", "low"), 1)
            new_rank = CONFIDENCE_RANK.get(entry.get("confidence", "low"), 1)
            if new_rank < cur_rank:
                existing["confidence"] = entry.get("confidence", "low")

    result = []
    for entry in merged.values():
        versions = entry.pop("_versions", set())
        # Exclude None from conflict check — None means "AI didn't set one"
        real_versions = {v for v in versions if v is not None}
        if len(real_versions) > 1:
            # Conflicting versions → must be null
            entry["lever_target_version"] = None
        elif len(real_versions) == 1:
            entry["lever_target_version"] = real_versions.pop()
        else:
            # All were None
            entry["lever_target_version"] = None
        result.append(entry)

    return result


# ---------------------------------------------------------------------------
# Flat upgrade plan (fallback when no edges)
# ---------------------------------------------------------------------------


def _run_flat_upgrade_plan(db, task, sbom_id: int, vulns,
                           vuln_details: list, threshold: str):
    """Flat (non-graph) upgrade plan — reuses old logic, writes graph_mode=False."""
    # Call Claude CLI for upgrade recommendations
    prompt = (
        "You are an SCA security expert. Analyze these vulnerable dependencies "
        "and generate an upgrade plan. For each package, recommend:\n"
        "1. Target version (latest safe version)\n"
        "2. Breaking change risk (low/medium/high)\n"
        "3. Upgrade priority based on severity and introduction path depth\n\n"
        "Respond in JSON format: {\"recommendations\": [{\"package\": \"...\", "
        "\"current_version\": \"...\", \"target_version\": \"...\", "
        "\"breaking_risk\": \"low|medium|high\", \"priority\": \"P0|P1|P2|P3\", "
        "\"reason\": \"...\"}]}\n\n"
        f"Vulnerabilities:\n{json.dumps(vuln_details, indent=2)}"
    )

    from backend.core.config import get_claude_env, get_claude_model_args, get_setting
    max_turns = str(int(get_setting("sca_upgrade_plan_max_turns", "30")))
    upgrade_timeout = int(get_setting("sca_upgrade_plan_timeout", "1200"))
    try:
        result = subprocess.run(
            [
                "claude",
                "--print",
                "--max-turns",
                max_turns,
                *get_claude_model_args(),
                "-p",
                prompt,
            ],
            capture_output=True, text=True,
            timeout=upgrade_timeout,
            env=get_claude_env(),
        )
        ai_output = result.stdout.strip() if result.returncode == 0 else ""
    except (subprocess.TimeoutExpired, FileNotFoundError):
        ai_output = ""

    recommendations = []
    if ai_output:
        try:
            parsed = _extract_json(ai_output)
            recommendations = parsed.get("recommendations", [])
        except (ValueError, json.JSONDecodeError, TypeError):
            logger.warning("upgrade_plan: failed to parse flat AI response")

    # Fallback: build basic recommendations from vuln data if AI failed
    if not recommendations:
        for v in vuln_details:
            if v["fix_versions"]:
                recommendations.append({
                    "package": v["package"].split("@")[0],
                    "current_version": (
                        v["package"].split("@")[-1] if "@" in v["package"] else "?"
                    ),
                    "target_version": v["fix_versions"][0],
                    "breaking_risk": "unknown",
                    "priority": v.get("ai_priority", "P2"),
                    "reason": f"Fixes {v['cve_id']} ({v['severity']})",
                })

    # Deduplicate by package name
    seen_pkgs: set = set()
    deduped: list = []
    for rec in recommendations:
        pkg = rec.get("package", "")
        if pkg and pkg not in seen_pkgs:
            seen_pkgs.add(pkg)
            deduped.append(rec)

    now = datetime.now(timezone.utc)
    task.status = "completed"
    task.progress = 100
    task.summary = json.dumps({
        "schema_version": 1,
        "recommendations": deduped,
        "total_vulns": len(vulns),
        "sbom_id": sbom_id,
        "graph_mode": False,
        "cache_key": f"{sbom_id}:{threshold}",
        "ai_generated": bool(ai_output),
        "generation_timestamp": now.isoformat(),
    })
    task.completed_at = now.replace(tzinfo=None)
    if task.started_at:
        task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
    db.commit()

    logger.info(
        "upgrade_plan task %d completed (flat mode): %d recommendations for %d vulns",
        task.id, len(deduped), len(vulns),
    )


# ---------------------------------------------------------------------------
# Graph-mode upgrade plan
# ---------------------------------------------------------------------------


def _run_graph_upgrade_plan(db, task, sbom_id: int, vulns, threshold: str):
    """Graph-aware upgrade plan using lever identification and BFS."""
    # Build adjacency tables (bulk load — no N+1)
    edges = db.query(DependencyEdge).filter_by(sbom_id=sbom_id).all()
    _p2c, adj_c2p = _load_adjacency(edges)

    # Build component map and direct set
    components = db.query(SBOMComponent).filter_by(sbom_id=sbom_id).all()
    comp_map: dict = {c.id: c for c in components}
    relation_index = build_relation_index(edges)
    direct_set: set = {
        c.id for c in components
        if component_relation(c.id, relation_index) == DependencyRelation.DIRECT
    }

    task.progress = 30
    db.commit()

    # Get internal package patterns
    patterns_setting = db.query(SystemSetting).filter_by(key="internal_package_patterns").first()
    pattern_list = (
        patterns_setting.value.split(",")
        if patterns_setting and patterns_setting.value
        else []
    )

    # Build lever entries per vuln
    all_lever_entries: list = []
    for v in vulns:
        comp = comp_map.get(v.sbom_component_id)
        if not comp:
            continue

        fix_versions = []
        if v.fix_versions:
            try:
                fix_versions = json.loads(v.fix_versions)
            except (json.JSONDecodeError, TypeError):
                pass

        # Find levers for this vuln component
        lever_ids = _find_levers(adj_c2p, v.sbom_component_id, direct_set)

        # If vuln_comp itself is a direct dep, it's its own lever (tier1)
        if v.sbom_component_id in direct_set and v.sbom_component_id not in lever_ids:
            lever_ids = [v.sbom_component_id] + lever_ids

        if not lever_ids:
            # No direct ancestor → skip (orphan component)
            continue

        for lever_id in lever_ids:
            lever_comp = comp_map.get(lever_id)
            if not lever_comp:
                continue

            is_internal = (
                lever_comp.is_internal
                if lever_comp.is_internal is not None
                else _is_internal(lever_comp.purl, pattern_list)
            )
            impact_chains = _compute_lever_impact(adj_c2p, lever_id, comp_map)

            all_lever_entries.append({
                "lever_id": lever_id,
                "lever_package": lever_comp.name,
                "lever_current_version": lever_comp.version or "",
                "lever_target_version": fix_versions[0] if fix_versions else None,
                "confidence": "low",  # default; Claude will update
                "fixes_vulns": [{"cve_id": v.cve_id, "component": f"{comp.name}@{comp.version}"}],
                "impact_chains": impact_chains,
                "is_internal": is_internal,
                "fix_tier": _classify_tier(lever_id, v.sbom_component_id, is_internal),
                "reason": "",
                "requires_internal_action": is_internal,
            })

    # Merge levers (same lever can fix multiple vulns)
    merged_levers = _merge_levers(all_lever_entries)

    task.progress = 50
    db.commit()

    # Load private registry URLs from Settings
    private_reg_setting = db.query(SystemSetting).filter_by(key="private_registry_urls").first()
    private_registry_urls = None
    if private_reg_setting and private_reg_setting.value:
        try:
            private_registry_urls = json.loads(private_reg_setting.value)
        except (json.JSONDecodeError, TypeError):
            pass

    # Load internal source URLs from Settings
    internal_src_setting = db.query(SystemSetting).filter_by(key="internal_source_urls").first()
    internal_source_urls = None
    if internal_src_setting and internal_src_setting.value:
        try:
            internal_source_urls = json.loads(internal_src_setting.value)
        except (json.JSONDecodeError, TypeError):
            pass

    (
        registry_url_candidates,
        auth_resolver,
        registry_diagnostics,
    ) = _registry_lookup_context_for_sbom(db, sbom_id)

    # Collect purls from non-internal levers and batch fetch from registries
    lever_purls = []
    for lev in merged_levers:
        if not lev.get("requires_internal_action"):
            for comp in components:
                if comp.name == lev["lever_package"] and comp.purl:
                    lever_purls.append(comp.purl)
                    break

    version_map = {}
    if lever_purls:
        try:
            version_map = fetch_versions_batch(
                lever_purls,
                private_registry_urls,
                registry_url_candidates=registry_url_candidates,
                auth_resolver=auth_resolver,
                diagnostics=registry_diagnostics,
            )
        except Exception as e:
            logger.warning("Registry batch fetch failed (air-gapped?): %s", e)

    # Enrich each lever with grype_fix_version, latest_version, version_gap
    for lev in merged_levers:
        # grype_fix_version: query SCAVulnerability for first CVE's fix_versions
        grype_fix = None
        cve_list = lev.get("fixes_vulns", [])
        if cve_list:
            first_cve = cve_list[0].get("cve_id")
            if first_cve:
                vuln_row = db.query(SCAVulnerability).filter_by(
                    sbom_id=sbom_id, cve_id=first_cve
                ).first()
                if vuln_row and vuln_row.fix_versions:
                    try:
                        fv = json.loads(vuln_row.fix_versions)
                        if fv:
                            grype_fix = fv[0]
                    except (json.JSONDecodeError, TypeError):
                        pass
        lev["grype_fix_version"] = grype_fix

        # latest_version from registry
        latest = None
        for comp in components:
            if comp.name == lev["lever_package"] and comp.purl:
                vi = version_map.get(comp.purl)
                if vi:
                    latest = vi.latest
                break
        lev["latest_version"] = latest

        # version_gap: computed after AI response sets lever_target_version
        lev["version_gap"] = None

    # Build Claude prompt context
    internal_list = [p.strip() for p in pattern_list if p.strip()]
    lever_contexts = []
    for lev in merged_levers:
        context_parts = []
        if lev.get("grype_fix_version"):
            context_parts.append(f"Known fix version: {lev['grype_fix_version']} (from Grype advisory)")
        if lev.get("latest_version"):
            context_parts.append(f"Latest stable version: {lev['latest_version']} (from registry)")

        entry = {
            "lever_package": lev["lever_package"],
            "lever_current_version": lev["lever_current_version"],
            "is_internal": lev["is_internal"],
            "fixes_vulns": lev["fixes_vulns"],
            "introduction_paths": [
                " → ".join(c["path"]) for c in lev["impact_chains"][:3]
            ],
        }
        if context_parts:
            entry["registry_info"] = context_parts
        lever_contexts.append(entry)

    prompt = (
        "You are an SCA security expert. Analyze these vulnerable dependencies "
        "and their introduction paths.\n"
        "For each lever, recommend:\n"
        "1. target_version: the specific version that includes the fixed component. "
        "Set to null if:\n"
        "   - Multiple CVEs require different versions and no single version fixes all\n"
        "   - You are not confident (training data may not include recent releases)\n"
        "2. confidence: \"high\" only for well-known packages with certain version knowledge; "
        "\"medium\" if likely but recommend verification; "
        "\"low\" if uncertain or post-2025-08 release\n"
        "3. reason: explain the fix, flag compatibility risks, and note if "
        "target_version is null and why\n\n"
        f"Internal packages: {internal_list}  → mark as tier3_internal\n\n"
        "IMPORTANT: Respond with ONLY a JSON object, no markdown, no preamble:\n"
        "{\"levers\": [{\"lever_package\": \"...\", \"lever_target_version\": \"...or null\", "
        "\"confidence\": \"high|medium|low\", \"reason\": \"...\"}]}\n\n"
        f"Levers to analyze:\n{json.dumps(lever_contexts, indent=2)}"
    )

    from backend.core.config import get_claude_env, get_claude_model_args, get_setting
    max_turns = str(int(get_setting("sca_upgrade_plan_max_turns", "30")))
    upgrade_timeout = int(get_setting("sca_upgrade_plan_timeout", "1200"))
    ai_output = ""
    try:
        result = subprocess.run(
            [
                "claude",
                "--print",
                "--max-turns",
                max_turns,
                *get_claude_model_args(),
                "-p",
                prompt,
            ],
            capture_output=True, text=True,
            timeout=upgrade_timeout,
            env=get_claude_env(),
        )
        ai_output = result.stdout.strip() if result.returncode == 0 else ""
    except (subprocess.TimeoutExpired, FileNotFoundError):
        logger.warning("upgrade_plan: claude CLI unavailable or timed out")

    task.progress = 85
    db.commit()

    # Parse AI response and apply to merged_levers
    ai_generated = False
    if ai_output:
        try:
            parsed = _extract_json(ai_output)
            ai_recs = {r["lever_package"]: r for r in parsed.get("levers", [])}
            for lev in merged_levers:
                ai_rec = ai_recs.get(lev["lever_package"])
                if ai_rec:
                    # Only override if not already forced to null by version conflict
                    if lev.get("lever_target_version") is not None or ai_rec.get("lever_target_version"):
                        lev["lever_target_version"] = ai_rec.get("lever_target_version")
                    lev["confidence"] = ai_rec.get("confidence", "low")
                    lev["reason"] = ai_rec.get("reason", "")
            ai_generated = True
        except (ValueError, json.JSONDecodeError, TypeError) as exc:
            logger.warning(
                "upgrade_plan: failed to parse graph AI response (%s), "
                "falling back to flat plan",
                exc,
            )
            # Fallback to flat plan on parse failure
            _run_flat_upgrade_plan_from_levers(db, task, sbom_id, vulns, threshold)
            return

    # Compute version_gap now that AI has set lever_target_version
    for lev in merged_levers:
        if lev.get("lever_target_version"):
            lev["version_gap"] = _compute_version_gap(
                lev["lever_current_version"], lev["lever_target_version"])

    # Remove internal fields before serializing
    for lev in merged_levers:
        lev.pop("lever_id", None)

    now = datetime.now(timezone.utc)
    redacted_registry_diagnostics = _redact_registry_diagnostics(
        registry_diagnostics
    )
    task.status = "completed"
    task.progress = 100
    task.summary = json.dumps({
        "schema_version": 2,
        "levers": merged_levers,
        "total_vulns": len(vulns),
        "total_levers": len(merged_levers),
        "sbom_id": sbom_id,
        "graph_mode": True,
        "cache_key": f"{sbom_id}:{threshold}",
        "ai_generated": ai_generated,
        "generation_timestamp": now.isoformat(),
        "registry_diagnostics": redacted_registry_diagnostics,
    })
    task.completed_at = now.replace(tzinfo=None)
    if task.started_at:
        task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
    db.commit()

    logger.info(
        "upgrade_plan task %d completed (graph mode): %d levers for %d vulns",
        task.id, len(merged_levers), len(vulns),
    )


def _run_flat_upgrade_plan_from_levers(db, task, sbom_id: int, vulns, threshold: str):
    """Emergency flat fallback when graph AI parse fails — minimal output."""
    now = datetime.now(timezone.utc)
    task.status = "completed"
    task.progress = 100
    task.summary = json.dumps({
        "schema_version": 1,
        "recommendations": [],
        "total_vulns": len(vulns),
        "sbom_id": sbom_id,
        "graph_mode": False,
        "cache_key": f"{sbom_id}:{threshold}",
        "ai_generated": False,
        "generation_timestamp": now.isoformat(),
        "fallback_reason": "AI JSON parse failure",
    })
    task.completed_at = now.replace(tzinfo=None)
    if task.started_at:
        task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
    db.commit()


# ---------------------------------------------------------------------------
# Celery task entry point
# ---------------------------------------------------------------------------


@celery_app.task(bind=True, name="upgrade_plan", max_retries=0)
def upgrade_plan_task(
    self,
    task_id: int,
    project_id: int,
    sbom_id: int,
    trace_id: str | None = None,
):
    """Generate AI-powered upgrade recommendations for vulnerable SCA components."""
    _trace_token = set_trace_id(trace_id or new_trace_id())
    db = SessionLocal()
    try:
        task = db.query(ScanTask).filter_by(id=task_id).first()
        if not task:
            logger.error("Upgrade plan task %d not found", task_id)
            return

        task.status = "running"
        task.started_at = datetime.utcnow()
        task.progress = 5
        db.commit()

        # Determine fix threshold from SystemSetting (default P1)
        _PRIORITY_ORDER = ["P0", "P1", "P2", "P3"]
        threshold_setting = db.query(SystemSetting).filter_by(key="sca_fix_threshold").first()
        threshold = threshold_setting.value if threshold_setting else "P1"
        thr_idx = (
            _PRIORITY_ORDER.index(threshold) if threshold in _PRIORITY_ORDER else 1
        )
        fix_priorities = _PRIORITY_ORDER[:thr_idx + 1]

        # Query vulns — prefer ai_priority, fallback to severity
        vulns = (
            db.query(SCAVulnerability)
            .filter(
                SCAVulnerability.sbom_id == sbom_id,
                SCAVulnerability.ai_priority.in_(fix_priorities),
            )
            .order_by(SCAVulnerability.ai_priority)
            .limit(50)
            .all()
        )
        if not vulns:
            logger.info(
                "upgrade_plan task %d: no ai_priority data, "
                "falling back to CRITICAL/HIGH severity filter",
                task_id,
            )
            vulns = (
                db.query(SCAVulnerability)
                .filter(
                    SCAVulnerability.sbom_id == sbom_id,
                    SCAVulnerability.severity.in_(["CRITICAL", "HIGH"]),
                )
                .order_by(SCAVulnerability.severity.desc())
                .limit(50)
                .all()
            )

        if not vulns:
            now = datetime.now(timezone.utc)
            task.status = "completed"
            task.progress = 100
            task.summary = json.dumps({
                "schema_version": 1,
                "recommendations": [],
                "levers": [],
                "total_vulns": 0,
                "sbom_id": sbom_id,
                "graph_mode": False,
                "cache_key": f"{sbom_id}:{threshold}",
                "ai_generated": False,
                "generation_timestamp": now.isoformat(),
                "message": "No vulnerabilities found",
            })
            task.completed_at = now.replace(tzinfo=None)
            db.commit()
            return

        task.progress = 15
        db.commit()

        # [BLOCKER-1/2] Edge availability check → determines graph_mode
        edge_count = (
            db.query(func.count(DependencyEdge.id))
            .filter(DependencyEdge.sbom_id == sbom_id)
            .scalar()
        )
        graph_mode = edge_count > 0

        if not graph_mode:
            # Flat fallback: build vuln_details for the old prompt
            vuln_details = []
            for v in vulns:
                comp = v.component
                fix_versions = []
                if v.fix_versions:
                    try:
                        fix_versions = json.loads(v.fix_versions)
                    except (json.JSONDecodeError, TypeError):
                        pass
                vuln_details.append({
                    "cve_id": v.cve_id,
                    "severity": v.severity,
                    "package": f"{comp.name}@{comp.version}" if comp else "?",
                    "fix_versions": fix_versions,
                    "fix_state": v.fix_state,
                    "ai_priority": v.ai_priority,
                    "introduction_paths": [],
                })
            task.progress = 20
            db.commit()
            _run_flat_upgrade_plan(
                db, task, sbom_id, vulns, vuln_details, threshold
            )
            return

        # Graph mode
        _run_graph_upgrade_plan(db, task, sbom_id, vulns, threshold)

    except Exception as e:
        logger.error("Upgrade plan task %d failed: %s", task_id, e, exc_info=True)
        try:
            from backend.services import error_sink
            from backend.core.trace_context import get_trace_id
            error_sink.record_task_failure(
                task_id=(
                    getattr(self.request, "id", None)
                    if self is not None and hasattr(self, "request")
                    else None
                ),
                task_name="upgrade_plan",
                exc=e,
                task_args=None,
                trace_id=get_trace_id(),
                source="celery",
            )
        except Exception:
            logger.exception("Failed to record task failure to error_sink")
        try:
            task = db.query(ScanTask).filter_by(id=task_id).first()
            if task:
                task.status = "failed"
                task.error_message = str(e)[:500]
                task.completed_at = datetime.utcnow()
                if task.started_at:
                    task.duration_ms = int(
                        (task.completed_at - task.started_at).total_seconds() * 1000
                    )
                db.commit()
        except Exception:
            pass
    finally:
        db.close()
        reset_trace_id(_trace_token)
