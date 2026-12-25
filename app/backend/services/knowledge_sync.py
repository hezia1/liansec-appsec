"""Knowledge sync — PV↔markdown sync + business knowledge extraction.

P2: Syncs PV history to skill's known-issues/prior-findings.md.
P2: Extracts business knowledge via LLM + CRG graph.
"""

import json
import logging
import os
import re
from pathlib import Path
from typing import Optional

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


def sync_pv_to_findings(project_id: int, skill_dir: Path, db: Session) -> None:
    """Sync PV rows to skill's known-issues/prior-findings.md."""
    pvs = _get_pvs_for_project(project_id, db)
    if not pvs:
        return

    findings_dir = skill_dir / "known-issues"
    findings_dir.mkdir(parents=True, exist_ok=True)

    lines = ["# Prior Findings (auto-synced from PV table)\n"]
    lines.append(f"Total: {len(pvs)} vulnerabilities\n")

    for pv in pvs:
        status = getattr(pv, "status", "unknown")
        severity = getattr(pv, "severity", "unknown")
        title = getattr(pv, "title", "Untitled")
        cwe_ids = getattr(pv, "cwe_ids", []) or []
        file_path = getattr(pv, "file_path", "")
        line_number = getattr(pv, "line_number", "")

        cwe_str = ", ".join(cwe_ids) if cwe_ids else "N/A"
        lines.append(f"### PV-{pv.id}: {title}")
        lines.append(f"- Status: {status}")
        lines.append(f"- Severity: {severity}")
        lines.append(f"- CWE: {cwe_str}")
        lines.append(f"- File: {file_path}:{line_number}")
        lines.append("")

    (findings_dir / "prior-findings.md").write_text("\n".join(lines), encoding="utf-8")
    logger.info(f"Synced {len(pvs)} PVs to prior-findings.md for project {project_id}")


def generate_hotspots_md(
    graph_builder, project_id: int, skill_dir: Path, db: Session
) -> None:
    """Generate security-hotspots.md from graph hubs/bridges + PV history."""
    context_dir = skill_dir / "graph-context"
    context_dir.mkdir(parents=True, exist_ok=True)

    parts = ["# Security Hotspots (auto-generated from code graph + PV history)\n"]

    # Hub nodes with security_relevant flag
    hubs = graph_builder.query_hub_nodes()
    sec_hubs = [h for h in hubs if h.get("security_relevant")]
    if sec_hubs:
        parts.append("## Security-Sensitive Hub Functions\n")
        for h in sec_hubs[:20]:
            parts.append(f"- **{h.get('name', '?')}** — {h.get('caller_count', '?')} callers")

    # Bridge nodes
    bridges = graph_builder.query_bridge_nodes()
    if bridges:
        parts.append("\n## Bridge Functions (cross-community connectors)\n")
        for b in bridges[:10]:
            parts.append(f"- **{b.get('name', '?')}** — connects {b.get('communities', [])}")

    # PV history per file
    pvs = _get_pvs_for_project(project_id, db)
    if pvs:
        pv_by_file = {}
        for pv in pvs:
            fp = getattr(pv, "file_path", "unknown")
            pv_by_file.setdefault(fp, []).append(pv)

        parts.append("\n## Vulnerability History by File\n")
        for fp, pv_list in sorted(pv_by_file.items()):
            parts.append(f"### {fp} ({len(pv_list)} findings)")
            for pv in pv_list:
                parts.append(f"- PV-{pv.id}: {getattr(pv, 'title', '?')} [{getattr(pv, 'severity', '?')}] ({getattr(pv, 'status', '?')})")

    (context_dir / "security-hotspots.md").write_text("\n".join(parts), encoding="utf-8")
    logger.info(f"Generated security-hotspots.md for project {project_id}")


def generate_architecture_md(graph_builder, skill_dir: Path) -> None:
    """Generate architecture.md from CRG code structure."""
    context_dir = skill_dir / "graph-context"
    context_dir.mkdir(parents=True, exist_ok=True)

    communities = graph_builder.query_communities()
    flows = graph_builder.query_flows()

    parts = ["# Architecture (from code graph analysis)\n"]

    if communities:
        parts.append("## Code Modules\n")
        for c in communities:
            parts.append(f"- **{c.get('name', '?')}** ({c.get('node_count', '?')} nodes, path: {c.get('path', '?')})")

    if flows:
        parts.append("\n## Execution Flows\n")
        for f in flows[:30]:
            steps = " → ".join(f.get("steps", []))
            parts.append(f"- {f.get('name', '?')}: {steps}")

    (context_dir / "architecture.md").write_text("\n".join(parts), encoding="utf-8")


def generate_business_context_md(graph_builder, skill_dir: Path) -> None:
    """Generate business-domains.md and business-flows.md from LLM-extracted knowledge."""
    context_dir = skill_dir / "graph-context"
    context_dir.mkdir(parents=True, exist_ok=True)

    knowledge = load_business_knowledge(graph_builder)
    if not knowledge:
        return

    # business-domains.md
    domains = knowledge.get("business_domains", [])
    if domains:
        parts = ["# Business Domains (from LLM + code graph analysis)\n"]
        for d in domains:
            critical = "⚠️ SECURITY CRITICAL" if d.get("security_critical") else ""
            parts.append(f"## {d.get('name', '?')} {critical}")
            parts.append(f"- Description: {d.get('description', 'N/A')}")
            parts.append(f"- Trust Boundary: {d.get('trust_boundary', 'N/A')}")
            parts.append(f"- Modules: {', '.join(d.get('modules', []))}")
            parts.append("")
        (context_dir / "business-domains.md").write_text("\n".join(parts), encoding="utf-8")

    # business-flows.md
    flows = knowledge.get("business_flows", [])
    if flows:
        parts = ["# Business Flows (from LLM + code graph analysis)\n"]
        for f in flows:
            parts.append(f"## {f.get('name', '?')}")
            parts.append(f"- Data Sensitivity: {f.get('data_sensitivity', 'N/A')}")
            parts.append(f"- Entry Points: {', '.join(f.get('entry_points', []))}")
            parts.append(f"- Critical Steps:")
            for step in f.get("critical_steps", []):
                parts.append(f"  - {step}")
            parts.append("")
        (context_dir / "business-flows.md").write_text("\n".join(parts), encoding="utf-8")


def extract_business_knowledge(
    workspace_dir: str, graph_builder, db: Session = None
) -> dict:
    """LLM combines with CRG graph to extract business semantics."""
    communities = graph_builder.query_communities()
    flows = graph_builder.query_flows()
    hubs = graph_builder.query_hub_nodes()

    # Slim down data to avoid "Prompt is too long" for large projects.
    # Only keep essential fields for each entry.
    slim_communities = []
    for c in communities[:20]:
        slim_communities.append({
            "name": c.get("name", "?"),
            "node_count": c.get("node_count", 0),
            "path": c.get("path", "?"),
            "key_symbols": c.get("key_symbols", [])[:5],
        })

    slim_flows = []
    for f in flows[:15]:
        slim_flows.append({
            "name": f.get("name", "?"),
            "steps": f.get("steps", [])[:5],
            "entry_point": f.get("entry_point", ""),
        })

    slim_hubs = []
    for h in hubs[:10]:
        slim_hubs.append({
            "name": h.get("name", "?"),
            "kind": h.get("kind", ""),
            "caller_count": h.get("caller_count", 0),
        })

    prompt = f"""Based on code structure below, analyze business architecture:

## Code Modules (from AST)
{json.dumps(slim_communities, indent=2, ensure_ascii=False)}

## Entry Points (from execution flow analysis)
{json.dumps(slim_flows, indent=2, ensure_ascii=False)}

## Architecture Key Nodes
{json.dumps(slim_hubs, indent=2, ensure_ascii=False)}

IMPORTANT: Output ONLY valid JSON. No markdown fences, no comments, no trailing commas, no extra text before or after the JSON object.

Respond with exactly this structure:
{{
  "business_domains": [
    {{"name": "...", "description": "...", "modules": ["..."], "trust_boundary": "external|internal|database|queue", "security_critical": true}}
  ],
  "business_flows": [
    {{"name": "...", "entry_points": ["..."], "critical_steps": ["..."], "data_sensitivity": "PII|financial|public"}}
  ],
  "trust_boundaries": [
    {{"name": "...", "components": ["..."], "risk": "..."}}
  ]
}}"""

    try:
        from backend.tasks.skill_creation_task import _find_claude_binary
        import subprocess
        import tempfile

        claude_bin = _find_claude_binary()
        from backend.core.config import get_claude_env, get_claude_model_args
        env = get_claude_env()

        # Write prompt to temp file, pipe via stdin to avoid OS arg length limit
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False, encoding='utf-8') as f:
            f.write(prompt)
            prompt_file = f.name

        try:
            with open(prompt_file, 'r', encoding='utf-8') as pf:
                from backend.core.config import get_setting
                max_turns = str(int(get_setting("knowledge_sync_max_turns", "20")))
                biz_timeout = int(get_setting("knowledge_extraction_timeout_min") or 30) * 60
                result = subprocess.run(
                    [
                        claude_bin,
                        "--print",
                        "--max-turns",
                        max_turns,
                        *get_claude_model_args(),
                    ],
                    stdin=pf,
                    capture_output=True, text=True, timeout=biz_timeout, env=env,
                )
        finally:
            os.unlink(prompt_file)

        if result.returncode == 0 and result.stdout.strip():
            text = result.stdout.strip()
            if text.lower().startswith("prompt is too long"):
                logger.error(f"Business extraction prompt too long for project")
                return {"business_domains": [], "business_flows": [], "trust_boundaries": []}
            # Extract first balanced JSON object from response
            idx = text.index("{") if "{" in text else -1
            if idx >= 0:
                json_text = text[idx:]
                # Find matching closing brace
                depth, end = 0, 0
                in_str = False
                for i, ch in enumerate(json_text):
                    if ch == '"' and (i == 0 or json_text[i-1] != '\\'):
                        in_str = not in_str
                    elif not in_str:
                        if ch == '{':
                            depth += 1
                        elif ch == '}':
                            depth -= 1
                            if depth == 0:
                                end = i + 1
                                break
                if end > 0:
                    raw = json_text[:end]
                    # Fix common LLM JSON issues: trailing commas before } or ]
                    raw = re.sub(r',\s*([}\]])', r'\1', raw)
                    return json.loads(raw)
        elif result.returncode != 0:
            logger.error(f"Claude CLI returned rc={result.returncode}: {result.stderr[:200] if result.stderr else result.stdout[:200]}")
    except Exception as e:
        logger.error(f"Business knowledge extraction failed: {e}")

    return {"business_domains": [], "business_flows": [], "trust_boundaries": []}


def save_business_knowledge(graph_builder, knowledge: dict) -> None:
    """Save business knowledge to graph dir."""
    graph_builder.graph_dir.mkdir(parents=True, exist_ok=True)
    with open(graph_builder.business_file, "w", encoding="utf-8") as f:
        json.dump(knowledge, f, indent=2, ensure_ascii=False)


def load_business_knowledge(graph_builder) -> dict:
    """Load business knowledge from graph dir."""
    if not graph_builder.business_file.exists():
        return {}
    try:
        with open(graph_builder.business_file, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _get_pvs_for_project(project_id: int, db: Session) -> list:
    """Get all PVs for a project."""
    from backend.db.models import ProjectVulnerability
    return db.query(ProjectVulnerability).filter(ProjectVulnerability.project_id == project_id).all()


def save_wiki(graph_builder, wiki_pages: list) -> None:
    """Save wiki pages to graph dir for later querying."""
    graph_builder.graph_dir.mkdir(parents=True, exist_ok=True)
    wiki_file = graph_builder.graph_dir / "wiki.json"
    with open(wiki_file, "w", encoding="utf-8") as f:
        json.dump(wiki_pages, f, indent=2, ensure_ascii=False)
    logger.info(f"Saved {len(wiki_pages)} wiki pages")


def load_wiki(graph_builder) -> list:
    """Load saved wiki pages from graph dir."""
    wiki_file = graph_builder.graph_dir / "wiki.json"
    if not wiki_file.exists():
        return []
    try:
        with open(wiki_file, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


def run_knowledge_extraction(project_id: int, workspace_dir: str) -> dict:
    """Full knowledge extraction pipeline: wiki + business knowledge.

    Called by extract_project_knowledge Celery task after graph build.
    Returns result dict with status and any errors.
    """
    from backend.core.config import get_setting
    from backend.services.graph_builder import GraphBuilder

    gb = GraphBuilder(project_id)
    if not gb.graph_db.exists():
        return {"status": "skipped", "error": "No graph DB found"}

    # Get configurable timeout (default 30 minutes)
    timeout_min = int(get_setting("knowledge_extraction_timeout_min") or 30)
    timeout_sec = timeout_min * 60

    results = {"wiki": False, "business": False, "architecture_md": False}

    from backend.core.database import SessionLocal

    # --- 1. Wiki extraction (CRG native, fast) ---
    try:
        wiki_pages = gb.query_wiki()
        if wiki_pages:
            save_wiki(gb, wiki_pages)
            results["wiki"] = True
            logger.info(f"Extracted {len(wiki_pages)} wiki pages for project {project_id}")
    except Exception as e:
        logger.error(f"Wiki extraction failed for project {project_id}: {e}")
        results["wiki_error"] = str(e)

    # --- 2. Business knowledge extraction (AI, slow) ---
    try:
        knowledge = extract_business_knowledge(workspace_dir, gb)
        if knowledge and (knowledge.get("business_domains") or knowledge.get("business_flows")):
            save_business_knowledge(gb, knowledge)
            results["business"] = True
            logger.info(f"Extracted business knowledge for project {project_id}")
    except Exception as e:
        logger.error(f"Business knowledge extraction failed for project {project_id}: {e}")
        results["business_error"] = str(e)

    # --- 3. Architecture + hotspots markdown ---
    try:
        db = SessionLocal()
        try:
            skill_dir = _get_skill_dir(project_id, db)
            if skill_dir:
                generate_architecture_md(gb, skill_dir)
                generate_business_context_md(gb, skill_dir)
                generate_hotspots_md(gb, project_id, skill_dir, db)
                results["architecture_md"] = True
        finally:
            db.close()
    except Exception as e:
        logger.error(f"Architecture MD generation failed for project {project_id}: {e}")
        results["architecture_md_error"] = str(e)

    return results


def _get_skill_dir(project_id: int, db: Session) -> Optional[Path]:
    """Get the skill directory for a project (first registered skill)."""
    try:
        from backend.db.models import ProjectSkill
        ps = db.query(ProjectSkill).filter(ProjectSkill.project_id == project_id).first()
        if ps:
            return Path(ps.skill_path)
    except Exception:
        pass
    return None
