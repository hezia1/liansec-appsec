"""SBOM management API."""

import json
import logging
from typing import Any
from urllib.parse import quote, unquote

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, get_user_project_ids, require_project_role
from backend.core.module_permissions import has_module_admin, require_module_write_access
from backend.core.config import get_setting
from backend.core.license_entitlements import (
    LicenseBlocked,
    consume_quota,
    preflight_quota,
    require_entitlement,
)
from backend.core.license_errors import as_http_exception
from backend.core.database import get_db
from backend.core.trace_context import get_trace_id
from backend.db.models import (
    DependencyEdge, Project, ProjectSBOM, SBOMComponent,
    SCAVulnerability, ScanTask, SystemSetting, User,
)
from backend.services.sbom_service import (
    get_latest_sbom, sbom_status,
    get_npm_declarations,
    get_package_install_evidence,
    get_workspace_source_evidence,
    get_sbom_components,
    get_sca_vulnerabilities, get_sca_stats,
    _component_display_version,
)
from backend.core.audit import audit_logger
from backend.services.mcd_license_policy import (
    classify_mcd_license_entries,
    classify_mcd_licenses_bulk,
)
from backend.services.sca_license_semantics import (
    LicenseBudgets,
    bounded_license_projection,
    classify_generic_license_entries,
    get_license_budgets,
)
from backend.services.dependency_relation import (
    DependencyRelation,
    build_component_relation_lookup,
    component_relation_for,
    evidence_label,
    relation_counts_for_components,
)
from backend.services.sca_export import (
    export_cve_csv,
    export_sbom_csv,
    export_sbom_spdx,
    export_upgrade_plan_md,
)
from backend.services.branch_policy import resolve_default_branch_from_policy
from backend.services.grc_auth import (
    GRCReadPrincipal,
    get_grc_read_principal,
    require_grc_project_read,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/projects", tags=["sbom"])


def _require_sca_write(db: Session, user: User, project_id: int, *, task: bool = False):
    require_module_write_access(db, user, "projects")
    if not has_module_admin(db, user, "projects"):
        require_project_role(db, user, project_id, "editor")
    if task:
        require_module_write_access(db, user, "scans")

# Global SBOM search router (not project-scoped)
sbom_global_router = APIRouter(prefix="/api/sbom", tags=["sbom"])

_DERIVED_FILTER_FETCH_CHUNK_SIZE = 5000


def _derived_filter_fetch_chunk_size() -> int:
    """Read derived-filter candidate page size with a safe fallback."""
    raw_value = get_setting(
        "sbom_derived_filter_fetch_chunk_size",
        str(_DERIVED_FILTER_FETCH_CHUNK_SIZE),
    )
    try:
        return max(1, int(raw_value))
    except (TypeError, ValueError):
        return _DERIVED_FILTER_FETCH_CHUNK_SIZE


def _component_package_label(component: SBOMComponent | None) -> str:
    if not component:
        return "?"
    version = _component_display_version(component.version, component.purl)
    return f"{component.name}@{version}" if version else (component.name or "?")


def _sca_context(entry_point: str, project_id: int, **extra) -> dict:
    context = {"entry_point": entry_point, "project_id": project_id}
    context.update(extra)
    return context


def _require_sca_entitlement(db: Session, project_id: int, entry_point: str) -> None:
    try:
        require_entitlement(db, "sca", context=_sca_context(entry_point, project_id))
    except LicenseBlocked as exc:
        raise as_http_exception(exc)


def _require_grc_sbom_read(
    db: Session,
    principal: GRCReadPrincipal,
    project_id: int,
) -> None:
    """Preserve the existing SBOM read-route authorization error body."""
    try:
        require_grc_project_read(db, principal, project_id, module_key=None)
    except HTTPException as exc:
        if exc.status_code == 403:
            raise HTTPException(status_code=403, detail="No access") from exc
        raise


def _preflight_sca_quota(
    db: Session,
    project_id: int,
    entry_point: str,
    **extra,
) -> dict:
    context = _sca_context(entry_point, project_id, **extra)
    try:
        return preflight_quota(db, {"sca": 1}, context=context)
    except LicenseBlocked as exc:
        raise as_http_exception(exc)


def _consume_sca_quota(
    db: Session,
    *,
    task: ScanTask,
    project_id: int,
    user: User,
    entry_point: str,
    **extra,
) -> None:
    context = _sca_context(entry_point, project_id, **extra)
    consume_quota(
        db,
        {"sca": 1},
        reason="scan_create",
        task_type="scan",
        task_ids={"sca": [task.id]},
        project_id=project_id,
        request_id=f"scan:{task.id}",
        created_by=user.id,
        metadata=context,
    )


def _load_license_policy(db):
    """Load sca_license_policy from SystemSettings."""
    setting = db.query(SystemSetting).filter_by(key="sca_license_policy").first()
    if setting and setting.value:
        try:
            return json.loads(setting.value)
        except (json.JSONDecodeError, TypeError):
            pass
    return None


def _csv_filter_values(value: str | None) -> set[str]:
    return {item.strip() for item in (value or "").split(",") if item.strip()}


def _load_all_sbom_components_for_derived_filters(
    db: Session,
    sbom_id: int,
    *,
    name_filter: str | None,
    type_filter: str | None,
    license_filter: str | None,
    recommended_fix_filter: str | None,
    fix_threshold: str,
) -> list[SBOMComponent]:
    """Page through all base-matching components for Python-only filters."""
    all_items: list[SBOMComponent] = []
    page = 1
    page_size = _derived_filter_fetch_chunk_size()
    total: int | None = None
    while total is None or len(all_items) < total:
        items, total = get_sbom_components(
            db,
            sbom_id,
            page=page,
            page_size=page_size,
            name_filter=name_filter,
            type_filter=type_filter,
            license_filter=license_filter,
            is_direct_filter=None,
            recommended_fix_filter=recommended_fix_filter,
            fix_threshold=fix_threshold,
        )
        if not items:
            break
        all_items.extend(items)
        page += 1
    return all_items


_LICENSE_PROVENANCE_PROPERTIES = {
    "liansec:license_source",
    "liansec:license_confidence",
    "liansec:license_resolver_warning",
}


def _cyclonedx_properties_for_component(
    raw_sbom: dict | None,
    component,
) -> dict[str, str]:
    """Return LianSec CycloneDX properties for a stored component."""
    if not isinstance(raw_sbom, dict):
        return {}
    raw_components = raw_sbom.get("components")
    if not isinstance(raw_components, list):
        return {}

    exact_purl_matches = [
        raw_component
        for raw_component in raw_components
        if isinstance(raw_component, dict)
        and raw_component.get("purl")
        and raw_component.get("purl") == getattr(component, "purl", None)
    ]
    if exact_purl_matches:
        return _cyclonedx_license_properties(exact_purl_matches[0])

    component_purl = getattr(component, "purl", None)
    fallback_matches = []
    for raw_component in raw_components:
        if not isinstance(raw_component, dict):
            continue
        if raw_component.get("purl") or component_purl:
            continue
        if _cyclonedx_component_matches(raw_component, component):
            fallback_matches.append(raw_component)
    if len(fallback_matches) != 1:
        return {}
    return _cyclonedx_license_properties(fallback_matches[0])


def _cyclonedx_license_properties(raw_component: dict) -> dict[str, str]:
    properties = raw_component.get("properties")
    if not isinstance(properties, list):
        return {}
    return {
        str(prop.get("name")): str(prop.get("value"))
        for prop in properties
        if isinstance(prop, dict)
        and prop.get("name") in _LICENSE_PROVENANCE_PROPERTIES
        and prop.get("value") not in (None, "")
    }


def _cyclonedx_component_matches(raw_component: dict, component) -> bool:
    if raw_component.get("purl") or getattr(component, "purl", None):
        return False
    if raw_component.get("type") and getattr(component, "type", None):
        if raw_component.get("type") != getattr(component, "type", None):
            return False
    raw_ecosystem = raw_component.get("ecosystem")
    component_ecosystem = getattr(component, "ecosystem", None)
    if raw_ecosystem and component_ecosystem:
        if raw_ecosystem != component_ecosystem:
            return False
    return (
        raw_component.get("name") == getattr(component, "name", None)
        and str(raw_component.get("version") or "")
        == str(getattr(component, "version", "") or "")
    )


def _serialize_sbom_component_for_response(
    component,
    *,
    license_policy: dict | None,
    relation_lookup,
    ai_priority_by_component_id: dict[int, str],
    fix_threshold: str,
    internal_patterns: list[str],
    internal_source_urls: Any,
    raw_sbom: dict | None,
    license_budgets: LicenseBudgets,
) -> dict[str, Any]:
    """Serialize one SBOM component for the components API response."""
    from backend.tasks.upgrade_plan_task import _is_internal

    if component.is_internal is not None:
        internal = component.is_internal
    else:
        internal = _is_internal(
            component.purl,
            internal_patterns,
            getattr(component, "source_url", None),
            internal_source_urls,
        )
    relation_data = _relation_payload(component, relation_lookup)
    ai_priority = ai_priority_by_component_id.get(component.id)
    license_projection = bounded_license_projection(
        getattr(component, "licenses_json", None),
        component.license,
        budgets=license_budgets,
    )
    licenses = license_projection.entries
    license_display = license_projection.display
    mcd_license = classify_mcd_license_entries(
        licenses,
        license_display,
        budgets=license_budgets,
    )
    payload = {
        "id": component.id,
        "name": unquote(component.name) if component.name else component.name,
        "version": component.version,
        "type": component.type,
        "purl": component.purl,
        "license": license_display,
        "licenses": licenses,
        "license_risk": classify_generic_license_entries(
            licenses,
            license_display,
            license_policy,
            budgets=license_budgets,
        ),
        "is_direct": component.is_direct,
        "dependency_relation": relation_data["dependency_relation"],
        "dependency_evidence": relation_data["dependency_evidence"],
        "resolved_by": component.resolved_by,
        "metadata_confidence": component.metadata_confidence,
        "version_source": component.version_source,
        "version_is_dynamic": bool(component.version_is_dynamic),
        "resolver_warnings": _resolver_warnings_payload(
            component.resolver_warnings
        ),
        "is_internal": internal,
        "internal_override": component.is_internal,
        "vuln_count": component.vuln_count or 0,
        "highest_severity": component.highest_severity,
        "highest_ai_priority": ai_priority,
        "recommended_fix": _recommended_fix(
            ai_priority, component.highest_severity, fix_threshold
        ),
    }
    properties = _cyclonedx_properties_for_component(raw_sbom, component)
    optional_fields = {
        "license_source": properties.get("liansec:license_source"),
        "license_confidence": properties.get("liansec:license_confidence"),
        "license_resolver_warning": properties.get(
            "liansec:license_resolver_warning"
        ),
    }
    payload.update({
        key: value
        for key, value in optional_fields.items()
        if value not in (None, "")
    })
    payload.update({
        "mcd_license_category": mcd_license.category,
        "mcd_license_label": mcd_license.label,
        "mcd_license_reason": mcd_license.reason,
        "mcd_license_recommendation": mcd_license.recommendation,
    })
    return payload


def _version_in_range(version: str, min_ver: str | None, max_ver: str | None) -> bool:
    """Check if version falls within [min_ver, max_ver] using packaging.version."""
    try:
        from packaging.version import Version
        v = Version(version)
        if min_ver and v < Version(min_ver):
            return False
        if max_ver and v > Version(max_ver):
            return False
        return True
    except Exception:
        # Fallback: simple string comparison
        if min_ver and version < min_ver:
            return False
        if max_ver and version > max_ver:
            return False
        return True


@sbom_global_router.get("/search")
async def search_components_global(
    name: str = Query(..., min_length=1, description="Package name (fuzzy match)"),
    version: str | None = Query(None, description="Exact version"),
    min_version: str | None = Query(None, description="Minimum version (inclusive)"),
    max_version: str | None = Query(None, description="Maximum version (inclusive)"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Search SBOM components across ALL projects accessible to the user.

    Use cases:
    - 0-day response: find all projects using log4j
    - Supply chain: find all projects with a poisoned package
    - License audit: find all uses of a specific library

    Supports fuzzy name match + exact version or version range.
    """
    accessible_ids = get_user_project_ids(db, user)
    if not accessible_ids:
        return {"total": 0, "page": page, "page_size": page_size, "items": [], "affected_projects": []}
    license_budgets = get_license_budgets()

    # Get latest SBOM IDs for each accessible project's branch.
    latest_sbom_subq = (
        db.query(
            ProjectSBOM.project_id,
            ProjectSBOM.branch,
            func.max(ProjectSBOM.id).label("max_id"),
        )
        .filter(ProjectSBOM.project_id.in_(accessible_ids))
        .group_by(ProjectSBOM.project_id, ProjectSBOM.branch)
        .subquery()
    )

    # Query components with fuzzy name match
    name_pattern = f"%{name}%"
    q = (
        db.query(SBOMComponent, ProjectSBOM.project_id, ProjectSBOM.branch)
        .join(ProjectSBOM, SBOMComponent.sbom_id == ProjectSBOM.id)
        .join(latest_sbom_subq, ProjectSBOM.id == latest_sbom_subq.c.max_id)
        .filter(SBOMComponent.name.ilike(name_pattern))
    )

    # Exact version filter
    if version:
        q = q.filter(SBOMComponent.version == version)

    # Execute query (we need all results for version range filtering)
    all_results = q.order_by(SBOMComponent.name, SBOMComponent.version).all()

    # Apply version range filter in Python (packaging.version is more reliable)
    if min_version or max_version:
        filtered = []
        for comp, proj_id, branch in all_results:
            if comp.version and _version_in_range(comp.version, min_version, max_version):
                filtered.append((comp, proj_id, branch))
        all_results = filtered

    total = len(all_results)

    # Paginate
    start = (page - 1) * page_size
    page_results = all_results[start:start + page_size]

    # Build project lookup
    project_ids = list(set(proj_id for _, proj_id, _ in all_results))
    projects_map = {
        p.id: p.name
        for p in db.query(Project).filter(Project.id.in_(project_ids)).all()
    } if project_ids else {}

    # Affected projects summary
    affected_projects = []
    project_versions: dict[int, list[str]] = {}
    project_branches: dict[int, set[str]] = {}
    for comp, proj_id, branch in all_results:
        project_versions.setdefault(proj_id, []).append(comp.version or "?")
        project_branches.setdefault(proj_id, set()).add(branch or "main")

    for pid, versions in sorted(project_versions.items()):
        affected_projects.append({
            "project_id": pid,
            "project_name": projects_map.get(pid, "?"),
            "versions": sorted(set(versions)),
            "branches": sorted(project_branches.get(pid, set())),
            "count": len(versions),
        })

    items = []
    for comp, proj_id, branch in page_results:
        license_projection = bounded_license_projection(
            comp.licenses_json,
            comp.license,
            budgets=license_budgets,
        )
        items.append({
            "id": comp.id,
            "name": comp.name,
            "version": comp.version,
            "type": comp.type,
            "purl": comp.purl,
            "license": license_projection.display,
            "is_direct": comp.is_direct,
            "vuln_count": comp.vuln_count or 0,
            "highest_severity": comp.highest_severity,
            "project_id": proj_id,
            "project_name": projects_map.get(proj_id, "?"),
            "branch": branch,
        })

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items,
        "affected_projects": affected_projects,
    }


class SBOMGenerateRequest(BaseModel):
    branch: str = "main"
    check_only: bool = False  # If True, only check cache — do not create new task
    force: bool = False       # If True, skip cache and regenerate


@router.get("/{project_id}/sbom/branches")
async def get_sbom_branches(
    project_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get all branches that have SBOM or scan data for this project."""
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    # Branches from SBOMs
    sbom_branches = (
        db.query(ProjectSBOM.branch)
        .filter(ProjectSBOM.project_id == project_id, ProjectSBOM.branch.isnot(None))
        .distinct()
        .all()
    )
    # Branches from scan tasks
    scan_branches = (
        db.query(ScanTask.branch)
        .filter(ScanTask.project_id == project_id, ScanTask.branch.isnot(None))
        .distinct()
        .all()
    )

    all_branches = sorted(set(
        b[0] for b in sbom_branches + scan_branches if b[0]
    ))
    return all_branches


@router.get("/{project_id}/sbom")
async def get_project_sbom(
    project_id: int,
    branch: str | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get latest SBOM summary for a project (optionally by branch)."""
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    sbom = get_latest_sbom(db, project_id, branch=branch)
    if not sbom:
        return {"sbom": None}
    license_budgets = get_license_budgets()
    all_components = db.query(SBOMComponent).filter_by(sbom_id=sbom.id).all()

    # License projections and distribution
    license_dist: dict[str, int] = {}
    license_components = []
    for comp in all_components:
        projection = bounded_license_projection(
            comp.licenses_json,
            comp.license,
            budgets=license_budgets,
        )
        lic = projection.display or "Unknown"
        license_dist[lic] = license_dist.get(lic, 0) + 1
        license_components.append({
            "license": projection.display,
            "licenses": projection.entries,
        })

    # Component type distribution
    type_dist: dict[str, int] = {}
    for comp in sbom.components:
        t = comp.type or "library"
        type_dist[t] = type_dist.get(t, 0) + 1

    # License risk distribution
    license_policy = _load_license_policy(db)
    license_risk_dist = {
        "high_risk": 0,
        "medium_risk": 0,
        "low_risk": 0,
        "unknown": 0,
    }
    for component in license_components:
        risk = classify_generic_license_entries(
            component["licenses"],
            component["license"],
            license_policy,
            budgets=license_budgets,
        )
        license_risk_dist[risk] += 1
    mcd_license_dist = classify_mcd_licenses_bulk(
        license_components,
        budgets=license_budgets,
    )
    graph_edges = db.query(DependencyEdge).filter_by(sbom_id=sbom.id).all()
    relation_lookup = build_component_relation_lookup(
        graph_edges,
        all_components,
    )
    rel_counts = relation_counts_for_components(all_components, relation_lookup)
    graph_summary = _graph_summary_payload(sbom, rel_counts)

    # The summary and the inventory must refer to the same run.
    latest_sca_task_summary = None
    latest_sca_task = db.query(ScanTask).filter_by(
        project_id=project_id, id=sbom.scan_task_id,
    ).first() if sbom.scan_task_id else None
    matching_state, matching, displayed_count = sbom_status(db, sbom)
    if latest_sca_task is not None:
        parsed_summary: dict = {}
        if latest_sca_task.summary:
            try:
                p = json.loads(latest_sca_task.summary)
                if isinstance(p, dict):
                    parsed_summary = p
            except (json.JSONDecodeError, TypeError):
                parsed_summary = {}
        latest_sca_task_summary = {
            "task_id": latest_sca_task.id,
            "status": matching_state,
            "denoise_failed": bool(parsed_summary.get("denoise_failed", False)),
            "denoise_reason": parsed_summary.get("denoise_reason"),
            "denoise_updated": int(parsed_summary.get("denoise_updated", 0) or 0),
            "denoise_total": int(parsed_summary.get("denoise_total", 0) or 0),
        }

    return {
        "sbom": {
            "id": sbom.id,
            "branch": sbom.branch,
            "format": sbom.format,
            "spec_version": sbom.spec_version,
            "total_components": sbom.total_components,
            "npm_declaration_count": len(get_npm_declarations(sbom)),
            "total_vulnerabilities": sbom.total_vulnerabilities,
            "matching_status": matching,
            "matching_count": displayed_count,
            "generated_at": sbom.generated_at.isoformat() if sbom.generated_at else None,
            "created_at": sbom.created_at.isoformat() if sbom.created_at else None,
            "license_distribution": license_dist,
            "type_distribution": type_dist,
            "license_risk_distribution": license_risk_dist,
            "mcd_license_distribution": mcd_license_dist,
            "graph_status": graph_summary["graph_status"],
            "graph_coverage": graph_summary["graph_coverage"],
            "relation_counts": graph_summary["relation_counts"],
            "partial_reasons": graph_summary["partial_reasons"],
            "latest_sca_task_summary": latest_sca_task_summary,
        }
    }


_PRIORITY_ORDER = ["P0", "P1", "P2", "P3"]


def _recommended_fix(
    ai_pri: str | None,
    highest_severity: str | None,
    threshold: str = "P1",
) -> str | None:
    """Return 'fix', 'evaluate', or None based on ai_priority (or grype fallback).

    threshold: highest priority bucket that counts as 'fix' (default P1).
    - P0/P1 → 'fix', P2 → 'evaluate', P3/null → None
    - When no ai_priority: CRITICAL/HIGH → 'fix', MEDIUM → 'evaluate'
    """
    if ai_pri and ai_pri in _PRIORITY_ORDER:
        ai_idx = _PRIORITY_ORDER.index(ai_pri)
        thr_idx = (
            _PRIORITY_ORDER.index(threshold)
            if threshold in _PRIORITY_ORDER
            else 1
        )
        if ai_idx <= thr_idx:
            return "fix"
        elif ai_idx == thr_idx + 1:
            return "evaluate"
        return None
    # Fallback: no denoise data
    if highest_severity in ("CRITICAL", "HIGH"):
        return "fix"
    elif highest_severity == "MEDIUM":
        return "evaluate"
    return None


def _load_graph_summary(sbom) -> dict:
    """Load persisted dependency graph summary JSON if it is valid."""
    raw_summary = getattr(sbom, "dependency_graph_summary", None)
    if not raw_summary:
        return {}
    if isinstance(raw_summary, dict):
        return raw_summary
    try:
        parsed = json.loads(raw_summary)
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _resolver_warnings_payload(raw_warnings) -> list:
    """Parse stored resolver warnings into a stable list payload."""
    if not raw_warnings:
        return []
    if isinstance(raw_warnings, list):
        return raw_warnings
    try:
        parsed = json.loads(raw_warnings)
    except (json.JSONDecodeError, TypeError):
        return []
    return parsed if isinstance(parsed, list) else []


def _relation_payload(component, relation_lookup) -> dict:
    relation = component_relation_for(component, relation_lookup)
    return {
        "dependency_relation": relation.value,
        "dependency_evidence": evidence_label(relation),
    }


_RELATION_PRIORITY = {
    DependencyRelation.UNKNOWN: 0,
    DependencyRelation.TRANSITIVE: 1,
    DependencyRelation.DIRECT: 2,
}


def _graph_node_id(component) -> str:
    return component.purl or f"comp:{component.id}"


def _graph_node_relation_payloads(
    components,
    relation_lookup,
) -> dict[str, dict]:
    """Aggregate dependency relation payloads for deduplicated graph nodes."""
    node_relations: dict[str, DependencyRelation] = {}

    for component in components:
        node_id = _graph_node_id(component)
        relation = component_relation_for(component, relation_lookup)
        current = node_relations.get(node_id)
        if (
            current is None
            or _RELATION_PRIORITY[relation] > _RELATION_PRIORITY[current]
        ):
            node_relations[node_id] = relation

    return {
        node_id: {
            "dependency_relation": relation.value,
            "dependency_evidence": evidence_label(relation),
        }
        for node_id, relation in node_relations.items()
    }


def _graph_summary_payload(sbom, relation_counts: dict[str, int]) -> dict:
    stored = _load_graph_summary(sbom)
    stored_counts = stored.get("relation_counts")
    if not isinstance(stored_counts, dict):
        if stored:
            stored_counts = {
                "direct": int(
                    stored.get("direct_count", relation_counts.get("direct", 0))
                    or 0
                ),
                "transitive": int(
                    stored.get(
                        "transitive_count",
                        relation_counts.get("transitive", 0),
                    )
                    or 0
                ),
                "unknown": int(
                    stored.get("unknown_count", relation_counts.get("unknown", 0))
                    or 0
                ),
            }
        else:
            stored_counts = relation_counts

    total = sum(stored_counts.values())
    known = (
        stored_counts.get("direct", 0)
        + stored_counts.get("transitive", 0)
    )
    fallback_coverage = (known / total) if total else 0
    unknown_count = stored_counts.get("unknown", 0)

    partial_reasons = stored.get("partial_reasons")
    if not isinstance(partial_reasons, list):
        partial_reasons = []
        if unknown_count:
            partial_reasons.append(
                f"{unknown_count} inventory components have no dependency "
                "edge evidence"
            )

    return {
        "graph_status": (
            getattr(sbom, "dependency_graph_status", None)
            or stored.get("status")
            or ("partial" if unknown_count else "complete")
        ),
        "graph_coverage": (
            getattr(sbom, "dependency_graph_coverage", None)
            if getattr(sbom, "dependency_graph_coverage", None) is not None
            else stored.get(
                "coverage_ratio",
                stored.get("coverage", fallback_coverage),
            )
        ),
        "relation_counts": stored_counts,
        "partial_reasons": partial_reasons,
    }


@router.get("/{project_id}/sbom/components")
async def get_project_sbom_components(
    project_id: int,
    branch: str | None = Query(None),
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    name: str | None = None,
    type: str | None = None,
    license: str | None = None,
    is_direct: str | None = None,
    recommended_fix: str | None = None,
    license_risk: str = Query(None, description="Filter by license risk level"),
    is_internal: str | None = Query(None, description="Filter by internal flag: true/false"),
    mcd_license_category: str = Query(
        None,
        description="Filter by MCD license category: go,caution,stop,unknown_stop",
    ),
):
    """Get component list for the latest SBOM."""
    _require_grc_sbom_read(db, principal, project_id)

    sbom = get_latest_sbom(db, project_id, branch=branch)
    if not sbom:
        return {"total": 0, "page": page, "page_size": page_size, "items": []}

    is_direct_filter: bool | None = None
    if is_direct == "true":
        is_direct_filter = True
    elif is_direct == "false":
        is_direct_filter = False

    # Read fix threshold from SystemSetting (default P1)
    threshold_setting = (
        db.query(SystemSetting).filter_by(key="sca_fix_threshold").first()
    )
    threshold = (threshold_setting.value if threshold_setting else "P1")

    relation_filter_active = is_direct_filter is not None
    derived_filter_active = bool(
        relation_filter_active or license_risk or is_internal or mcd_license_category
    )

    if derived_filter_active:
        all_items = _load_all_sbom_components_for_derived_filters(
            db,
            sbom.id,
            name_filter=name, type_filter=type, license_filter=license,
            recommended_fix_filter=recommended_fix, fix_threshold=threshold,
        )
    else:
        all_items = None

    if derived_filter_active:
        items, total = all_items, len(all_items)
    else:
        items, total = get_sbom_components(
            db, sbom.id, page=page, page_size=page_size,
            name_filter=name, type_filter=type, license_filter=license,
            is_direct_filter=is_direct_filter,
            recommended_fix_filter=recommended_fix, fix_threshold=threshold,
        )

    license_policy = _load_license_policy(db)
    license_budgets = get_license_budgets()

    # Load internal package patterns for is_internal detection
    _int_pat_setting = db.query(SystemSetting).filter_by(key="internal_package_patterns").first()
    _int_patterns = (
        [p.strip() for p in _int_pat_setting.value.split(",") if p.strip()]
        if _int_pat_setting and _int_pat_setting.value
        else []
    )
    _int_src_setting = db.query(SystemSetting).filter_by(key="internal_source_urls").first()
    _int_src_urls = None
    if _int_src_setting and _int_src_setting.value:
        try:
            _int_src_urls = json.loads(_int_src_setting.value)
        except (json.JSONDecodeError, TypeError):
            pass

    # Per-component AI priority aggregation (min = worst risk)
    comp_ai_map: dict[int, str] = dict(
        db.query(
            SCAVulnerability.sbom_component_id,
            func.min(SCAVulnerability.ai_priority),
        )
        .filter(
            SCAVulnerability.sbom_id == sbom.id,
            SCAVulnerability.ai_priority.isnot(None),
        )
        .group_by(SCAVulnerability.sbom_component_id)
        .all()
    )
    graph_edges = db.query(DependencyEdge).filter_by(sbom_id=sbom.id).all()
    relation_components = db.query(SBOMComponent).filter_by(sbom_id=sbom.id).all()
    relation_lookup = build_component_relation_lookup(
        graph_edges,
        relation_components,
    )

    raw_sbom = None
    if sbom.raw_sbom:
        try:
            raw_sbom = json.loads(sbom.raw_sbom)
        except (json.JSONDecodeError, TypeError):
            raw_sbom = None

    install_records = get_package_install_evidence(sbom)
    declarations = get_npm_declarations(sbom)
    workspace_evidence = get_workspace_source_evidence(sbom)

    def _serialize(c):
        item = _serialize_sbom_component_for_response(
            c,
            license_policy=license_policy,
            relation_lookup=relation_lookup,
            ai_priority_by_component_id=comp_ai_map,
            fix_threshold=threshold,
            internal_patterns=_int_patterns,
            internal_source_urls=_int_src_urls,
            raw_sbom=raw_sbom,
            license_budgets=license_budgets,
        )
        if c.purl in install_records:
            item["install_evidence"] = install_records[c.purl]
        if c.name in declarations and c.resolved_by == "npm_manifest":
            item["npm_declaration"] = declarations[c.name]
        if c.purl in workspace_evidence:
            item["source_evidence"] = workspace_evidence[c.purl]
        return item

    if derived_filter_active:
        # Classify all, filter, then paginate in Python
        all_serialized = [_serialize(c) for c in items]
        if relation_filter_active:
            want_direct = is_direct_filter is True
            all_serialized = [
                i for i in all_serialized
                if (i["dependency_relation"] == "direct") == want_direct
            ]
        if license_risk:
            risk_set = _csv_filter_values(license_risk)
            all_serialized = [i for i in all_serialized if i["license_risk"] in risk_set]
        if mcd_license_category:
            mcd_category_set = _csv_filter_values(mcd_license_category)
            all_serialized = [
                i for i in all_serialized
                if i["mcd_license_category"] in mcd_category_set
            ]
        if is_internal:
            want_internal = is_internal == "true"
            all_serialized = [i for i in all_serialized if i["is_internal"] == want_internal]
        filtered_total = len(all_serialized)
        start = (page - 1) * page_size
        paged = all_serialized[start:start + page_size]
        return {"total": filtered_total, "page": page, "page_size": page_size, "items": paged}

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [_serialize(c) for c in items],
    }


class InternalToggleBody(BaseModel):
    is_internal: bool | None = None  # True=manual internal, False=manual not-internal, None=auto-detect


class InternalBatchBody(InternalToggleBody):
    component_ids: list[int]
    branch: str | None = None


@router.patch("/{project_id}/sbom/components/internal/batch")
async def batch_toggle_internal(
    project_id: int,
    body: InternalBatchBody,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Batch toggle is_internal for multiple components. Body: {component_ids: [int], is_internal: bool|null}"""
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    _require_sca_write(db, user, project_id)
    comp_ids = set(body.component_ids)
    is_internal = body.is_internal
    if not comp_ids:
        raise HTTPException(status_code=400, detail="component_ids required")

    # Verify all components belong to this project
    sbom = get_latest_sbom(db, project_id, branch=body.branch)
    if not sbom:
        raise HTTPException(status_code=404, detail="No SBOM")

    components = db.query(SBOMComponent).filter(
        SBOMComponent.id.in_(comp_ids),
        SBOMComponent.sbom_id == sbom.id,
    ).all()
    if len(components) != len(comp_ids):
        raise HTTPException(status_code=400, detail="Selection contains missing components or a different SBOM/branch")
    for component in components:
        component.is_internal = is_internal
    db.commit()

    return {"updated": len(components)}


@router.patch("/{project_id}/sbom/components/{component_id}/internal")
async def toggle_component_internal(
    project_id: int,
    component_id: int,
    body: InternalToggleBody,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Toggle is_internal flag on an SBOM component. Set null to revert to auto-detect."""
    _require_sca_write(db, user, project_id)
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    comp = db.query(SBOMComponent).filter_by(id=component_id).first()
    if not comp:
        raise HTTPException(status_code=404, detail="Component not found")

    # Verify component belongs to this project's SBOM
    sbom = db.query(ProjectSBOM).filter_by(id=comp.sbom_id).first()
    if not sbom or sbom.project_id != project_id:
        raise HTTPException(status_code=404, detail="Component not found in this project")

    comp.is_internal = body.is_internal
    db.commit()

    return {"id": comp.id, "name": comp.name, "is_internal": comp.is_internal}


@router.get("/{project_id}/sbom/download")
async def download_sbom(
    project_id: int,
    branch: str | None = Query(None),
    format: str = Query("cyclonedx", description="Export format: cyclonedx, spdx, csv"),
    sbom_id: int | None = Query(None, gt=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Download SBOM in CycloneDX (default), SPDX, or CSV format."""
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")
    _require_sca_entitlement(db, project_id, "sbom_download")

    if sbom_id is None:
        sbom = get_latest_sbom(db, project_id, branch=branch)
    else:
        query = db.query(ProjectSBOM).filter_by(project_id=project_id, id=sbom_id)
        if branch is not None:
            query = query.filter_by(branch=branch)
        sbom = query.first()
    if not sbom or not sbom.raw_sbom:
        raise HTTPException(status_code=404, detail="No SBOM available")

    project = db.query(Project).filter_by(id=project_id).first()
    branch_suffix = f"_{sbom.branch}" if sbom.branch else ""

    if format == "spdx":
        spdx_doc = export_sbom_spdx(sbom.raw_sbom)
        content = json.dumps(spdx_doc, indent=2)
        filename = f"sbom_{project.name if project else project_id}{branch_suffix}_spdx.json"
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename=\"liansec-sbom\"; filename*=UTF-8''{quote(filename, safe='')}"},
        )
    elif format == "csv":
        all_comps = db.query(SBOMComponent).filter_by(sbom_id=sbom.id).all()
        graph_edges = db.query(DependencyEdge).filter_by(sbom_id=sbom.id).all()
        relation_lookup = build_component_relation_lookup(graph_edges, all_comps)
        license_policy = _load_license_policy(db)
        license_budgets = get_license_budgets()
        comp_dicts = []
        for c in all_comps:
            license_projection = bounded_license_projection(
                c.licenses_json,
                c.license,
                budgets=license_budgets,
            )
            licenses = license_projection.entries
            license_display = license_projection.display
            mcd_license = classify_mcd_license_entries(
                licenses,
                license_display,
                budgets=license_budgets,
            )
            comp_dicts.append({
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "license": license_display,
                "licenses": licenses,
                "license_risk": classify_generic_license_entries(
                    licenses,
                    license_display,
                    license_policy,
                    budgets=license_budgets,
                ),
                "mcd_license_category": mcd_license.category,
                "mcd_license_reason": mcd_license.reason,
                "mcd_license_recommendation": mcd_license.recommendation,
                "is_direct": c.is_direct,
                **_relation_payload(c, relation_lookup),
                "vuln_count": c.vuln_count,
                "highest_severity": c.highest_severity,
            })
        csv_content = export_sbom_csv(comp_dicts)
        filename = f"sbom_{project.name if project else project_id}{branch_suffix}.csv"
        return Response(
            content=csv_content,
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=\"liansec-sbom\"; filename*=UTF-8''{quote(filename, safe='')}"},
        )
    else:
        # Default: CycloneDX
        filename = f"sbom_{project.name if project else project_id}{branch_suffix}.json"
        return Response(
            content=sbom.raw_sbom,
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename=\"liansec-sbom\"; filename*=UTF-8''{quote(filename, safe='')}"},
        )


@router.get("/{project_id}/sca/export")
async def export_sca_report(
    project_id: int,
    branch: str | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Export SCA vulnerability report as Markdown with full details."""
    from datetime import datetime

    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")
    _require_sca_entitlement(db, project_id, "sca_export")

    project = db.query(Project).filter_by(id=project_id).first()
    project_name = project.name if project else str(project_id)
    sbom = get_latest_sbom(db, project_id, branch=branch)
    if not sbom:
        raise HTTPException(status_code=404, detail="No SBOM found")

    br = sbom.branch or "main"
    stats = get_sca_stats(db, project_id, br, snapshot=sbom)
    _, matching, displayed_count = sbom_status(db, sbom)

    # Get ALL vulns (no pagination)
    all_vulns = (
        db.query(SCAVulnerability)
        .join(SBOMComponent)
        .filter(SCAVulnerability.sbom_id == sbom.id)
        .order_by(
            # CRITICAL first
            SCAVulnerability.severity.desc(),
            SCAVulnerability.cve_id,
        )
        .all()
    )

    now = datetime.utcnow()
    lines: list[str] = []
    lines.append(f"# SCA Vulnerability Report — {project_name} / {br}")
    lines.append(f"\nGenerated: {now.strftime('%Y-%m-%d %H:%M:%S UTC')}\n")

    # Pre-load all components for this SBOM once to eliminate 3x N+1 queries below.
    all_components = db.query(SBOMComponent).filter_by(sbom_id=sbom.id).all()
    component_map = {c.id: c for c in all_components}

    lines.append(f"**漏洞匹配**　{matching}\n")
    # === Action Required: P0/P1 upgrade table ===
    urgent_vulns = [v for v in all_vulns if v.ai_priority in ("P0", "P1")]
    if urgent_vulns:
        # Group by package to deduplicate (one row per package, list all CVEs)
        pkg_map: dict[str, dict] = {}
        for v in urgent_vulns:
            comp = component_map.get(v.sbom_component_id)
            comp_version = (
                _component_display_version(comp.version, comp.purl)
                if comp else ""
            )
            pkg_key = _component_package_label(comp) if comp else v.cve_id
            fix_versions = []
            if v.fix_versions:
                try:
                    fix_versions = json.loads(v.fix_versions)
                except (json.JSONDecodeError, TypeError):
                    pass
            if pkg_key not in pkg_map:
                pkg_map[pkg_key] = {
                    "name": comp.name if comp else "?",
                    "current_version": comp_version if comp else "?",
                    "fix_version": fix_versions[0] if fix_versions else "-",
                    "priority": v.ai_priority,
                    "cves": [],
                    "severity": v.severity,
                }
            pkg_map[pkg_key]["cves"].append(v.cve_id)
            # Keep highest priority (P0 > P1)
            if v.ai_priority == "P0":
                pkg_map[pkg_key]["priority"] = "P0"
            # Keep highest fix version
            if fix_versions and pkg_map[pkg_key]["fix_version"] == "-":
                pkg_map[pkg_key]["fix_version"] = fix_versions[0]

        lines.append("## ⚠ Action Required — Upgrade Plan\n")
        lines.append("The following components have **P0/P1** vulnerabilities and should be upgraded immediately.\n")
        lines.append("| Priority | Component | Current Version | Upgrade To | Severity | CVEs |")
        lines.append("|----------|-----------|-----------------|------------|----------|------|")
        for info in sorted(pkg_map.values(), key=lambda x: (0 if x["priority"] == "P0" else 1, x["name"])):
            cves_str = ", ".join(info["cves"][:5])
            if len(info["cves"]) > 5:
                cves_str += f" (+{len(info['cves']) - 5} more)"
            lines.append(
                f"| **{info['priority']}** | {info['name']} | {info['current_version']} "
                f"| {info['fix_version']} | {info['severity']} | {cves_str} |"
            )
        lines.append("")
    else:
        lines.append("本次没有可列出的 P0/P1 优先级记录。请结合匹配状态和实际复核范围判断。\n")

    # SBOM info
    lines.append("## SBOM Summary\n")
    lines.append(f"- **Total Components**: {sbom.total_components}")
    lines.append(f"- **Total Vulnerabilities**: {displayed_count}")
    lines.append(f"- **Format**: {sbom.format} {sbom.spec_version}")
    lines.append(f"- **Generated At**: {sbom.generated_at.strftime('%Y-%m-%d %H:%M') if sbom.generated_at else '-'}")
    lines.append("")

    # Severity distribution
    sev_dist = stats.get("severity_distribution", {})
    if sev_dist:
        lines.append("## Severity Distribution\n")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
            count = sev_dist.get(sev, 0)
            if count > 0:
                lines.append(f"| {sev} | {count} |")
        lines.append("")

    # Top vulnerable components
    top_comps = stats.get("top_vulnerable_components", [])
    if top_comps:
        lines.append("## Top Vulnerable Components\n")
        lines.append("| Component | Version | Vulnerabilities | Highest Severity |")
        lines.append("|-----------|---------|-----------------|------------------|")
        for c in top_comps:
            lines.append(f"| {c['name']} | {c['version']} | {c['vuln_count']} | {c['highest_severity']} |")
        lines.append("")

    # Overview table
    lines.append("## Vulnerability List\n")
    lines.append("| # | Severity | CVE | Package | Fix State | AI Priority |")
    lines.append("|---|----------|-----|---------|-----------|-------------|")
    for i, v in enumerate(all_vulns, 1):
        comp = component_map.get(v.sbom_component_id)
        pkg = _component_package_label(comp)
        fix_versions = []
        if v.fix_versions:
            try:
                fix_versions = json.loads(v.fix_versions)
            except (json.JSONDecodeError, TypeError):
                pass
        fix = f"Fix: {fix_versions[0]}" if fix_versions else (v.fix_state or "-")
        lines.append(f"| {i} | {v.severity} | {v.cve_id} | {pkg} | {fix} | {v.ai_priority or '-'} |")
    lines.append("")

    # Detailed findings
    lines.append("---\n")
    lines.append("## Detailed Findings\n")
    for i, v in enumerate(all_vulns, 1):
        comp = component_map.get(v.sbom_component_id)
        pkg = _component_package_label(comp)
        purl = comp.purl if comp else None

        lines.append(f"### {i}. [{v.severity}] {v.cve_id}\n")
        lines.append(f"- **Package**: {pkg}")
        if purl:
            lines.append(f"- **PURL**: `{purl}`")
        lines.append(f"- **Fix State**: {v.fix_state or 'unknown'}")
        fix_versions = []
        if v.fix_versions:
            try:
                fix_versions = json.loads(v.fix_versions)
            except (json.JSONDecodeError, TypeError):
                pass
        if fix_versions:
            lines.append(f"- **Fix Versions**: {', '.join(fix_versions)}")
        if v.data_source:
            lines.append(f"- **Source**: {v.data_source}")
        if v.ai_priority:
            lines.append(f"- **AI Priority**: {v.ai_priority}")
        if v.ai_reason:
            lines.append(f"- **AI Assessment**: {v.ai_reason}")
        lines.append("")

        if v.description:
            lines.append("**Description:**\n")
            lines.append(f"{v.description}\n")

        lines.append("---\n")

    # ── License Compliance Summary ──────────────────────────
    license_policy = _load_license_policy(db)
    license_budgets = get_license_budgets()
    license_rows = []
    risk_dist = {
        "high_risk": 0,
        "medium_risk": 0,
        "low_risk": 0,
        "unknown": 0,
    }
    for component in all_components:
        license_projection = bounded_license_projection(
            component.licenses_json,
            component.license,
            budgets=license_budgets,
        )
        risk = classify_generic_license_entries(
            license_projection.entries,
            license_projection.display,
            license_policy,
            budgets=license_budgets,
        )
        risk_dist[risk] += 1
        license_rows.append((component, license_projection.display, risk))
    lines.append("\n## License Compliance Summary\n")
    lines.append("| Risk Level | Count |")
    lines.append("|------------|-------|")
    for level in ["high_risk", "medium_risk", "low_risk", "unknown"]:
        lines.append(f"| {level} | {risk_dist[level]} |")

    if risk_dist["high_risk"] > 0:
        lines.append("\n### High Risk Components\n")
        lines.append("| Package | Version | License |")
        lines.append("|---------|---------|---------|")
        for component, license_display, risk in license_rows:
            if risk == "high_risk":
                version = _component_display_version(
                    component.version,
                    component.purl,
                )
                lines.append(
                    f"| {component.name} | {version} "
                    f"| {license_display or 'N/A'} |"
                )

    # ── Internal Packages ──────────────────────────────────
    internal_patterns_setting = db.query(SystemSetting).filter_by(key="internal_package_patterns").first()
    internal_patterns = []
    if internal_patterns_setting and internal_patterns_setting.value:
        internal_patterns = [p.strip() for p in internal_patterns_setting.value.split(",") if p.strip()]

    source_urls_setting = db.query(SystemSetting).filter_by(key="internal_source_urls").first()
    internal_source_urls = []
    if source_urls_setting and source_urls_setting.value:
        try:
            internal_source_urls = json.loads(source_urls_setting.value)
        except (json.JSONDecodeError, TypeError):
            pass

    from backend.tasks.upgrade_plan_task import _is_internal

    internal_components = [
        c for c in all_components
        if _is_internal(c.purl, internal_patterns, getattr(c, 'source_url', None), internal_source_urls)
    ]
    if internal_components:
        lines.append("\n## Internal Packages\n")
        lines.append("| Package | Version | Source |")
        lines.append("|---------|---------|--------|")
        for c in internal_components:
            src = getattr(c, 'source_url', '') or 'N/A'
            version = _component_display_version(c.version, c.purl)
            lines.append(f"| {c.name} | {version} | {src} |")

    content = "\n".join(lines)
    filename = f"sca_report_{project_name}_{br}_{now.strftime('%Y%m%d')}.md"
    return Response(
        content=content,
        media_type="text/markdown",
        headers={"Content-Disposition": f"attachment; filename=liansec-sca.md; filename*=UTF-8''{quote(filename, safe='')}"},
    )


@router.post("/{project_id}/sbom/generate")
async def trigger_sbom_generation(
    project_id: int,
    body: SBOMGenerateRequest | None = None,
    background_tasks: BackgroundTasks = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Trigger full SCA scan (SBOM + dep tree + license + Grype)."""
    return await _queue_sca_scan(
        project_id=project_id,
        body=body,
        background_tasks=background_tasks,
        db=db,
        user=user,
        entry_point="sbom_generate",
    )


# ====================== SCA Endpoints ======================


@router.get("/{project_id}/sca/stats")
async def get_project_sca_stats(
    project_id: int,
    branch: str | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get aggregated SCA vulnerability stats for dashboard."""
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    stats = get_sca_stats(db, project_id, branch=branch)
    return stats


@router.get("/{project_id}/sca/vulnerabilities")
async def list_sca_vulnerabilities(
    project_id: int,
    branch: str | None = Query(None),
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    severity: str | None = None,
    package_name: str | None = None,
    fix_state: str | None = None,
    search: str | None = None,
):
    """Get SCA vulnerabilities list with pagination and filters."""
    _require_grc_sbom_read(db, principal, project_id)

    sbom = get_latest_sbom(db, project_id, branch=branch)
    if not sbom:
        return {"total": 0, "page": page, "page_size": page_size, "items": []}

    items, total = get_sca_vulnerabilities(
        db, sbom.id,
        page=page, page_size=page_size,
        severity=severity, package_name=package_name,
        fix_state=fix_state, search=search,
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items,
    }


@router.get("/{project_id}/sca/vulnerabilities/export")
async def export_sca_vulnerabilities(
    project_id: int,
    branch: str | None = Query(None),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Export SCA vulnerabilities as CSV."""
    accessible = get_user_project_ids(db, current_user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="Forbidden")
    _require_sca_entitlement(db, project_id, "sca_vulnerabilities_export")

    project = db.query(Project).filter_by(id=project_id).first()
    if not project:
        raise HTTPException(404, "Project not found")

    sbom = get_latest_sbom(db, project_id, branch=branch)
    if not sbom:
        raise HTTPException(404, "No SBOM found")

    _, matching, _ = sbom_status(db, sbom)

    # Query all vulnerabilities (no pagination)
    all_vulns = (
        db.query(SCAVulnerability)
        .join(SBOMComponent, SCAVulnerability.sbom_component_id == SBOMComponent.id)
        .filter(SCAVulnerability.sbom_id == sbom.id)
        .order_by(SCAVulnerability.severity.desc(), SCAVulnerability.cve_id)
        .all()
    )

    from backend.services.result_scope import usage
    from backend.services.result_integrity import json_object
    scopes = json_object(sbom.sca_diagnostics).get("npm_usage") or {}
    vuln_dicts = []
    for v in all_vulns:
        comp = v.component
        vuln_dicts.append({
            "result_scope": usage(v.raw_match, scopes),
            "cve_id": v.cve_id,
            "advisory_id": v.advisory_id or "",
            "package_name": comp.name if comp else "",
            "package_version": (
                _component_display_version(comp.version, comp.purl)
                if comp else ""
            ),
            "severity": v.severity,
            "ai_priority": v.ai_priority or "",
            "fix_versions": v.fix_versions or "",
            "fix_state": v.fix_state or "",
            "description": v.description or "",
        })

    csv_content = export_cve_csv(vuln_dicts, matching_status=matching if matching != "已完成" else None)
    branch_suffix = f"_{sbom.branch}" if sbom.branch else ""
    suffix = "" if matching == "已完成" else "_匹配未确认"
    filename = f"sca_vulns_{project.name}{branch_suffix}{suffix}.csv"
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=\"liansec-sbom\"; filename*=UTF-8''{quote(filename, safe='')}"},
    )


@router.post("/{project_id}/sca/scan")
async def trigger_sca_scan(
    project_id: int,
    body: SBOMGenerateRequest | None = None,
    background_tasks: BackgroundTasks = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Trigger SCA scan (syft → SBOM → grype) as a scan task."""
    return await _queue_sca_scan(
        project_id=project_id,
        body=body,
        background_tasks=background_tasks,
        db=db,
        user=user,
        entry_point="sca_scan",
    )


async def _queue_sca_scan(
    *,
    project_id: int,
    body: SBOMGenerateRequest | None,
    background_tasks: BackgroundTasks | None,
    db: Session,
    user: User,
    entry_point: str,
):
    _require_sca_write(db, user, project_id, task=True)
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    project = db.query(Project).filter_by(id=project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    if not project.local_path and not project.repo_url:
        raise HTTPException(status_code=400, detail="Project has no local_path or repo_url configured")

    branch = (
        body.branch
        if body and body.branch
        else resolve_default_branch_from_policy(db, project_id) or "main"
    )
    _preflight_sca_quota(db, project_id, entry_point, branch=branch)

    from backend.db.models import ScanTask
    from backend.core.task_dispatcher import dispatch_scan

    task = ScanTask(
        project_id=project_id,
        status="pending",
        trigger_type="api",
        scan_type="sca",
        scan_mode="sca",
        branch=branch,
        triggered_by=user.username,
    )
    try:
        db.add(task)
        db.flush()
        _consume_sca_quota(
            db,
            task=task,
            project_id=project_id,
            user=user,
            entry_point=entry_point,
            branch=branch,
        )
        db.commit()
        db.refresh(task)
    except LicenseBlocked as exc:
        db.rollback()
        raise as_http_exception(exc)
    except Exception:
        db.rollback()
        raise

    scan_request_dict = {
        "project_name": project.name,
        "enable_sast": False,
        "enable_sca": True,
        "scan_mode": "sca",
        "branch": branch,
    }

    dispatch_scan(
        task_id=task.id,
        project_name=project.name,
        scan_request_dict=scan_request_dict,
        background_tasks=background_tasks,
    )

    audit_logger.log(
        action="sca.scan",
        user=user,
        resource_type="project",
        resource_id=str(project_id),
    )

    return {
        "task_id": task.id,
        "branch": branch,
        "message": f"SCA scan queued (scan #{task.id}) for branch '{branch}'",
    }


@router.post("/{project_id}/sca/ai-denoise")
async def trigger_sca_ai_denoise(
    project_id: int,
    body: SBOMGenerateRequest | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Queue SCA AI denoise as a Celery task — processes all HIGH+ vulns in batches."""
    _require_sca_write(db, user, project_id, task=True)
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    branch = body.branch if body else "main"
    sbom = get_latest_sbom(db, project_id, branch=branch)
    if not sbom:
        raise HTTPException(status_code=404, detail="No SBOM found")

    high_plus_count = (
        db.query(SCAVulnerability)
        .filter(
            SCAVulnerability.sbom_id == sbom.id,
            SCAVulnerability.severity.in_(["CRITICAL", "HIGH"]),
        )
        .count()
    )
    if high_plus_count == 0:
        raise HTTPException(status_code=404, detail="No CRITICAL/HIGH vulnerabilities to analyze")
    _preflight_sca_quota(
        db,
        project_id,
        "sca_ai_denoise",
        branch=branch,
        sbom_id=sbom.id,
    )

    # Create a ScanTask to track progress
    project = db.query(Project).filter_by(id=project_id).first()
    task = ScanTask(
        project_id=project_id,
        status="pending",
        trigger_type="api",
        scan_type="sca",
        scan_mode="sca_denoise",
        summary=json.dumps({"sbom_id": sbom.id}),
        branch=branch,
        skill_used="sca-ai-denoise",
        triggered_by=user.username,
        display_name=f"SCA AI Denoise — {project.name if project else ''}/{branch} ({high_plus_count} vulns)",
    )
    try:
        db.add(task)
        db.flush()
        _consume_sca_quota(
            db,
            task=task,
            project_id=project_id,
            user=user,
            entry_point="sca_ai_denoise",
            branch=branch,
            sbom_id=sbom.id,
        )
        db.commit()
        db.refresh(task)
    except LicenseBlocked as exc:
        db.rollback()
        raise as_http_exception(exc)
    except Exception:
        db.rollback()
        raise

    # Queue Celery task
    from backend.tasks.sca_denoise_task import sca_ai_denoise_task
    celery_result = sca_ai_denoise_task.delay(
        task.id, project_id, sbom.id, trace_id=get_trace_id()
    )
    task.celery_task_id = celery_result.id
    db.commit()

    return {
        "task_id": task.id,
        "total_vulns": high_plus_count,
        "branch": branch,
        "message": f"SCA AI denoise queued (task #{task.id}): {high_plus_count} HIGH+ vulnerabilities",
    }


# ====================== Dependency Graph Endpoints ======================


@router.get("/{project_id}/sbom/graph")
async def get_dependency_graph(
    project_id: int,
    branch: str | None = Query(None),
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    """Get dependency graph data (nodes + edges) for the latest SBOM.

    Returns nodes from sbom_components with severity info, and edges from
    dependency_edges.  If no edges exist, returns has_edges=false so the
    frontend can show a degraded view.
    """
    _require_grc_sbom_read(db, principal, project_id)

    sbom = get_latest_sbom(db, project_id, branch=branch)
    if not sbom:
        return {"nodes": [], "edges": [], "stats": {}, "has_edges": False}

    # Get project name for root node label
    project = db.query(Project).filter_by(id=project_id).first()
    project_name = project.name if project else f"project-{project_id}"

    # Load components
    components = db.query(SBOMComponent).filter_by(sbom_id=sbom.id).all()

    # Load edges
    edges = db.query(DependencyEdge).filter_by(sbom_id=sbom.id).all()
    relation_lookup = build_component_relation_lookup(edges, components)
    rel_counts = relation_counts_for_components(components, relation_lookup)
    graph_summary = _graph_summary_payload(sbom, rel_counts)

    # Build component id -> purl mapping for edge serialization
    comp_map: dict[int, SBOMComponent] = {c.id: c for c in components}
    node_relation_payloads = _graph_node_relation_payloads(
        components,
        relation_lookup,
    )

    # Keep scanner severity independent from model remediation priority.
    _, matching, _ = sbom_status(db, sbom)
    complete = matching == "已完成" and bool(sbom.total_components)
    ranks = ("critical", "high", "medium", "low")
    grouped = {}
    for component in components:
        grouped.setdefault(_graph_node_id(component), []).append(component)
    advisories, priorities, ratings = {}, {}, {}
    for cid, identifier, priority, rating in db.query(
        SCAVulnerability.sbom_component_id, SCAVulnerability.cve_id,
        SCAVulnerability.ai_priority, SCAVulnerability.severity,
    ).filter_by(sbom_id=sbom.id):
        if cid not in comp_map:
            continue
        key = _graph_node_id(comp_map[cid])
        advisories.setdefault(key, set()).add(identifier)
        if priority in ("P0", "P1", "P2", "P3"):
            priorities[key] = min(priorities.get(key, priority), priority)
        ratings.setdefault(key, set()).add((rating or "").lower())

    # Build nodes — always add virtual root node first
    nodes = [{
        "id": "root",
        "label": project_name,
        "version": "",
        "is_direct": False,
        "severity": "safe",
        "cve_count": 0,
        "component_id": None,
        "is_root": True,
    }]
    stats = dict.fromkeys(("total", "p0", "p1", "p2", "p3", "safe", "unknown"), 0)
    for node_id, members in grouped.items():
        c = min(members, key=lambda item: item.id)
        cve_count = len(advisories.get(node_id, ()))
        levels = ratings.get(node_id, set())
        if not cve_count:
            cve_count = max(item.vuln_count or 0 for item in members)
            if cve_count:
                levels = {(item.highest_severity or "").lower() for item in members if item.vuln_count}
        uncertain = any(item.version_is_dynamic or not (item.version or "").strip()
                        or item.version.strip().lower() == "unknown" for item in members)
        fallback = "unknown" if cve_count or not complete or uncertain else "safe"
        severity = next((level for level in ranks if level in levels), fallback)
        bucket = f"p{ranks.index(severity)}" if severity in ranks else severity
        stats[bucket] += 1
        stats["total"] += 1

        relation_data = node_relation_payloads[node_id]
        nodes.append({
            "id": node_id,
            "label": c.name,
            "version": c.version,
            "is_direct": relation_data["dependency_relation"] == "direct",
            "dependency_relation": relation_data["dependency_relation"],
            "dependency_evidence": relation_data["dependency_evidence"],
            "resolved_by": c.resolved_by,
            "metadata_confidence": c.metadata_confidence,
            "version_source": c.version_source,
            "version_is_dynamic": bool(c.version_is_dynamic),
            "severity": severity,
            "cve_count": cve_count,
            "ai_priority": priorities.get(node_id),
            "component_id": c.id,
        })

    # Build edges
    edge_list = []
    seen_edges = set()
    for e in edges:
        source_comp = comp_map.get(e.parent_id) if e.parent_id else None
        target_comp = comp_map.get(e.child_id)
        if not target_comp:
            continue

        source_id = _graph_node_id(source_comp) if source_comp else "root"
        target_id = _graph_node_id(target_comp)
        identity = (source_id, target_id, e.relation_source)
        if identity in seen_edges:
            continue
        seen_edges.add(identity)

        edge_list.append({
            "source": source_id,
            "target": target_id,
            "relation_source": e.relation_source,
        })

    return {
        "nodes": nodes,
        "edges": edge_list,
        "sbom_id": sbom.id,
        "branch": sbom.branch,
        "is_historical": False,
        "matching_status": matching,
        "stats": stats,
        "has_edges": len(edge_list) > 0,
        "graph_status": graph_summary["graph_status"],
        "graph_coverage": graph_summary["graph_coverage"],
        "relation_counts": {
            relation: sum(item["dependency_relation"] == relation for item in node_relation_payloads.values())
            for relation in ("direct", "transitive", "unknown")
        },
        "partial_reasons": graph_summary["partial_reasons"],
    }


@router.post("/{project_id}/sbom/upgrade-plan")
async def submit_upgrade_plan(
    project_id: int,
    body: SBOMGenerateRequest | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Submit an async upgrade plan generation task (Celery).

    Phase 5: Checks cache by cache_key = '{sbom_id}:{sca_fix_threshold}'.
    If a completed task with matching cache_key exists, returns cached result
    without dispatching a new Celery task.
    """
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    branch = body.branch if body else "main"
    check_only = body.check_only if body else False
    force = body.force if body else False
    if not check_only:
        _require_sca_write(db, user, project_id, task=True)
    sbom = get_latest_sbom(db, project_id, branch=branch)
    if not sbom:
        if check_only:
            return {"cached": False, "task_id": None, "total_vulns": 0, "branch": branch}
        raise HTTPException(status_code=404, detail="No SBOM found")

    vuln_count = (
        db.query(SCAVulnerability)
        .filter(SCAVulnerability.sbom_id == sbom.id)
        .count()
    )
    if vuln_count == 0:
        raise HTTPException(status_code=404, detail="No vulnerabilities to analyze")

    # [MAJOR-2] Cache check at API layer — key includes sca_fix_threshold
    threshold_setting = db.query(SystemSetting).filter_by(key="sca_fix_threshold").first()
    sca_fix_threshold = threshold_setting.value if threshold_setting else "P1"
    cache_key = f"{sbom.id}:{sca_fix_threshold}"

    # Check cache: find completed upgrade_plan tasks for this project and
    # verify matching cache_key in summary JSON (Python-side for Text column)
    recent_tasks = (
        db.query(ScanTask)
        .filter(
            ScanTask.project_id == project_id,
            ScanTask.scan_mode == "upgrade_plan",
            ScanTask.status == "completed",
        )
        .order_by(ScanTask.id.desc())
        .limit(20)
        .all()
    )
    existing = None
    for t in recent_tasks:
        if t.summary:
            try:
                s = json.loads(t.summary)
                if isinstance(s, dict) and s.get("cache_key") == cache_key:
                    existing = t
                    break
            except (json.JSONDecodeError, TypeError):
                pass

    if existing and not force:
        return {"cached": True, "task_id": existing.id, "total_vulns": vuln_count, "branch": branch}

    # check_only: just report no cached result, do not create a new task
    if check_only:
        return {"cached": False, "task_id": None, "total_vulns": vuln_count, "branch": branch}
    _preflight_sca_quota(
        db,
        project_id,
        "sbom_upgrade_plan",
        branch=branch,
        sbom_id=sbom.id,
    )

    project = db.query(Project).filter_by(id=project_id).first()
    task = ScanTask(
        project_id=project_id,
        status="pending",
        trigger_type="api",
        scan_type="sca",
        scan_mode="upgrade_plan",
        branch=branch,
        skill_used="sca-upgrade-plan",
        triggered_by=user.username,
        display_name=f"SCA Upgrade Plan — {project.name if project else ''}/{branch}",
    )
    try:
        db.add(task)
        db.flush()
        _consume_sca_quota(
            db,
            task=task,
            project_id=project_id,
            user=user,
            entry_point="sbom_upgrade_plan",
            branch=branch,
            sbom_id=sbom.id,
        )
        db.commit()
        db.refresh(task)
    except LicenseBlocked as exc:
        db.rollback()
        raise as_http_exception(exc)
    except Exception:
        db.rollback()
        raise

    from backend.tasks.upgrade_plan_task import upgrade_plan_task
    celery_result = upgrade_plan_task.delay(
        task.id, project_id, sbom.id, trace_id=get_trace_id()
    )
    task.celery_task_id = celery_result.id
    db.commit()

    return {
        "task_id": task.id,
        "cached": False,
        "total_vulns": vuln_count,
        "branch": branch,
    }


@router.get("/{project_id}/sbom/upgrade-plan/{task_id}")
async def get_upgrade_plan_result(
    project_id: int,
    task_id: int,
    branch: str | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Poll upgrade plan task result.

    Phase 5: Returns new schema fields (schema_version, levers, graph_mode,
    generation_timestamp) and is_stale (backend-computed, comparing latest
    sbom_id to task summary sbom_id).
    """
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    task = db.query(ScanTask).filter_by(id=task_id, project_id=project_id).first()
    if not task or task.scan_mode != "upgrade_plan":
        raise HTTPException(status_code=404, detail="Task not found")

    result: dict = {"task_id": task.id, "status": task.status, "progress": task.progress}

    if task.status == "completed" and task.summary:
        try:
            parsed = json.loads(task.summary)
            if isinstance(parsed, dict):
                # Legacy fields (schema_version=1 / flat mode)
                result["recommendations"] = parsed.get("recommendations", [])
                result["total_vulns"] = parsed.get("total_vulns", 0)
                result["ai_generated"] = parsed.get("ai_generated", False)
                # Phase 5 new fields
                result["schema_version"] = parsed.get("schema_version", 1)
                result["levers"] = parsed.get("levers", [])
                result["total_levers"] = parsed.get("total_levers", len(result["levers"]))
                result["graph_mode"] = parsed.get("graph_mode", False)
                result["generation_timestamp"] = parsed.get("generation_timestamp")
                result["cached"] = False

                # [MAJOR-5] is_stale: compare latest SBOM id vs task's sbom_id
                task_sbom_id = parsed.get("sbom_id")
                if task_sbom_id is not None:
                    latest_sbom = get_latest_sbom(db, project_id, branch=branch or task.branch)
                    latest_sbom_id = latest_sbom.id if latest_sbom else None
                    result["is_stale"] = (
                        latest_sbom_id is not None and latest_sbom_id != task_sbom_id
                    )
                else:
                    result["is_stale"] = False
        except (json.JSONDecodeError, TypeError):
            pass
    elif task.status == "failed":
        result["error"] = task.error_message

    return result


@router.get("/{project_id}/sbom/upgrade-plan/{task_id}/export")
async def export_upgrade_plan(
    project_id: int,
    task_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Export upgrade plan as Markdown."""
    accessible = get_user_project_ids(db, current_user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="Forbidden")
    _require_sca_entitlement(db, project_id, "sbom_upgrade_plan_export")

    project = db.query(Project).filter_by(id=project_id).first()
    if not project:
        raise HTTPException(404, "Project not found")

    task = db.query(ScanTask).filter_by(id=task_id, project_id=project_id).first()
    if not task or task.scan_mode != "upgrade_plan":
        raise HTTPException(404, "Task not found")

    if task.status != "completed" or not task.summary:
        raise HTTPException(400, "Upgrade plan not yet completed")

    try:
        plan = json.loads(task.summary)
    except (json.JSONDecodeError, TypeError):
        raise HTTPException(500, "Failed to parse upgrade plan data")

    branch = task.branch or "main"
    md_content = export_upgrade_plan_md(plan, project.name, branch)
    filename = f"upgrade_plan_{project.name}_{branch}.md"
    return Response(
        content=md_content,
        media_type="text/markdown",
        headers={"Content-Disposition": f"attachment; filename=\"liansec-upgrade-plan.md\"; filename*=UTF-8''{quote(filename, safe='')}"},
    )
