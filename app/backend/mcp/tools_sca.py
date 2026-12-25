"""MCP tools for SCA dependency graph, upgrade plan, and CVE search."""

import logging
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.mcp.server import mcp
from backend.mcp.auth import get_mcp_user_id, get_user_project_ids
from backend.core.database import SessionLocal
from backend.db.models import (
    ProjectSBOM, SBOMComponent, SCAVulnerability,
    DependencyEdge,
)
from backend.services.dependency_relation import (
    DependencyRelation,
    build_component_relation_lookup,
    component_relation_for,
    relation_counts_for_components,
)

logger = logging.getLogger(__name__)

MAX_LIMIT = 500


def _db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _error_response(message: str, code: str = "error") -> dict:
    return {"error": True, "code": code, "message": message}


def _check_project_access(db: Session, project_id: int) -> bool:
    """Verify MCP user has access to the project."""
    user_id = get_mcp_user_id()
    if not user_id:
        return False
    accessible = get_user_project_ids(db, int(user_id))
    return project_id in accessible


def _get_latest_sbom(db: Session, project_id: int) -> ProjectSBOM | None:
    """Get the most recent SBOM for a project."""
    return (
        db.query(ProjectSBOM)
        .filter_by(project_id=project_id)
        .order_by(ProjectSBOM.created_at.desc())
        .first()
    )


@mcp.tool()
def get_dependency_graph(
    project_id: int,
    max_depth: int = 3,
) -> dict:
    """Get the dependency graph (nodes + edges) for a project's SBOM.

    Args:
        project_id: Project ID.
        max_depth: Maximum dependency depth to return (default: 3).

    Returns:
        Dict with "edges" (parent->child relationships) and "stats" (counts).
    """
    try:
        with next(_db_session()) as db:
            if not _check_project_access(db, project_id):
                return _error_response("No access to project", code="forbidden")

            sbom = _get_latest_sbom(db, project_id)
            if not sbom:
                return {
                    "edges": [],
                    "stats": {
                        "total": 0,
                        "edge_total": 0,
                        "returned_edge_total": 0,
                        "total_components": 0,
                        "relation_total": 0,
                        "relation_counts": {
                            "direct": 0,
                            "transitive": 0,
                            "unknown": 0,
                        },
                        "direct": 0,
                        "transitive": 0,
                        "unknown": 0,
                    },
                }

            edges = (
                db.query(DependencyEdge)
                .filter(DependencyEdge.sbom_id == sbom.id, DependencyEdge.depth <= max_depth)
                .all()
            )
            all_edges = (
                db.query(DependencyEdge)
                .filter(DependencyEdge.sbom_id == sbom.id)
                .all()
            )
            all_components = db.query(SBOMComponent).filter_by(sbom_id=sbom.id).all()
            relation_lookup = build_component_relation_lookup(
                all_edges,
                all_components,
            )
            counts = relation_counts_for_components(all_components, relation_lookup)

            # Build component name lookup
            comp_ids = set()
            for e in edges:
                if e.parent_id:
                    comp_ids.add(e.parent_id)
                comp_ids.add(e.child_id)
            comps = (
                {c.id: c for c in all_components if c.id in comp_ids}
                if comp_ids else {}
            )

            def _serialize_edge(edge: DependencyEdge) -> dict:
                parent_comp = comps.get(edge.parent_id) if edge.parent_id else None
                child_comp = comps.get(edge.child_id)
                relation = (
                    component_relation_for(child_comp, relation_lookup)
                    if child_comp
                    else DependencyRelation.UNKNOWN
                )
                return {
                    "parent": parent_comp.name if parent_comp else None,
                    "parent_version": parent_comp.version if parent_comp else None,
                    "child": child_comp.name if child_comp else f"comp-{edge.child_id}",
                    "child_version": child_comp.version if child_comp else None,
                    "depth": edge.depth,
                    "scope": edge.rel_type,
                    "relation_source": edge.relation_source,
                    "is_direct": relation.value == "direct",
                    "dependency_relation": relation.value,
                }

            return {
                "edges": [_serialize_edge(e) for e in edges],
                "stats": {
                    "total": len(edges),
                    "edge_total": len(all_edges),
                    "returned_edge_total": len(edges),
                    "total_components": len(all_components),
                    "relation_total": sum(counts.values()),
                    "relation_counts": counts,
                    "direct": counts["direct"],
                    "transitive": counts["transitive"],
                    "unknown": counts["unknown"],
                },
            }
    except Exception as e:
        logger.error("mcp.get_dependency_graph error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def get_upgrade_plan(
    project_id: int,
    component_name: str | None = None,
) -> dict:
    """Get or trigger a graph-aware upgrade plan for a project's dependencies.

    Args:
        project_id: Project ID.
        component_name: Optional component name to filter the upgrade chain.

    Returns:
        Dict with "levers" (upgrade actions) and "summary".
    """
    try:
        with next(_db_session()) as db:
            if not _check_project_access(db, project_id):
                return _error_response("No access to project", code="forbidden")

            sbom = _get_latest_sbom(db, project_id)
            if not sbom:
                return _error_response("No SBOM found. Run SCA scan first.", code="no_sbom")

            # Query vulnerable components with fix available
            query = (
                db.query(SCAVulnerability, SBOMComponent)
                .join(SBOMComponent, SCAVulnerability.sbom_component_id == SBOMComponent.id)
                .filter(SCAVulnerability.sbom_id == sbom.id)
            )

            if component_name:
                query = query.filter(SBOMComponent.name.ilike(f"%{component_name}%"))

            vulns = query.order_by(SCAVulnerability.severity.desc()).all()

            levers = []
            for vuln, comp in vulns:
                fix_versions = None
                if vuln.fix_versions:
                    try:
                        import json
                        fix_versions = json.loads(vuln.fix_versions)
                    except (json.JSONDecodeError, TypeError):
                        fix_versions = [vuln.fix_versions]

                levers.append({
                    "component": comp.name,
                    "current_version": comp.version,
                    "target_version": fix_versions[0] if fix_versions else None,
                    "cve_id": vuln.cve_id,
                    "severity": vuln.severity,
                    "fix_state": vuln.fix_state,
                    "is_direct": comp.is_direct,
                    "ai_priority": vuln.ai_priority,
                })

            return {
                "levers": levers,
                "total": len(levers),
                "summary": (
                    f"{len(levers)} vulnerable components found"
                    + (f" matching '{component_name}'" if component_name else "")
                ),
            }
    except Exception as e:
        logger.error("mcp.get_upgrade_plan error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def search_cves(
    project_id: int,
    keyword: str,
    limit: int = 50,
) -> dict:
    """Search CVEs across a project's SBOM vulnerabilities.

    Matches on cve_id, description, or component name.

    Args:
        project_id: Project ID.
        keyword: Search keyword (matches cve_id, description, component name).
        limit: Maximum results (default: 50, max: 500).

    Returns:
        Dict with "items" (matched CVEs) and "total" count.
    """
    if limit < 1 or limit > MAX_LIMIT:
        return _error_response(f"Limit must be between 1 and {MAX_LIMIT}", code="invalid_input")
    if not keyword or len(keyword.strip()) < 2:
        return _error_response("Keyword must be at least 2 characters", code="invalid_input")

    try:
        with next(_db_session()) as db:
            if not _check_project_access(db, project_id):
                return _error_response("No access to project", code="forbidden")

            sbom = _get_latest_sbom(db, project_id)
            if not sbom:
                return {"items": [], "total": 0}

            pattern = f"%{keyword}%"
            query = (
                db.query(SCAVulnerability, SBOMComponent)
                .join(SBOMComponent, SCAVulnerability.sbom_component_id == SBOMComponent.id)
                .filter(
                    SCAVulnerability.sbom_id == sbom.id,
                    or_(
                        SCAVulnerability.cve_id.ilike(pattern),
                        SCAVulnerability.description.ilike(pattern),
                        SBOMComponent.name.ilike(pattern),
                    ),
                )
            )

            total = query.count()
            rows = query.order_by(SCAVulnerability.severity.desc()).limit(limit).all()

            return {
                "items": [
                    {
                        "cve_id": vuln.cve_id,
                        "severity": vuln.severity,
                        "component": comp.name,
                        "version": comp.version,
                        "description": (vuln.description or "")[:300],
                        "fix_state": vuln.fix_state,
                        "ai_priority": vuln.ai_priority,
                    }
                    for vuln, comp in rows
                ],
                "total": total,
            }
    except Exception as e:
        logger.error("mcp.search_cves error: %s", e)
        return _error_response(str(e))
