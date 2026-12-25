"""MCP Chat Tools.

Provides action-oriented tools for chat interactions:
- retest_vulns: Trigger retest of specific vulnerabilities
- search_components: Search SBOM components across projects (0-day/supply chain)
"""

import json
import logging

from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.mcp.server import mcp
from backend.mcp.auth import (
    get_mcp_user_id,
    get_mcp_user_role,
    get_user_project_ids,
    MCPPermissionError,
)
from backend.core.database import SessionLocal
from backend.db.models import (
    Project,
    ProjectVulnerability,
    ProjectSBOM,
    SBOMComponent,
    ScanTask,
)
from backend.core.version_utils import _version_in_range
from backend.core.audit import audit_logger
from backend.core.task_dispatcher import _check_redis, dispatch_scan

logger = logging.getLogger(__name__)


# -----------------------------------------------------------------------------
# Helper Functions
# -----------------------------------------------------------------------------
def _db_session():
    """Get a database session with proper cleanup."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _error_response(message: str, code: str = "error") -> dict:
    """Return a standardized error response."""
    return {"error": True, "code": code, "message": message}


def _check_project_access(db: Session, user_id: int, project_id: int) -> bool:
    """Check if user has access to a project."""
    accessible_ids = get_user_project_ids(db, user_id)
    return project_id in accessible_ids


# -----------------------------------------------------------------------------
# MCP Tools
# -----------------------------------------------------------------------------

@mcp.tool()
def retest_vulns(
    project_name: str,
    vuln_ids: str = "all_open",
    branch: str = "master",
) -> dict:
    """Retest specific vulnerabilities on a project branch.

    Triggers a retest scan that re-analyzes the specified vulnerabilities.
    Useful for verifying that fixes have been applied or for investigating
    false positives.

    Requires:
    - User role must NOT be "viewer"
    - User must have access to the project
    - Redis must be available

    Args:
        project_name: Name of the project.
        vuln_ids: Either "all_open" to retest all open vulnerabilities,
                  or a comma-separated list of vulnerability IDs.
        branch: Branch name (default: "master").

    Returns:
        Dict with scan_id, project_name, vuln_count, and branch.
    """
    user_id = get_mcp_user_id()
    if not user_id:
        return _error_response("Authentication required", code="unauthorized")

    user_role = get_mcp_user_role()

    # Check role - viewers cannot trigger scans
    if user_role == "viewer":
        return _error_response(
            "Viewer role cannot trigger scans. Requires user, admin, or super_admin role.",
            code="forbidden",
        )

    try:
        with next(_db_session()) as db:
            # Find project by name
            project = db.query(Project).filter_by(name=project_name).first()
            if not project:
                return _error_response(
                    f"Project '{project_name}' not found",
                    code="not_found",
                )

            # Check project access
            if not _check_project_access(db, user_id, project.id):
                return _error_response("No access to this project", code="forbidden")

            # Resolve vulnerability IDs
            if vuln_ids == "all_open":
                open_vulns = (
                    db.query(ProjectVulnerability.id)
                    .filter_by(project_id=project.id, branch=branch, status="open")
                    .all()
                )
                resolved_ids = [v.id for v in open_vulns]
                if not resolved_ids:
                    return _error_response(
                        f"No open vulnerabilities on branch '{branch}'",
                        code="no_vulnerabilities",
                    )
            else:
                # Parse comma-separated IDs
                try:
                    resolved_ids = [int(vid.strip()) for vid in vuln_ids.split(",")]
                except ValueError:
                    return _error_response(
                        f"Invalid vuln_ids format: {vuln_ids}",
                        code="invalid_input",
                    )

            # Check Redis availability
            if not _check_redis():
                return _error_response(
                    "Redis/Celery unavailable. Cannot trigger scan.",
                    code="service_unavailable",
                )

            # Create scan task
            from backend.db.models import User

            user = db.query(User).filter_by(id=user_id).first()
            triggered_by = user.username if user else f"mcp:{user_id}"

            task = ScanTask(
                project_id=project.id,
                status="pending",
                trigger_type="mcp",
                scan_type="sast",
                scan_mode="retest",
                branch=branch,
                retest_vuln_ids=json.dumps(resolved_ids),
                triggered_by=triggered_by,
            )
            db.add(task)
            db.commit()
            db.refresh(task)

            # Dispatch scan
            scan_request_dict = {
                "project_name": project_name,
                "scan_type": "sast",
                "scan_mode": "retest",
                "branch": branch,
                "vuln_ids": resolved_ids,
            }

            try:
                result = dispatch_scan(
                    task_id=task.id,
                    project_name=project_name,
                    scan_request_dict=scan_request_dict,
                )
            except Exception as dispatch_exc:
                # Dispatch failed — mark scan as failed
                task.status = "failed"
                task.error_message = f"Dispatch failed: {dispatch_exc}"
                db.commit()
                return _error_response(f"Scan dispatch failed: {dispatch_exc}")

            if result.get("celery_task_id"):
                task.celery_task_id = result["celery_task_id"]
                db.commit()

            # Write audit log
            audit_logger.log(
                action="vuln.retest",
                resource_type="scan",
                resource_id=str(task.id),
                details={
                    "project_id": project.id,
                    "project_name": project_name,
                    "branch": branch,
                    "vuln_count": len(resolved_ids),
                    "vuln_ids": resolved_ids[:10],  # Limit in audit log
                },
                user=user,
            )

            logger.info(
                "mcp.retest_vulns: scan %d triggered for project %s, %d vulns on %s",
                task.id, project_name, len(resolved_ids), branch,
            )

            return {
                "scan_id": task.id,
                "project_name": project_name,
                "vuln_count": len(resolved_ids),
                "branch": branch,
                "dispatcher": result.get("dispatcher"),
            }

    except MCPPermissionError as e:
        logger.error("mcp.retest_vulns permission denied: %s", e)
        return _error_response(str(e), code="forbidden")
    except Exception as e:
        logger.error("mcp.retest_vulns error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def search_components(
    name: str,
    version: str | None = None,
    min_version: str | None = None,
    max_version: str | None = None,
) -> dict:
    """Search SBOM components across all accessible projects.

    Useful for:
    - 0-day vulnerability investigation (find all projects using a vulnerable package)
    - Supply chain risk assessment
    - Component dependency analysis

    Args:
        name: Package name to search for (case-insensitive, partial match).
        version: Exact version to match (optional).
        min_version: Minimum version (inclusive, optional).
        max_version: Maximum version (inclusive, optional).

    Returns:
        Dict with name, total_matches, and affected_projects list.
        Each affected project includes project_id, project_name, versions, and vuln_count.
    """
    user_id = get_mcp_user_id()
    if not user_id:
        return _error_response("Authentication required", code="unauthorized")

    if not name or not name.strip():
        return _error_response("name parameter is required", code="invalid_input")

    try:
        with next(_db_session()) as db:
            # Get accessible project IDs
            accessible_ids = get_user_project_ids(db, user_id)
            if not accessible_ids:
                return {
                    "name": name,
                    "total_matches": 0,
                    "affected_projects": [],
                }

            # Escape SQL wildcards in name to prevent abuse
            # % and _ are special characters in LIKE patterns
            escaped_name = name.replace("%", "\\%").replace("_", "\\_")

            # Get latest SBOM per accessible project
            latest_sbom_subq = (
                db.query(
                    ProjectSBOM.project_id,
                    func.max(ProjectSBOM.id).label("max_id"),
                )
                .filter(ProjectSBOM.project_id.in_(accessible_ids))
                .group_by(ProjectSBOM.project_id)
                .subquery()
            )

            # Query components matching the name pattern
            q = (
                db.query(SBOMComponent, ProjectSBOM.project_id, ProjectSBOM.branch)
                .join(ProjectSBOM, SBOMComponent.sbom_id == ProjectSBOM.id)
                .join(latest_sbom_subq, ProjectSBOM.id == latest_sbom_subq.c.max_id)
                .filter(SBOMComponent.name.ilike(f"%{escaped_name}%", escape="\\"))
            )

            # Filter by exact version if specified
            if version:
                q = q.filter(SBOMComponent.version == version)

            all_results = q.all()

            # Apply version range filter (in Python since _version_in_range uses packaging.version)
            if min_version or max_version:
                all_results = [
                    (c, pid, br) for c, pid, br in all_results
                    if c.version and _version_in_range(c.version, min_version, max_version)
                ]

            if not all_results:
                return {
                    "name": name,
                    "version_filter": version or f"{min_version or '*'} ~ {max_version or '*'}",
                    "total_matches": 0,
                    "affected_projects": [],
                }

            # Build project lookup
            project_ids = list(set(pid for _, pid, _ in all_results))
            projects_map = {
                p.id: p.name
                for p in db.query(Project).filter(Project.id.in_(project_ids)).all()
            } if project_ids else {}

            # Summarize affected projects
            project_info: dict[int, dict] = {}
            for comp, pid, branch in all_results:
                if pid not in project_info:
                    project_info[pid] = {
                        "project_id": pid,
                        "project_name": projects_map.get(pid, "?"),
                        "branches": set(),
                        "versions": set(),
                        "vuln_count": 0,
                    }
                project_info[pid]["branches"].add(branch)
                project_info[pid]["versions"].add(comp.version or "?")
                project_info[pid]["vuln_count"] += comp.vuln_count or 0

            # Format output
            affected = []
            for info in sorted(project_info.values(), key=lambda x: x["vuln_count"], reverse=True):
                affected.append({
                    "project_id": info["project_id"],
                    "project_name": info["project_name"],
                    "branches": sorted(info["branches"]),
                    "versions": sorted(info["versions"]),
                    "vuln_count": info["vuln_count"],
                })

            logger.info(
                "mcp.search_components: found %d matches for '%s' across %d projects",
                len(all_results), name, len(affected),
            )

            return {
                "name": name,
                "version_filter": version or f"{min_version or '*'} ~ {max_version or '*'}",
                "total_matches": len(all_results),
                "affected_projects": affected,
            }

    except Exception as e:
        logger.error("mcp.search_components error: %s", e)
        return _error_response(str(e))
