"""MCP Platform Observation Tools.

Provides read-only access to projects, scans, and vulnerabilities for
observability and diagnostic purposes.
"""

import logging
from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.mcp.server import mcp
from backend.mcp.auth import (
    get_mcp_user_id,
    get_mcp_user_role,
    get_user_project_ids,
    check_permission,
    MCPPermissionError,
)
from backend.core.database import SessionLocal
from backend.db.models import (
    Project,
    ScanTask,
    ProjectVulnerability,
    ScanFinding,
    VulnSnapshot,
)
from backend.core.task_dispatcher import _check_redis
from backend.core.audit import audit_logger

logger = logging.getLogger(__name__)

_DEFAULT_LIST_LIMIT = 10
_MAX_LIST_LIMIT = 20
_MAX_TEXT_LEN = 240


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


def _safe_limit(limit: int | None, *, default: int = _DEFAULT_LIST_LIMIT) -> int:
    """Bound legacy platform tool list sizes for MCP transport stability."""
    try:
        value = int(limit) if limit is not None else default
    except (TypeError, ValueError):
        value = default
    return max(1, min(value, _MAX_LIST_LIMIT))


def _safe_offset(offset: int | None) -> int:
    try:
        value = int(offset) if offset is not None else 0
    except (TypeError, ValueError):
        value = 0
    return max(0, value)


def _short(value, max_len: int = _MAX_TEXT_LEN):
    if value is None:
        return None
    text = str(value)
    if len(text) <= max_len:
        return text
    return text[:max_len] + "...[truncated]"


def _list_metadata(total: int, offset: int, limit: int, requested_limit: int | None) -> dict:
    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "requested_limit": requested_limit,
        "truncated": total > offset + limit,
    }


def _serialize_project(project: Project) -> dict:
    """Serialize a Project to compact MCP-safe dict."""
    return {
        "id": project.id,
        "name": _short(project.name, 120),
        "project_type": project.project_type,
        "language": project.language,
        "framework": project.framework,
        "is_active": project.is_active,
        "created_at": project.created_at.isoformat() if project.created_at else None,
    }


def _serialize_scan(scan: ScanTask) -> dict:
    """Serialize a ScanTask to compact MCP-safe dict."""
    result = {
        "id": scan.id,
        "project_id": scan.project_id,
        "status": scan.status,
        "scan_type": scan.scan_type,
        "scan_mode": scan.scan_mode,
        "display_name": _short(scan.display_name, 120),
        "branch": scan.branch,
        "trigger_type": scan.trigger_type,
        "triggered_by": scan.triggered_by,
        "progress": scan.progress,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "duration_ms": scan.duration_ms,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }
    if scan.error_message:
        result["has_error"] = True
        result["error_summary"] = _short(scan.error_message)
    return result


def _serialize_vulnerability(pv: ProjectVulnerability) -> dict:
    """Serialize a ProjectVulnerability to compact MCP-safe dict."""
    return {
        "id": pv.id,
        "project_id": pv.project_id,
        "branch": pv.branch,
        "status": pv.status,
        "severity": pv.severity,
        "adjusted_severity": pv.adjusted_severity,
        "title": _short(pv.title),
        "file_path": _short(pv.file_path),
        "cwe_id": pv.cwe_id,
        "cve_id": pv.cve_id,
        "advisory_id": pv.advisory_id,
        "package_name": _short(pv.package_name, 160),
        "package_version": _short(pv.package_version, 80),
        "source": pv.source,
        "source_class": pv.source_class,
        "is_fp": pv.is_fp,
        "first_seen_at": pv.first_seen_at.isoformat() if pv.first_seen_at else None,
        "last_seen_at": pv.last_seen_at.isoformat() if pv.last_seen_at else None,
        "fixed_at": pv.fixed_at.isoformat() if pv.fixed_at else None,
    }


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
def list_projects(limit: int = _DEFAULT_LIST_LIMIT, offset: int = 0) -> dict:
    """List projects visible to the current user.

    Args:
        limit: Maximum number of projects to return (default: 10, capped at 20).
        offset: Number of projects to skip for pagination (default: 0).

    Returns:
        Dict with "items" (list of projects) and "total" (count).

    Each project includes compact fields only; use get_project(id) for details.
    """
    user_id = get_mcp_user_id()
    if not user_id:
        # Return empty results for unauthenticated (graceful handling)
        return {"items": [], "total": 0}

    try:
        requested_limit = limit
        limit = _safe_limit(limit)
        offset = _safe_offset(offset)
        with next(_db_session()) as db:
            accessible_ids = get_user_project_ids(db, user_id)
            if not accessible_ids:
                return {"items": [], "total": 0}

            query = (
                db.query(Project)
                .filter(Project.id.in_(accessible_ids))
                .filter(Project.is_active == True)
            )

            total = query.count()

            items = (
                query.order_by(Project.created_at.desc())
                .limit(limit)
                .offset(offset)
                .all()
            )

            result = {
                "items": [_serialize_project(p) for p in items],
            }
            result.update(_list_metadata(total, offset, limit, requested_limit))
            return result
    except Exception as e:
        logger.error("mcp.list_projects error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def get_project(id: int) -> dict:
    """Get detailed information about a project.

    Includes scan counts, vulnerability counts, and recent activity.

    Args:
        id: Project ID.

    Returns:
        Project details with statistics, or error dict if not found or no access.
    """
    user_id = get_mcp_user_id()
    if not user_id:
        # Return empty results for unauthenticated (graceful handling)
        return {"items": [], "total": 0}

    try:
        with next(_db_session()) as db:
            # Check access
            if not _check_project_access(db, user_id, id):
                return _error_response("No access to this project", code="forbidden")

            project = db.query(Project).filter_by(id=id).first()
            if not project:
                return _error_response(f"Project {id} not found", code="not_found")

            # Scan counts
            total_scans = db.query(ScanTask).filter_by(project_id=id).count()
            completed_scans = (
                db.query(ScanTask)
                .filter_by(project_id=id, status="completed")
                .count()
            )
            failed_scans = (
                db.query(ScanTask)
                .filter_by(project_id=id, status="failed")
                .count()
            )

            # Vulnerability counts (all branches)
            open_vulns = (
                db.query(ProjectVulnerability)
                .filter_by(project_id=id, status="open")
                .count()
            )

            # Get latest snapshot for main/master branch
            latest_snapshot = (
                db.query(VulnSnapshot)
                .filter_by(project_id=id)
                .order_by(VulnSnapshot.created_at.desc())
                .first()
            )

            result = _serialize_project(project)
            result.update({
                "statistics": {
                    "total_scans": total_scans,
                    "completed_scans": completed_scans,
                    "failed_scans": failed_scans,
                    "open_vulnerabilities": open_vulns,
                },
                "latest_snapshot": {
                    "open_total": latest_snapshot.open_total if latest_snapshot else 0,
                    "new_count": latest_snapshot.new_count if latest_snapshot else 0,
                    "fixed_count": latest_snapshot.fixed_count if latest_snapshot else 0,
                    "critical_count": latest_snapshot.critical_count if latest_snapshot else 0,
                    "high_count": latest_snapshot.high_count if latest_snapshot else 0,
                    "medium_count": latest_snapshot.medium_count if latest_snapshot else 0,
                    "low_count": latest_snapshot.low_count if latest_snapshot else 0,
                    "created_at": latest_snapshot.created_at.isoformat() if latest_snapshot and latest_snapshot.created_at else None,
                } if latest_snapshot else None,
            })
            return result
    except Exception as e:
        logger.error("mcp.get_project error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def list_scans(
    project_id: int | None = None,
    status: str | None = None,
    limit: int = _DEFAULT_LIST_LIMIT,
    offset: int = 0,
) -> dict:
    """List scans with optional filtering.

    Args:
        project_id: Filter by project ID (requires access check).
        status: Filter by status (pending/running/completed/failed/cancelled).
        limit: Maximum number of scans to return (default: 10, capped at 20).
        offset: Number of scans to skip for pagination (default: 0).

    Returns:
        Dict with "items" (list of scans) and "total" (count).
    """
    user_id = get_mcp_user_id()
    if not user_id:
        # Return empty results for unauthenticated (graceful handling)
        return {"items": [], "total": 0}

    try:
        requested_limit = limit
        limit = _safe_limit(limit)
        offset = _safe_offset(offset)
        with next(_db_session()) as db:
            # Build base query
            query = db.query(ScanTask)

            # Filter by project if specified
            if project_id is not None:
                if not _check_project_access(db, user_id, project_id):
                    return _error_response("No access to this project", code="forbidden")
                query = query.filter(ScanTask.project_id == project_id)
            else:
                # No project_id specified — restrict to user's accessible projects
                accessible_ids = get_user_project_ids(db, user_id)
                if not accessible_ids:
                    return {"items": [], "total": 0}
                query = query.filter(ScanTask.project_id.in_(accessible_ids))

            # Filter by status if specified
            if status:
                valid_statuses = ["pending", "running", "completed", "failed", "cancelled"]
                if status not in valid_statuses:
                    return _error_response(
                        f"Invalid status. Valid values: {', '.join(valid_statuses)}",
                        code="invalid_input",
                    )
                query = query.filter(ScanTask.status == status)

            # Get total count
            total = query.count()

            # Get paginated results
            items = (
                query.order_by(ScanTask.created_at.desc())
                .limit(limit)
                .offset(offset)
                .all()
            )

            result = {
                "items": [_serialize_scan(s) for s in items],
            }
            result.update(_list_metadata(total, offset, limit, requested_limit))
            return result
    except Exception as e:
        logger.error("mcp.list_scans error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def get_scan(id: int) -> dict:
    """Get detailed information about a scan including findings summary.

    Args:
        id: Scan task ID.

    Returns:
        Scan details with findings summary, or error dict if not found or no access.
    """
    user_id = get_mcp_user_id()
    if not user_id:
        # Return empty results for unauthenticated (graceful handling)
        return {"items": [], "total": 0}

    try:
        with next(_db_session()) as db:
            scan = db.query(ScanTask).filter_by(id=id).first()
            if not scan:
                return _error_response(f"Scan {id} not found", code="not_found")

            # Check project access
            if not _check_project_access(db, user_id, scan.project_id):
                return _error_response("No access to this scan's project", code="forbidden")

            # Get findings summary
            findings = db.query(ScanFinding).filter_by(scan_task_id=id).all()
            findings_summary = {
                "total": len(findings),
                "by_severity": {
                    "CRITICAL": sum(1 for f in findings if f.severity == "CRITICAL"),
                    "HIGH": sum(1 for f in findings if f.severity == "HIGH"),
                    "MEDIUM": sum(1 for f in findings if f.severity == "MEDIUM"),
                    "LOW": sum(1 for f in findings if f.severity == "LOW"),
                    "INFO": sum(1 for f in findings if f.severity == "INFO"),
                },
                "by_source": {
                    "ai": sum(1 for f in findings if f.source == "ai"),
                    "semgrep": sum(1 for f in findings if f.source == "semgrep"),
                    "gitleaks": sum(1 for f in findings if f.source == "gitleaks"),
                    "grype": sum(1 for f in findings if f.source == "grype"),
                },
            }

            # Parse summary JSON if available
            scan_summary = {}
            if scan.summary:
                import json
                try:
                    scan_summary = json.loads(scan.summary)
                except json.JSONDecodeError:
                    pass

            result = _serialize_scan(scan)
            result.update({
                "findings_summary": findings_summary,
                "summary": scan_summary,
            })
            return result
    except Exception as e:
        logger.error("mcp.get_scan error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def list_vulnerabilities(
    project_id: int,
    severity: str | None = None,
    status: str | None = None,
    limit: int = _DEFAULT_LIST_LIMIT,
    offset: int = 0,
) -> dict:
    """List project vulnerabilities with optional filtering.

    Args:
        project_id: Project ID (required).
        severity: Filter by severity (CRITICAL/HIGH/MEDIUM/LOW).
        status: Filter by status (open/fixed/suppressed/accepted_risk).
        limit: Maximum number of vulnerabilities to return (default: 10, capped at 20).
        offset: Number of vulnerabilities to skip for pagination (default: 0).

    Returns:
        Dict with "items" (list of vulnerabilities) and "total" (count).
    """
    user_id = get_mcp_user_id()
    if not user_id:
        # Return empty results for unauthenticated (graceful handling)
        return {"items": [], "total": 0}

    try:
        requested_limit = limit
        limit = _safe_limit(limit)
        offset = _safe_offset(offset)
        with next(_db_session()) as db:
            # Check project access
            if not _check_project_access(db, user_id, project_id):
                return _error_response("No access to this project", code="forbidden")

            # Build base query
            query = db.query(ProjectVulnerability).filter_by(project_id=project_id)

            # Filter by severity if specified
            if severity:
                valid_severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
                if severity not in valid_severities:
                    return _error_response(
                        f"Invalid severity. Valid values: {', '.join(valid_severities)}",
                        code="invalid_input",
                    )
                query = query.filter(ProjectVulnerability.severity == severity)

            # Filter by status if specified
            if status:
                valid_statuses = ["open", "fixed", "suppressed", "accepted_risk"]
                if status not in valid_statuses:
                    return _error_response(
                        f"Invalid status. Valid values: {', '.join(valid_statuses)}",
                        code="invalid_input",
                    )
                query = query.filter(ProjectVulnerability.status == status)

            # Get total count
            total = query.count()

            # Get paginated results
            items = (
                query.order_by(
                    func.coalesce(ProjectVulnerability.severity, "").desc(),
                    ProjectVulnerability.created_at.desc(),
                )
                .limit(limit)
                .offset(offset)
                .all()
            )

            result = {
                "items": [_serialize_vulnerability(v) for v in items],
            }
            result.update(_list_metadata(total, offset, limit, requested_limit))
            return result
    except Exception as e:
        logger.error("mcp.list_vulnerabilities error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def trigger_scan(project_id: int, scan_type: str = "sast") -> dict:
    """Trigger a new security scan for a project.

    Requires:
    - User role must NOT be "viewer"
    - User must have access to the project
    - Redis must be available

    Args:
        project_id: Project ID to scan.
        scan_type: Scan type (sast/sca/both; legacy ai/tool accepted).

    Returns:
        Dict with scan task ID and status, or error dict if validation fails.
    """
    user_id = get_mcp_user_id()
    if not user_id:
        # Return empty results for unauthenticated (graceful handling)
        return {"items": [], "total": 0}

    user_role = get_mcp_user_role()

    # Check role - viewers cannot trigger scans
    if user_role == "viewer":
        return _error_response(
            "Viewer role cannot trigger scans. Requires user, admin, or super_admin role.",
            code="forbidden",
        )

    # Validate scan_type
    aliases = {"ai": "sast", "tool": "sca"}
    scan_type = aliases.get(scan_type, scan_type)
    valid_scan_types = ["sast", "sca", "both"]
    if scan_type not in valid_scan_types:
        return _error_response(
            f"Invalid scan_type. Valid values: {', '.join(valid_scan_types)}",
            code="invalid_input",
        )

    try:
        with next(_db_session()) as db:
            # Get project and check access
            project = db.query(Project).filter_by(id=project_id).first()
            if not project:
                return _error_response(f"Project {project_id} not found", code="not_found")

            if not _check_project_access(db, user_id, project_id):
                return _error_response("No access to this project", code="forbidden")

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

            scan = ScanTask(
                project_id=project_id,
                status="pending",
                trigger_type="mcp",
                scan_type=scan_type,
                scan_mode="full",
                branch="main",  # Default branch for MCP-triggered scans
                triggered_by=triggered_by,
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)

            # Dispatch scan — if this fails, mark scan as failed (not orphaned)
            from backend.core.task_dispatcher import dispatch_scan

            scan_request_dict = {
                "project_name": project.name,
                "scan_type": scan_type,
                "scan_mode": "full",
                "branch": "main",
            }

            try:
                result = dispatch_scan(
                    task_id=scan.id,
                    project_name=project.name,
                    scan_request_dict=scan_request_dict,
                )
            except Exception as dispatch_exc:
                # Dispatch failed — mark scan as failed instead of leaving orphaned
                scan.status = "failed"
                scan.error_message = f"Dispatch failed: {dispatch_exc}"
                db.commit()
                return _error_response(f"Scan dispatch failed: {dispatch_exc}")

            if result.get("celery_task_id"):
                scan.celery_task_id = result["celery_task_id"]
                db.commit()

            # Write audit log
            audit_logger.log(
                action="scan.trigger",
                resource_type="scan",
                resource_id=str(scan.id),
                details={
                    "project_id": project_id,
                    "project_name": project.name,
                    "scan_type": scan_type,
                    "triggered_by": triggered_by,
                    "dispatcher": result.get("dispatcher"),
                },
                user=user,
            )

            logger.info("mcp.trigger_scan: scan %d triggered for project %d by user %d",
                       scan.id, project_id, user_id)

            return {
                "scan_id": scan.id,
                "status": "pending",
                "dispatcher": result.get("dispatcher"),
                "celery_task_id": result.get("celery_task_id"),
                "message": f"Scan {scan.id} queued via {result.get('dispatcher')}",
            }
    except MCPPermissionError as e:
        logger.error("mcp.trigger_scan permission denied: %s", e)
        return _error_response(str(e), code="forbidden")
    except Exception as e:
        logger.error("mcp.trigger_scan error: %s", e)
        return _error_response(str(e))
