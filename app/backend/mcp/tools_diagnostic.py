"""MCP Diagnostic Tools.

Provides diagnostic and log analysis capabilities for troubleshooting.
"""

import logging
import re
from datetime import datetime, timezone, timedelta
from typing import Optional

from backend.mcp.server import mcp
from fastapi import HTTPException

from backend.mcp.auth import (
    get_mcp_user_id,
    get_user_project_ids,
)
from backend.core.database import SessionLocal
from backend.core.config import config
from backend.core.diagnostic import (
    _get_log_dir,
    _parse_log_lines,
    _filter_logs,
    _redact_message,
    _serialize_request_error,
    _serialize_audit_log,
    _get_system_info,
    BACKEND_LOG_FILE,
    WORKER_LOG_FILE,
)
from backend.db.models import (
    RequestError,
    AuditLog,
    ScanTask,
    VulnTest,
)
from backend.services.package_credential_resolver import (
    redact_package_secret_payload,
    redact_package_secret_text,
)

logger = logging.getLogger(__name__)

# Constants
TRACE_ID_MAX_LENGTH = 64
TRACE_ID_PATTERN = re.compile(r"^[a-zA-Z0-9-]{1,64}$")
MAX_LIMIT = 500
DEFAULT_SINCE_HOURS = 24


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


def _mcp_user(db, user_id: int):
    from backend.db.models import User
    return db.query(User).filter_by(id=user_id).first()


def _can_read_global_diagnostics(db) -> bool:
    user_id = get_mcp_user_id()
    user = _mcp_user(db, user_id) if user_id is not None else None
    return bool(user and user.is_active and user.username == config.SUPER_ADMIN_USERNAME)


def _global_diagnostic_denied() -> dict:
    return _error_response("Super administrator access required", code="forbidden")


def _parse_datetime(dt_str: Optional[str]) -> Optional[datetime]:
    """Parse ISO 8601 datetime string.

    Accepts both naive and timezone-aware formats.
    Returns naive UTC datetime.
    """
    if not dt_str:
        return None
    try:
        dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
        # Convert to naive UTC for comparison
        if dt.tzinfo is not None:
            return dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        return None


def _redact_aggressive(message: str) -> str:
    """Aggressive redaction for diagnostic exports.

    Redacts:
    - Stack traces (file paths, line numbers)
    - IP addresses
    - Database connection strings
    - Any remaining sensitive patterns
    """
    redacted = _redact_message(message)

    # Redact stack traces: /path/to/file.py:123
    redacted = re.sub(
        r'/[^\s:]+?/[^:\s]+\.py:\d+',
        '<redacted-file>.py:<redacted-line>',
        redacted,
    )

    # Redact IP addresses (basic pattern)
    redacted = re.sub(
        r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
        '<redacted-ip>',
        redacted,
    )

    # Redact connection strings (postgresql://, sqlite://, redis://)
    redacted = re.sub(
        r'(postgresql|sqlite|redis)://[^\s"\']+',
        r'\1://***',
        redacted,
    )

    return redact_package_secret_payload(redacted)


def _redact_package_payload(payload):
    """Recursively redact package-manager credentials from MCP diagnostics."""
    return redact_package_secret_payload(payload)


# -----------------------------------------------------------------------------
# MCP Tools
# -----------------------------------------------------------------------------

@mcp.tool()
def query_errors(
    project_id: int | None = None,
    since: str | None = None,
    until: str | None = None,
    status_code: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """Query request errors with optional filtering.

    Args:
        project_id: Filter by project ID (not currently indexed, full table scan).
        since: ISO 8601 datetime string for lower bound.
        until: ISO 8601 datetime string for upper bound.
        status_code: Filter by HTTP status code.
        limit: Maximum errors to return (default: 50, max: 500).
        offset: Number of errors to skip for pagination (default: 0).

    Returns:
        Dict with "items" (error summaries) and "total" (count).
        Error summaries exclude full details_json.
    """
    # Validate limit
    if limit < 1 or limit > MAX_LIMIT:
        return _error_response(
            f"Limit must be between 1 and {MAX_LIMIT}",
            code="invalid_input",
        )

    # Parse datetimes
    since_dt = _parse_datetime(since)
    until_dt = _parse_datetime(until)

    # Default time window: last 24 hours
    if since_dt is None:
        since_dt = datetime.utcnow() - timedelta(hours=DEFAULT_SINCE_HOURS)

    try:
        with next(_db_session()) as db:
            if not _can_read_global_diagnostics(db):
                return _global_diagnostic_denied()
            # Build base query with mandatory time window
            query = db.query(RequestError).filter(RequestError.created_at >= since_dt)

            # Apply optional filters
            if until_dt is not None:
                query = query.filter(RequestError.created_at <= until_dt)
            if status_code is not None:
                query = query.filter(RequestError.status_code == status_code)

            # Note: project_id filter is not currently available on RequestError table
            # If project_id is provided, we'll need to join or note limitation
            if project_id is not None:
                # RequestError doesn't have project_id, so we can't filter by it
                logger.warning(
                    "query_errors: project_id filter not supported "
                    "(RequestError has no project_id)"
                )

            # Get total count
            total = query.count()

            # Get paginated results
            rows = (
                query.order_by(RequestError.created_at.desc())
                .limit(limit)
                .offset(offset)
                .all()
            )

            # Serialize without full details_json
            items = []
            for row in rows:
                item = {
                    "id": row.id,
                    "trace_id": row.trace_id,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                    "user_id": row.user_id,
                    "route": row.route,
                    "method": row.method,
                    "status_code": row.status_code,
                    "exception_class": row.exception_class,
                    "brief_message": redact_package_secret_text(
                        row.brief_message
                    ) if row.brief_message is not None else None,
                    "celery_task_id": row.celery_task_id,
                    "source": row.source,
                }
                items.append(item)

            return {
                "items": items,
                "total": total,
                "offset": offset,
                "limit": limit,
            }
    except Exception as e:
        logger.error("mcp.query_errors error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def read_logs(
    trace_id: str | None = None,
    module: str | None = None,
    level: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    """Read and filter JSONL log files.

    Args:
        trace_id: Filter by exact trace_id match.
        module: Fuzzy match on logger name (e.g., "reconciler").
        level: Minimum log level (DEBUG/INFO/WARNING/ERROR/CRITICAL).
        since: ISO 8601 datetime string for lower bound.
        until: ISO 8601 datetime string for upper bound.
        limit: Maximum log entries to return (default: 100, max: 500).
        offset: Number of entries to skip (default: 0).

    Returns:
        Dict with "items" (log entries) and "total" (count).
        Messages are redacted using _redact_message().
    """
    # Validate limit
    if limit < 1 or limit > MAX_LIMIT:
        return _error_response(
            f"Limit must be between 1 and {MAX_LIMIT}",
            code="invalid_input",
        )

    # Validate trace_id format (max 64 chars, matches middleware pattern)
    if trace_id and len(trace_id) > TRACE_ID_MAX_LENGTH:
        return _error_response(
            "Invalid trace_id. Must be 64 characters or less.",
            code="invalid_input",
        )

    # Validate level if provided
    valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
    if level and level.upper() not in valid_levels:
        return _error_response(
            f"Invalid level. Valid values: {', '.join(valid_levels)}",
            code="invalid_input",
        )

    # Parse datetimes to aware UTC
    since_dt = _parse_datetime(since)
    if since_dt and since_dt.tzinfo is None:
        since_dt = since_dt.replace(tzinfo=timezone.utc)
    until_dt = _parse_datetime(until)
    if until_dt and until_dt.tzinfo is None:
        until_dt = until_dt.replace(tzinfo=timezone.utc)

    try:
        # Read all log files
        with SessionLocal() as db:
            if not _can_read_global_diagnostics(db):
                return _global_diagnostic_denied()
        all_logs = []
        for filename in [BACKEND_LOG_FILE, WORKER_LOG_FILE]:
            filepath = _get_log_dir() / filename
            all_logs.extend(_parse_log_lines(filepath))

        # Apply filters
        filtered = _filter_logs(
            all_logs,
            trace_id=trace_id,
            since=since_dt,
            until=until_dt,
            module=module,
            min_level=level.upper() if level else None,
        )

        # Get total count before pagination
        total = len(filtered)

        # Apply pagination
        paginated = filtered[offset:offset + limit]

        return _redact_package_payload({
            "items": paginated,
            "total": total,
            "offset": offset,
            "limit": limit,
        })
    except Exception as e:
        logger.error("mcp.read_logs error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def analyze_trace(trace_id: str) -> dict:
    """Analyze a full trace chain for diagnostic purposes.

    Aggregates all data related to a trace_id:
    - Request errors from request_errors table
    - Audit logs from audit_logs table
    - JSONL log entries from both log files
    - ScanTask details if celery_task_id is available

    Args:
        trace_id: The trace ID to analyze.

    Returns:
        Structured diagnostic view with all trace components.
    """
    # Validate trace_id format
    if not trace_id or len(trace_id) > 64:
        return _error_response(
            "Invalid trace_id. Must be 64 characters or less.",
            code="invalid_input",
        )

    if not TRACE_ID_PATTERN.match(trace_id):
        return _error_response(
            "Invalid trace_id format. Expected UUID format.",
            code="invalid_input",
        )

    try:
        with next(_db_session()) as db:
            if not _can_read_global_diagnostics(db):
                return _global_diagnostic_denied()
            # Get request errors
            error_rows = (
                db.query(RequestError)
                .filter(RequestError.trace_id == trace_id)
                .order_by(RequestError.created_at.asc())
                .all()
            )

            # Get audit logs
            audit_rows = []
            try:
                audit_rows = (
                    db.query(AuditLog)
                    .filter(AuditLog.trace_id == trace_id)
                    .order_by(AuditLog.timestamp.asc())
                    .all()
                )
            except Exception as exc:
                # Column might not exist if migration not applied
                logger.debug("Failed to query audit_logs by trace_id: %s", exc)

            # Get celery task IDs from errors
            celery_task_ids = sorted(
                {r.celery_task_id for r in error_rows if r.celery_task_id}
            )

            # Get scan tasks for celery task IDs
            scan_tasks = []
            if celery_task_ids:
                scan_tasks = (
                    db.query(ScanTask)
                    .filter(ScanTask.celery_task_id.in_(celery_task_ids))
                    .all()
                )

            # Read logs
            all_logs = []
            for filename in [BACKEND_LOG_FILE, WORKER_LOG_FILE]:
                filepath = _get_log_dir() / filename
                all_logs.extend(_parse_log_lines(filepath))

            # Filter logs by trace_id
            matching_logs = _filter_logs(all_logs, trace_id=trace_id)
            matching_logs.sort(key=lambda x: x.get("timestamp", ""))

            # Return 404 if no data found
            if not error_rows and not audit_rows and not matching_logs:
                return _error_response(
                    f"No data found for trace_id: {trace_id}",
                    code="not_found",
                )

            # Serialize scan tasks
            scan_summaries = []
            for st in scan_tasks:
                scan_summaries.append({
                    "id": st.id,
                    "project_id": st.project_id,
                    "status": st.status,
                    "scan_type": st.scan_type,
                    "scan_mode": st.scan_mode,
                    "branch": st.branch,
                    "celery_task_id": st.celery_task_id,
                    "started_at": st.started_at.isoformat() if st.started_at else None,
                    "completed_at": st.completed_at.isoformat() if st.completed_at else None,
                    "error_message": st.error_message,
                })

            # Serialize errors without full details_json (sensitive metadata)
            error_summaries = []
            for r in error_rows:
                s = _serialize_request_error(r)
                s.pop("details", None)  # Exclude full request metadata from MCP response
                error_summaries.append(s)

            return _redact_package_payload({
                "trace_id": trace_id,
                "request_errors": error_summaries,
                "audit_logs": [_serialize_audit_log(r) for r in audit_rows],
                "logs": matching_logs,
                "scan_tasks": scan_summaries,
                "celery_task_ids": celery_task_ids,
            })
    except Exception as e:
        logger.error("mcp.analyze_trace error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def system_info() -> dict:
    """Get system snapshot information.

    Returns:
        Dictionary with system information including:
        - version: LIANSEC_VERSION env var or "dev"
        - db_type: "postgresql" or "sqlite"
        - os: Operating system name
        - os_version: OS version/release
        - project_count: Number of active projects
        - task_status_counts: Tasks grouped by status
        - log_file_sizes: Size of each log file in bytes
        - log_directory_disk_bytes: Total disk usage of log directory
    """
    try:
        with next(_db_session()) as db:
            if not _can_read_global_diagnostics(db):
                return _global_diagnostic_denied()
            return _get_system_info(db)
    except Exception as e:
        logger.error("mcp.system_info error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def export_diagnostic(
    trace_id: str | None = None,
    since: str | None = None,
    until: str | None = None,
) -> dict:
    """Export a diagnostic package for troubleshooting.

    Aggregates diagnostic data with aggressive redaction for vendor sharing:
    - Request errors matching filters
    - Log entries matching filters
    - Audit logs matching filters
    - System information snapshot

    Args:
        trace_id: Filter by specific trace_id.
        since: ISO 8601 datetime string for lower bound (default: last 24h).
        until: ISO 8601 datetime string for upper bound.

    Returns:
        Diagnostic package dictionary with all data.
        Sensitive information is aggressively redacted.
    """
    # Validate trace_id format (max 64 chars, matches middleware pattern)
    if trace_id and len(trace_id) > TRACE_ID_MAX_LENGTH:
        return _error_response(
            "Invalid trace_id. Must be 64 characters or less.",
            code="invalid_input",
        )

    # Parse datetimes
    since_dt = _parse_datetime(since)
    if since_dt and since_dt.tzinfo is None:
        since_dt = since_dt.replace(tzinfo=timezone.utc)
    until_dt = _parse_datetime(until)
    if until_dt and until_dt.tzinfo is None:
        until_dt = until_dt.replace(tzinfo=timezone.utc)

    # Default time window: last 24 hours
    if since_dt is None:
        since_dt_naive = _parse_datetime(since)
        if since_dt_naive is None:
            since_dt_naive = datetime.utcnow() - timedelta(hours=DEFAULT_SINCE_HOURS)
        since_dt = (
            since_dt_naive.replace(tzinfo=timezone.utc)
            if since_dt_naive.tzinfo is None
            else since_dt_naive
        )

    try:
        with next(_db_session()) as db:
            # Get request errors with filters
            if not _can_read_global_diagnostics(db):
                return _global_diagnostic_denied()
            query = db.query(RequestError).filter(RequestError.created_at >= since_dt)
            if until_dt is not None:
                query = query.filter(RequestError.created_at <= until_dt)
            if trace_id:
                query = query.filter(RequestError.trace_id == trace_id)

            error_rows = (
                query.order_by(RequestError.created_at.desc())
                .limit(1000)  # Limit to prevent huge exports
                .all()
            )

            # Get audit logs with filters
            audit_rows = []
            try:
                audit_query = db.query(AuditLog).filter(AuditLog.timestamp >= since_dt)
                if until_dt is not None:
                    audit_query = audit_query.filter(AuditLog.timestamp <= until_dt)
                if trace_id:
                    audit_query = audit_query.filter(AuditLog.trace_id == trace_id)

                audit_rows = (
                    audit_query.order_by(AuditLog.timestamp.desc())
                    .limit(1000)
                    .all()
                )
            except Exception as exc:
                logger.debug("Failed to query audit_logs: %s", exc)

            # Read logs
            all_logs = []
            for filename in [BACKEND_LOG_FILE, WORKER_LOG_FILE]:
                filepath = _get_log_dir() / filename
                all_logs.extend(_parse_log_lines(filepath))

            # Filter logs
            filtered_logs = _filter_logs(
                all_logs,
                trace_id=trace_id,
                since=since_dt,
                until=until_dt,
            )

            # Apply aggressive redaction to logs
            redacted_logs = []
            for log_entry in filtered_logs:
                redacted = log_entry.copy()
                if "message" in redacted:
                    redacted["message"] = _redact_aggressive(redacted["message"])
                redacted_logs.append(redacted)

            # Return 404 if no data
            if not error_rows and not audit_rows and not redacted_logs:
                return _error_response(
                    "No diagnostic data found for the specified filters.",
                    code="not_found",
                )

            # Get system info
            sys_info = _get_system_info(db)

            return _redact_package_payload({
                "export_metadata": {
                    "trace_id": trace_id,
                    "since": since_dt.isoformat() if since_dt else None,
                    "until": until_dt.isoformat() if until_dt else None,
                    "exported_at": datetime.utcnow().isoformat(),
                    "redaction_level": "aggressive",
                },
                "request_errors": [_serialize_request_error(r) for r in error_rows],
                "audit_logs": [_serialize_audit_log(r) for r in audit_rows],
                "logs": redacted_logs,
                "system_info": sys_info,
            })
    except Exception as e:
        logger.error("mcp.export_diagnostic error: %s", e)
        return _error_response(str(e))


# ---------------------------------------------------------------------------
# Phase 6 — Task-level diagnostic tools
# ---------------------------------------------------------------------------

@mcp.tool()
def export_task_diagnostic(
    project_id: int,
    type: str,
    id: int | None = None,
    name: str | None = None,
    hours: int = 24,
) -> dict:
    """Export a diagnostic package for a specific task type.

    MCP wrapper for the diagnostic export API with aggressive redaction.

    Args:
        project_id: Project ID.
        type: Task type — scan/vuln_test/graph/knowledge/skill/all.
        id: Task ID (required for scan/vuln_test).
        name: Skill name (required for skill type).
        hours: Time window for type=all (default: 24h).

    Returns:
        Diagnostic package dict with aggressively redacted data.
    """
    valid_types = {"scan", "vuln_test", "graph", "knowledge", "skill", "all"}
    if type not in valid_types:
        return _error_response(f"Invalid type. Must be one of: {', '.join(sorted(valid_types))}")

    if type in ("scan", "vuln_test") and id is None:
        return _error_response(f"'id' is required for type={type}", code="invalid_input")
    if type == "skill" and not name:
        return _error_response("'name' is required for type=skill", code="invalid_input")

    try:
        with next(_db_session()) as db:
            user_id = get_mcp_user_id()
            if not user_id:
                return _error_response("No MCP user configured")
            accessible = get_user_project_ids(db, int(user_id))
            if project_id not in accessible:
                return _error_response("No access to project", code="forbidden")

            from backend.api.admin_diagnostic import (
                _collect_scan_diagnostic,
                _collect_vuln_test_diagnostic,
                _collect_graph_diagnostic,
                _collect_knowledge_diagnostic,
                _collect_skill_diagnostic,
                _collect_all_diagnostic,
            )

            if type == "scan":
                data = _collect_scan_diagnostic(db, project_id, id)
            elif type == "vuln_test":
                data = _collect_vuln_test_diagnostic(db, project_id, id)
            elif type == "graph":
                data = _collect_graph_diagnostic(db, project_id)
            elif type == "knowledge":
                data = _collect_knowledge_diagnostic(db, project_id)
            elif type == "skill":
                data = _collect_skill_diagnostic(db, project_id, name)
            elif type == "all":
                data = _collect_all_diagnostic(db, project_id, hours=hours)

            # Aggressive redaction for MCP responses
            if "worker_logs" in data:
                for entry in data["worker_logs"]:
                    if "message" in entry:
                        entry["message"] = _redact_aggressive(entry["message"])
            if "task_log" in data and isinstance(data["task_log"], str):
                data["task_log"] = _redact_aggressive(data["task_log"])

            return _redact_package_payload(data)
    except HTTPException as he:
        return _error_response(he.detail, code=str(he.status_code))
    except Exception as e:
        logger.error("mcp.export_task_diagnostic error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def export_scan_family_diagnostic(type: str, id: int) -> dict:
    """Export owner-scoped scan-family diagnostics.

    Supports Agent Scan diagnostics.
    """
    valid_types = {"agent_scan"}
    if type not in valid_types:
        return _error_response(
            "Invalid type. Must be one of: agent_scan",
            code="invalid_input",
        )
    try:
        with next(_db_session()) as db:
            user_id = get_mcp_user_id()
            if not user_id:
                return _error_response("No MCP user configured")
            if type == "agent_scan":
                from backend.agent_scan.models import AgentScanTask
                from backend.agent_scan.router import _check_task_owner
                from backend.api.admin_diagnostic import _get_system_info
                from backend.services.scan_diagnostics import (
                    list_scan_diagnostics,
                )

                task = db.query(AgentScanTask).filter_by(id=id).first()
                if not task:
                    return _error_response(
                        f"Agent scan task {id} not found",
                        code="not_found",
                    )
                user = _mcp_user(db, int(user_id))
                if user is None:
                    return _error_response(
                        "MCP user not found",
                        code="forbidden",
                    )
                try:
                    _check_task_owner(task, user, db)
                except HTTPException as exc:
                    return _error_response(
                        exc.detail,
                        code=str(exc.status_code),
                    )
                events = list_scan_diagnostics(
                    db,
                    task_type="agent_scan",
                    task_id=id,
                    owner_user_id=(
                        task.created_by
                        or (task.target.created_by if task.target else None)
                    ),
                )
                return _redact_package_payload({
                    "type": "agent_scan",
                    "id": task.id,
                    "task_meta": {
                        "status": task.status,
                        "target_id": task.target_id,
                        "scan_mode": task.scan_mode,
                        "target_type": task.target_type,
                        "created_by": task.created_by,
                    },
                    "task_log": _redact_aggressive(task.log_text or ""),
                    "error_message": _redact_aggressive(task.error_message or ""),
                    "diagnostic_events": events["events"],
                    "diagnostic_events_truncated": events["truncated"],
                    "system_info": _get_system_info(db),
                })
            return _error_response("Unhandled scan family type", code="invalid_input")
    except Exception as exc:
        logger.error("mcp.export_scan_family_diagnostic error: %s", exc)
        return _error_response(str(exc))


@mcp.tool()
def get_vuln_test(vuln_test_id: int) -> dict:
    """Get VulnTest details including execution log.

    Args:
        vuln_test_id: VulnTest ID.

    Returns:
        Dict with status, type, target, execution_log, findings_count, duration.
    """
    try:
        with next(_db_session()) as db:
            user_id = get_mcp_user_id()
            if not user_id:
                return _error_response("No MCP user configured")

            vt = db.query(VulnTest).filter_by(id=vuln_test_id).first()
            if not vt:
                return _error_response(f"VulnTest {vuln_test_id} not found", code="not_found")

            # Project access check
            if vt.project_id:
                accessible = get_user_project_ids(db, int(user_id))
                if vt.project_id not in accessible:
                    return _error_response("No access to project", code="forbidden")

            return {
                "id": vt.id,
                "status": vt.status,
                "test_type": vt.test_type,
                "test_mode": vt.test_mode,
                "target_url": vt.target_url,
                "error_message": vt.error_message,
                "execution_log": vt.execution_log,
                "duration_ms": vt.duration_ms,
                "started_at": vt.started_at.isoformat() if vt.started_at else None,
                "completed_at": vt.completed_at.isoformat() if vt.completed_at else None,
                "created_at": vt.created_at.isoformat() if vt.created_at else None,
            }
    except Exception as e:
        logger.error("mcp.get_vuln_test error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def get_scan_log(scan_id: int) -> dict:
    """Get ScanTask log_text for detailed scan execution analysis.

    Args:
        scan_id: ScanTask ID.

    Returns:
        Dict with id, status, scan_type, scan_mode, log_text, error_message, summary.
    """
    try:
        with next(_db_session()) as db:
            user_id = get_mcp_user_id()
            if not user_id:
                return _error_response("No MCP user configured")

            scan = db.query(ScanTask).filter_by(id=scan_id).first()
            if not scan:
                return _error_response(f"Scan {scan_id} not found", code="not_found")

            # Project access check
            accessible = get_user_project_ids(db, int(user_id))
            if scan.project_id not in accessible:
                return _error_response("No access to project", code="forbidden")

            return _redact_package_payload({
                "id": scan.id,
                "status": scan.status,
                "scan_type": scan.scan_type,
                "scan_mode": scan.scan_mode,
                "log_text": scan.log_text or "",
                "error_message": scan.error_message,
                "summary": scan.summary,
                "started_at": scan.started_at.isoformat() if scan.started_at else None,
                "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            })
    except Exception as e:
        logger.error("mcp.get_scan_log error: %s", e)
        return _error_response(str(e))
