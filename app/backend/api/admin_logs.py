"""Admin Logs API — log export, system info, diagnostic packages (Phase 3).

Three endpoint groups, all ``Depends(require_super_admin)``:

Log export endpoints (prefix: /api/admin/logs):
* ``GET /api/admin/logs/export``        — export filtered logs as JSONL
* ``GET /api/admin/logs/system-info``  — system snapshot

Error/diagnostic endpoints (prefix: /api/admin/errors):
* ``GET /api/admin/errors/{trace_id}/export`` — diagnostic package

Security:
* Requires super_admin (username matches SUPER_ADMIN_USERNAME env)
* All log exports are redacted via backend.core.redact
* No path manipulation - log directory is from env var
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from backend.core.auth import require_super_admin
from backend.core.database import get_db
from backend.core.diagnostic import (
    _filter_logs,
    _get_log_dir,
    _get_system_info,
    _parse_log_lines,
    _serialize_audit_log,
    _serialize_request_error,
    BACKEND_LOG_FILE,
    DEFAULT_EXPORT_LIMIT,
    MAX_EXPORT_LIMIT,
    WORKER_LOG_FILE,
)
from backend.db.models import AuditLog, RequestError, User

logger = logging.getLogger(__name__)

# Routers
logs_router = APIRouter(prefix="/api/admin/logs", tags=["admin-logs"])
errors_router = APIRouter(prefix="/api/admin/errors", tags=["admin-errors"])


# ---------------------------------------------------------------------------
# Log export endpoints
# ---------------------------------------------------------------------------

@logs_router.get("/export")
async def export_logs(
    _user: User = Depends(require_super_admin),
    trace_id: Optional[str] = Query(None, max_length=64),
    since: Optional[datetime] = Query(None),
    until: Optional[datetime] = Query(None),
    module: Optional[str] = Query(None, max_length=200),
    level: Optional[str] = Query(None, max_length=20),
    limit: int = Query(DEFAULT_EXPORT_LIMIT, ge=1),
) -> Response:
    """Export filtered logs as JSONL.

    Parameters:
        trace_id: Filter by exact trace_id match
        since: ISO 8601 datetime, include logs after this time
        until: ISO 8601 datetime, include logs before this time
        module: Fuzzy match on logger name (e.g. "reconciler" matches "backend.tasks.reconciler")
        level: Minimum log level (DEBUG/INFO/WARNING/ERROR/CRITICAL)
        limit: Maximum number of log lines (default 10000, max 50000)

    Returns:
        Streaming JSONL response with one JSON object per line
    """
    # Cap limit
    limit = min(limit, MAX_EXPORT_LIMIT)

    # Convert naive datetimes to aware UTC for comparison
    def _to_aware_utc(dt: Optional[datetime]) -> Optional[datetime]:
        if dt is None:
            return None
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt

    since = _to_aware_utc(since)
    until = _to_aware_utc(until)

    # Read log files
    all_logs = []
    for filename in [BACKEND_LOG_FILE, WORKER_LOG_FILE]:
        filepath = _get_log_dir() / filename
        all_logs.extend(_parse_log_lines(filepath))

    # Apply filters
    filtered = _filter_logs(all_logs, trace_id, since, until, module, level)

    # Sort by timestamp
    filtered.sort(key=lambda x: x.get("timestamp", ""))

    # Apply limit
    filtered = filtered[:limit]

    # Generate JSONL response
    lines = [json.dumps(entry, ensure_ascii=False) for entry in filtered]
    content = "\n".join(lines)

    return Response(
        content=content,
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": (
                "attachment; filename=\"logs-export-"
                f'{datetime.now().strftime("%Y%m%d-%H%M%S")}.jsonl\"'
            ),
        },
    )


@logs_router.get("/system-info")
async def get_system_info(
    _user: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return system snapshot.

    Includes:
        version: LIANSEC_VERSION env var
        db_type: "postgresql" or "sqlite"
        os: OS name and version
        project_count: Number of active projects
        task_status_counts: Tasks by status
        log_file_sizes: Size of each log file in bytes
    """
    return _get_system_info(db)


# ---------------------------------------------------------------------------
# Error/diagnostic endpoints
# ---------------------------------------------------------------------------

@errors_router.get("/{trace_id}/export")
async def export_diagnostic_package(
    trace_id: str,
    _user: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Export diagnostic package for a trace_id.

    Aggregates:
        * request_errors matching trace_id
        * logs matching trace_id
        * audit_logs matching trace_id
        * system info snapshot

    Returns JSON with all data for vendor analysis.
    """
    if not trace_id or len(trace_id) > 64:
        raise HTTPException(status_code=400, detail="Invalid trace_id")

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
        # Query for audit logs matching trace_id
        # Column may not exist if migration not applied - handle gracefully
        audit_rows = (
            db.query(AuditLog)
            .filter(AuditLog.trace_id == trace_id)
            .order_by(AuditLog.timestamp.asc())
            .all()
        )
    except Exception as exc:
        # Column might not exist if migration not applied - gracefully skip
        logger.debug("Failed to query audit_logs by trace_id: %s", exc)

    # Get matching logs
    all_logs = []
    for filename in [BACKEND_LOG_FILE, WORKER_LOG_FILE]:
        filepath = _get_log_dir() / filename
        all_logs.extend(_parse_log_lines(filepath))

    # Filter logs by trace_id and redact
    matching_logs = _filter_logs(all_logs, trace_id=trace_id)

    # Sort logs by timestamp
    matching_logs.sort(key=lambda x: x.get("timestamp", ""))

    # Return 404 if no data found
    if not error_rows and not audit_rows and not matching_logs:
        raise HTTPException(status_code=404, detail="No data found for trace_id")

    return {
        "trace_id": trace_id,
        "request_errors": [_serialize_request_error(r) for r in error_rows],
        "logs": matching_logs,
        "audit_logs": [_serialize_audit_log(r) for r in audit_rows],
        "system_info": _get_system_info(db),
        "exported_at": datetime.utcnow().isoformat(),
    }


# Export both routers for main.py to include
router = logs_router
