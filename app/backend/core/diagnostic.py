"""Shared diagnostic utilities for admin APIs.

This module provides common functions used by admin_logs.py and
admin_failures.py to eliminate duplication and enable MCP tools to
reuse the same serialization and log parsing logic.

Functions:
- _get_log_dir(): Get log directory from LIANSEC_LOG_DIR env var
- _parse_log_lines(): Parse JSONL log files
- _redact_message(): Redact sensitive patterns from messages
- _filter_logs(): Apply filters to log entries
- _get_system_info(): Gather system snapshot
- _serialize_request_error(): Serialize RequestError ORM to dict
- _serialize_audit_log(): Serialize AuditLog ORM to dict

Constants:
- BACKEND_LOG_FILE: Name of backend log file
- WORKER_LOG_FILE: Name of worker log file
- MAX_EXPORT_LIMIT: Maximum limit for log export
- DEFAULT_EXPORT_LIMIT: Default limit for log export
- LEVEL_PRIORITY: Priority mapping for log levels
"""

from __future__ import annotations

import json
import logging
import os
import platform
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from backend.core.config import config
from backend.core.redact import redact_json_leaves, redact_text, SENSITIVE_KEYS_LC
from backend.db.models import AuditLog, Project, RequestError, ScanTask

logger = logging.getLogger(__name__)

# Log file names for each process type
BACKEND_LOG_FILE = "liansec-backend.jsonl"
WORKER_LOG_FILE = "liansec-worker.jsonl"

# Max limit for log export
MAX_EXPORT_LIMIT = 50000
DEFAULT_EXPORT_LIMIT = 10000

# Level priority for filtering
LEVEL_PRIORITY = {
    "DEBUG": 10,
    "INFO": 20,
    "WARNING": 30,
    "ERROR": 40,
    "CRITICAL": 50,
}


def _get_log_dir() -> Path:
    """Get log directory from LIANSEC_LOG_DIR env var.

    Returns Path to log directory, defaulting to /app/data/logs.
    """
    return Path(os.environ.get("LIANSEC_LOG_DIR", "/app/data/logs"))


def _parse_log_lines(filepath: Path) -> List[Dict[str, Any]]:
    """Parse JSONL log file, return list of dicts.

    Skips malformed lines silently - one bad log line shouldn't break
    the entire export.

    Args:
        filepath: Path to the JSONL log file

    Returns:
        List of parsed log entries as dictionaries
    """
    entries = []
    if not filepath.exists():
        return entries

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    entries.append(entry)
                except (json.JSONDecodeError, ValueError):
                    logger.debug("Skipping malformed log line: %s", line[:100])
                    continue
    except OSError as exc:
        logger.warning("Failed to read log file %s: %s", filepath, exc)
    return entries


def _redact_message(message: str) -> str:
    """Redact sensitive values from a log message string.

    Looks for patterns like: password=xxx, api_key:yyy, etc.
    and replaces the values with ***.

    Args:
        message: The log message to redact

    Returns:
        The redacted message
    """
    if not isinstance(message, str):
        return str(message) if message is not None else ""

    redacted = message

    # Redact patterns for sensitive keys
    for key in SENSITIVE_KEYS_LC:
        key_pattern = key.replace("_", r"[\s_]*")  # Match "api_key" or "api key"
        # Match patterns like: password=value, password:value, password "value", etc.
        # Also catch "API key used: value" style patterns
        patterns = [
            rf"{key_pattern}\s*[=:]\s*[^\s\"']+",
            rf"{key_pattern}\s*[=:]\s*\"[^\"]*\"",
            rf"{key_pattern}\s*[=:]\s*'[^']*'",
            rf"{key_pattern}\s+used:\s*[^\s\"\']+",
            rf"{key_pattern}\s+used:\s*\"[^\"]*\"",
            rf"{key_pattern}\s+used:\s*'[^']*'",
        ]
        for pattern in patterns:
            redacted = re.sub(pattern, f"{key}=***", redacted, flags=re.IGNORECASE)

    return redact_text(redacted)


def _filter_logs(
    logs: List[Dict[str, Any]],
    trace_id: Optional[str] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    module: Optional[str] = None,
    min_level: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Apply filters to log entries.

    Args:
        logs: List of log entries (dicts)
        trace_id: Filter by exact trace_id match
        since: Include logs after this datetime
        until: Include logs before this datetime
        module: Fuzzy match on logger name
        min_level: Minimum log level (DEBUG/INFO/WARNING/ERROR/CRITICAL)

    Returns:
        Filtered list of log entries
    """
    filtered = []

    # Get level threshold
    level_threshold = LEVEL_PRIORITY.get(min_level, 0) if min_level else 0

    for entry in logs:
        # Trace ID filter (exact match)
        if trace_id is not None and entry.get("trace_id") != trace_id:
            continue

        # Time range filter
        timestamp_str = entry.get("timestamp")
        if timestamp_str:
            try:
                # Try parsing ISO 8601 format
                ts = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
                # Convert naive UTC to aware if needed for comparison
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                if since is not None and ts < since:
                    continue
                if until is not None and ts > until:
                    continue
            except (ValueError, TypeError):
                pass  # Skip entries with unparseable timestamps

        # Module filter (word boundary match on logger name)
        if module is not None:
            logger_name = entry.get("name", "")
            # Use pattern with word boundary, but also handle "tasks" vs "task"
            # The pattern should match "task" but not when it's part of "tasks"
            module_lc = module.lower()
            # Match if module pattern appears not surrounded by "s" on either side
            pattern = rf"(?<!s){re.escape(module_lc)}(?!s)"
            if not re.search(pattern, logger_name.lower()):
                continue

        # Level filter (minimum level)
        if min_level is not None:
            level = entry.get("level", "INFO")
            level_priority = LEVEL_PRIORITY.get(level, 0)
            if level_priority < level_threshold:
                continue

        # Redact sensitive values from message (create a copy)
        entry = entry.copy()
        if "message" in entry:
            entry["message"] = _redact_message(entry["message"])

        filtered.append(entry)

    return filtered


def _get_system_info(db: Session) -> Dict[str, Any]:
    """Gather system snapshot information.

    Args:
        db: SQLAlchemy database session

    Returns:
        Dictionary with system info including version, DB type, OS,
        project count, task status counts, log file sizes, and disk usage
    """
    # Determine DB type from connection string
    db_url = config.DATABASE_URL.lower()
    db_type = "postgresql" if "postgres" in db_url else "sqlite"

    # Count projects
    project_count = db.query(Project).filter_by(is_active=True).count()

    # Count tasks by status
    task_status_counts = {}
    for status in ["pending", "running", "completed", "failed", "cancelled"]:
        task_status_counts[status] = db.query(ScanTask).filter_by(status=status).count()

    # Log file sizes
    log_sizes = {}
    for filename in [BACKEND_LOG_FILE, WORKER_LOG_FILE]:
        filepath = _get_log_dir() / filename
        if filepath.exists():
            log_sizes[filename] = filepath.stat().st_size
        else:
            log_sizes[filename] = 0

    # Disk usage (log directory)
    disk_usage = 0
    if _get_log_dir().exists():
        for f in _get_log_dir().rglob("*"):
            if f.is_file():
                disk_usage += f.stat().st_size

    return {
        "version": os.environ.get("LIANSEC_VERSION", "dev"),
        "db_type": db_type,
        "os": platform.system(),
        "os_version": platform.release(),
        "project_count": project_count,
        "task_status_counts": task_status_counts,
        "log_file_sizes": log_sizes,
        "log_directory_disk_bytes": disk_usage,
    }


def _serialize_audit_log(row: AuditLog) -> Dict[str, Any]:
    """Serialize audit log with redaction.

    Recursively masks sensitive leaves in the details JSON field before
    returning to the admin UI (H-2 requirement).

    Args:
        row: AuditLog ORM instance

    Returns:
        Dictionary representation of the audit log
    """
    parsed: object = None
    if row.details:
        try:
            parsed = redact_json_leaves(json.loads(row.details))
        except Exception:
            parsed = row.details
    return {
        "id": row.id,
        "timestamp": row.timestamp.isoformat() if row.timestamp else None,
        "user_id": row.user_id,
        "username": row.username,
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "details": parsed,
        "ip_address": row.ip_address,
        "success": row.success,
        "trace_id": getattr(row, "trace_id", None),
    }


def _serialize_request_error(row: RequestError) -> Dict[str, Any]:
    """Serialize request error.

    Args:
        row: RequestError ORM instance

    Returns:
        Dictionary representation of the request error
    """
    details: object = None
    if row.details_json:
        try:
            details = json.loads(row.details_json)
        except Exception:
            details = row.details_json  # leave as raw string on parse error
    return {
        "id": row.id,
        "trace_id": row.trace_id,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "user_id": row.user_id,
        "route": row.route,
        "method": row.method,
        "status_code": row.status_code,
        "exception_class": row.exception_class,
        "brief_message": row.brief_message,
        "celery_task_id": row.celery_task_id,
        "source": row.source,
        "details": details,
    }
