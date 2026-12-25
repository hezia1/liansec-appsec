"""Structured JSON logging configuration.

Phase 1: Inject trace_id and version into JSON log output via
TraceIdJsonFormatter (add_fields subclass). RotatingFileHandler writes to
/app/data/logs/ with process-specific filenames (liansec-backend.jsonl or
liansec-worker.jsonl based on LIANSEC_PROCESS_TYPE).
"""

import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

from backend.core.trace_context import get_trace_id

try:
    from pythonjsonlogger import jsonlogger
    JSON_LOGGING_AVAILABLE = True
except ImportError:
    JSON_LOGGING_AVAILABLE = False

    # Create a dummy jsonlogger for type checking when not available
    class jsonlogger:  # type: ignore
        class JsonFormatter(logging.Formatter):
            def __init__(self, *args, **kwargs):  # noqa: D401
                # Pop rename_fields for dummy class
                kwargs.pop("rename_fields", None)
                super().__init__(*args, **kwargs)

            def add_fields(  # noqa: D401
                self,
                log_record: dict,
                record: logging.LogRecord,
                message_dict: dict,
            ) -> None:
                pass


# Constants
LOG_DIR = Path(os.environ.get("LIANSEC_LOG_DIR", "/app/data/logs"))
MAX_BYTES = 50 * 1024 * 1024  # 50MB
BACKUP_COUNT = 5


class TraceIdFilter(logging.Filter):
    """Attach the ambient trace_id to every LogRecord.

    Fallback filter for non-JSON formatters. Used by Celery worker
    loggers (Invariant #14) to ensure trace_id appears in plain text logs.
    Falls back to "-" when no trace is active (startup / background).
    """

    def filter(self, record: logging.LogRecord) -> bool:  # noqa: D401
        if not hasattr(record, "trace_id") or not record.trace_id:
            try:
                record.trace_id = get_trace_id() or "-"
            except Exception:
                record.trace_id = "-"
        return True


class SafeTraceFormatter(logging.Formatter):
    """Formatter that safely handles missing trace_id in format string.

    Python's logging.Formatter raises ValueError if a format field like
    %(trace_id)s is missing from the LogRecord. Uvicorn/Starlette internal
    loggers can produce records without trace_id (e.g. exception handler
    paths), bypassing the TraceIdFilter. This formatter injects a default
    before delegating to the parent format() call.
    """

    def format(self, record: logging.LogRecord) -> str:
        if not hasattr(record, "trace_id") or not getattr(record, "trace_id", None):
            record.trace_id = get_trace_id() or "-"
        return super().format(record)


class TraceIdJsonFormatter(jsonlogger.JsonFormatter):
    """JsonFormatter subclass that injects trace_id and version into JSON output.

    Uses add_fields() method to inject:
    - trace_id: from ContextVar (or "-" if not set)
    - version: from LIANSEC_VERSION environment variable (or "dev")
    """

    def add_fields(  # noqa: D401
        self,
        log_record: dict,
        record: logging.LogRecord,
        message_dict: dict,
    ) -> None:
        """Add trace_id and version fields to the log record."""
        super().add_fields(log_record, record, message_dict)

        # Inject trace_id from ContextVar
        log_record["trace_id"] = get_trace_id() or "-"

        # Inject version from environment variable
        log_record["version"] = os.environ.get("LIANSEC_VERSION", "dev")


def _get_log_file_path() -> Path:
    """Determine log file path based on LIANSEC_PROCESS_TYPE.

    Returns:
        Path: /app/data/logs/liansec-{backend|worker}.jsonl
    """
    process_type = os.environ.get("LIANSEC_PROCESS_TYPE", "backend")
    if process_type == "worker":
        filename = "liansec-worker.jsonl"
    else:
        filename = "liansec-backend.jsonl"
    return LOG_DIR / filename


def setup_logging(level: str = "INFO", json_format: bool = False) -> None:
    """Configure application logging with dual output (stdout + JSONL file).

    Args:
        level: Log level string (INFO, DEBUG, etc.)
        json_format: Use JSON structured logging (requires python-json-logger)
    """
    log_level = getattr(logging, level.upper(), logging.INFO)

    # Ensure log directory exists (silently fail if not writable, e.g. local dev)
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
    except (OSError, PermissionError):
        # Local dev environment - /app may not be writable
        # This is fine - file handler will fail on actual write if needed
        pass

    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(log_level)

    # Ensure every log record carries a trace_id so the plain-text
    # formatter never hits "Formatting field not found in record: 'trace_id'"
    root.addFilter(TraceIdFilter())

    if json_format and JSON_LOGGING_AVAILABLE:
        # Create TraceIdJsonFormatter
        # Note: trace_id and version are added via add_fields(), not in fmt string
        formatter = TraceIdJsonFormatter(
            fmt="%(asctime)s %(name)s %(levelname)s %(message)s",
            rename_fields={"asctime": "timestamp", "levelname": "level"},
        )

        # Add StreamHandler for stderr
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setFormatter(formatter)
        root.addHandler(stream_handler)

        # Add RotatingFileHandler for JSONL file
        log_file = _get_log_file_path()
        try:
            file_handler = RotatingFileHandler(
                log_file, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT
            )
            file_handler.setFormatter(formatter)
            root.addHandler(file_handler)
        except (OSError, PermissionError, FileNotFoundError):
            # Log directory not writable - skip file handler in local dev
            # Logs will still go to stderr StreamHandler
            pass
    else:
        # Plain text format (non-JSON mode)
        formatter = SafeTraceFormatter(
            "[%(asctime)s] [security-scan-service] [%(levelname)s] "
            "[%(trace_id)s] %(name)s: %(message)s"
        )

        # Ensure trace_id is available on every record (for third-party loggers)
        root.addFilter(TraceIdFilter())

        # Add StreamHandler for stderr
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setFormatter(formatter)
        root.addHandler(stream_handler)

        # Add RotatingFileHandler for log file (text mode)
        log_file = _get_log_file_path()
        try:
            file_handler = RotatingFileHandler(
                log_file, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT
            )
            file_handler.setFormatter(formatter)
            root.addHandler(file_handler)
        except (OSError, PermissionError, FileNotFoundError):
            # Log directory not writable - skip file handler in local dev
            # Logs will still go to stderr StreamHandler
            pass

    # Quiet noisy loggers
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
