"""Error sink — write captured exceptions to ``request_errors``.

Two entry points:

* ``record_exception`` — HTTP request handler path.
* ``record_task_failure`` — Celery / dispatcher fallback path.

Both functions:

* Apply ``redact.redact_meta`` + ``redact.brief_message`` (Invariant #7).
* Wrap their entire body in ``try/except`` so a sink failure NEVER masks the
  original exception (Invariant #8 — meta-fail safety).
* Honour the 60s / 200-row write-amplification soft cap (Invariant #12).
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import deque
from typing import Any, Optional

from backend.core.redact import brief_message, redact_meta
from backend.core.trace_context import get_trace_id

logger = logging.getLogger(__name__)

# 60-second sliding window write amplification guard (Invariant #12).
_WINDOW_SECONDS = 60.0
_WINDOW_MAX_WRITES = 200
_window_lock = threading.Lock()
_window: "deque[float]" = deque()


def _allow_write() -> bool:
    """Return True if the current write fits inside the 60s/200 budget."""
    now = time.monotonic()
    cutoff = now - _WINDOW_SECONDS
    with _window_lock:
        while _window and _window[0] < cutoff:
            _window.popleft()
        if len(_window) >= _WINDOW_MAX_WRITES:
            return False
        _window.append(now)
        return True


def _reset_window_for_tests() -> None:
    """Test-only helper — reset the sliding window."""
    with _window_lock:
        _window.clear()


def _serialize_details(meta: dict) -> str:
    try:
        return json.dumps(meta, default=str, ensure_ascii=False)
    except Exception:
        return "{}"


def _insert_row(**fields: Any) -> None:
    """Insert one ``request_errors`` row using a fresh session."""
    from backend.core.database import SessionLocal
    from backend.db.models import RequestError

    db = SessionLocal()
    try:
        row = RequestError(**fields)
        db.add(row)
        db.commit()
    finally:
        db.close()


def record_exception(
    exc: BaseException,
    request: Any,
    trace_id: Optional[str] = None,
    celery_task_id: Optional[str] = None,
    source: str = "http",
    status_code: int = 500,
    body: Optional[dict] = None,
    user_id: Optional[int] = None,
) -> None:
    """Record an HTTP-handler exception (or close cousin)."""
    try:
        if not _allow_write():
            logger.warning(
                "error_sink write-amplification cap hit (60s/%d) — dropping row",
                _WINDOW_MAX_WRITES,
            )
            return

        path = getattr(getattr(request, "url", None), "path", "") or ""
        method = getattr(request, "method", None)
        query_params = None
        try:
            query_params = dict(getattr(request, "query_params", {}) or {})
        except Exception:
            query_params = None
        headers = None
        try:
            headers = dict(getattr(request, "headers", {}) or {})
        except Exception:
            headers = None

        meta = redact_meta(path=path, body=body, query_params=query_params, headers=headers)

        _insert_row(
            trace_id=trace_id or get_trace_id(),
            user_id=user_id,
            route=meta.get("path"),
            method=method,
            status_code=status_code,
            exception_class=type(exc).__name__,
            brief_message=brief_message(exc),
            details_json=_serialize_details(meta),
            celery_task_id=celery_task_id,
            source=source,
        )
    except Exception:
        # Meta-fail safety (Invariant #8) — never mask the original.
        logger.exception("error_sink.record_exception failed")


def record_task_failure(
    task_id: Optional[str],
    task_name: str,
    exc: BaseException,
    task_args: Any = None,
    trace_id: Optional[str] = None,
    source: str = "celery",
) -> None:
    """Record a Celery (or dispatcher fallback) task failure."""
    try:
        if not _allow_write():
            logger.warning(
                "error_sink write-amplification cap hit (60s/%d) — dropping task row",
                _WINDOW_MAX_WRITES,
            )
            return

        # Task args may carry sensitive material — only persist length / type.
        try:
            args_summary: Any = {
                "type": type(task_args).__name__,
                "len": len(task_args) if hasattr(task_args, "__len__") else None,
            }
        except Exception:
            args_summary = None

        meta = {
            "path": f"task:{task_name}",
            "task_args": args_summary,
        }

        _insert_row(
            trace_id=trace_id or get_trace_id(),
            user_id=None,
            route=f"task:{task_name}",
            method=None,
            status_code=None,
            exception_class=type(exc).__name__,
            brief_message=brief_message(exc),
            details_json=_serialize_details(meta),
            celery_task_id=task_id,
            source=source,
        )
    except Exception:
        logger.exception("error_sink.record_task_failure failed")
