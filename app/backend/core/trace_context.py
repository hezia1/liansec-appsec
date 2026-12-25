"""Trace ID context — ContextVar plumbing for request/task correlation.

The trace_id is generated server-side per request (see trace_middleware) and
propagated to background tasks / Celery jobs as an explicit kwarg. ContextVar
provides ambient access for log filters and audit writes.

Invariant #13: Each Celery task body MUST set + reset the ContextVar so prefork
worker processes do not leak the previous task's trace_id into the next.
"""

from __future__ import annotations

import uuid
from contextvars import ContextVar, Token
from typing import Optional

_trace_id_var: ContextVar[Optional[str]] = ContextVar("liansec_trace_id", default=None)


def get_trace_id() -> Optional[str]:
    """Return the current request/task trace_id, or None if not set."""
    return _trace_id_var.get()


def set_trace_id(tid: str) -> Token:
    """Set the current trace_id and return a reset token.

    Caller is responsible for invoking ``reset_trace_id(token)`` in a finally
    block when running inside a long-lived worker (Celery prefork) — see
    Invariant #13. The HTTP middleware deliberately does NOT reset because
    BackgroundTasks fire after the response and need the value to remain.
    """
    return _trace_id_var.set(tid)


def reset_trace_id(token: Token) -> None:
    """Reset the ContextVar using the token returned by ``set_trace_id``."""
    try:
        _trace_id_var.reset(token)
    except (ValueError, LookupError):
        # Token from a different context — safe to ignore.
        pass


def new_trace_id() -> str:
    """Generate a fresh trace_id (uuid4 hex, 32 chars, no dashes)."""
    return uuid.uuid4().hex
