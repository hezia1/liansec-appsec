"""HTTP middleware that assigns a trace_id to every request.

Behavior (per task_plan.md Phase 1):
- Read X-Trace-Id header from client
- Validate with regex ^[a-zA-Z0-9-]{1,64}$
- If valid: reuse client's trace_id
- If invalid/missing: generate fresh uuid4().hex
- Echo trace_id back in response header

Invariant #10: Register this middleware AFTER the license middleware (physical
ordering) so it runs EARLIER in the request chain — license rejections still
need a trace_id.

Invariant #13: We do NOT call ``reset_trace_id`` in the response path so that
``BackgroundTasks`` running after the response still see the ContextVar value.
"""

from __future__ import annotations

import re
from fastapi import Request

from backend.core.trace_context import new_trace_id, set_trace_id

_TRACE_ID_PATTERN = re.compile(r"^[a-zA-Z0-9-]{1,64}$")


async def trace_id_middleware(request: Request, call_next):
    """Assign trace_id to request, validating client-supplied header if present."""
    client_tid = request.headers.get("X-Trace-Id")

    # Validate and reuse client trace_id if valid
    if client_tid and _TRACE_ID_PATTERN.match(client_tid):
        tid = client_tid
    else:
        # Generate new trace_id if header missing or invalid
        tid = new_trace_id()

    # Bind to ContextVar so loggers / background tasks pick it up.
    set_trace_id(tid)

    response = await call_next(request)
    response.headers["X-Trace-Id"] = tid
    return response
