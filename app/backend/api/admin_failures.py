"""Admin Failures API — line A platform observability (Phase 3).

Two endpoints, both ``Depends(require_role("admin"))`` (F-R2-2: roles are
``admin`` / ``user`` / ``viewer`` — there is NO ``super_admin``):

* ``GET /api/admin/failures``        — paginated list with filters
* ``GET /api/admin/failures/{tid}``  — single trace detail joined with audit_logs

F-R2-9 protection: this module checks at request-time (not import-time, so
unit tests can swap in a stub DB without the column) that
``audit_logs.trace_id`` exists. If it does not, the endpoint returns 503
with a clear "Phase 2.5 migration not applied" message — never silently
joining against a missing column.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import inspect
from sqlalchemy.orm import Session

from backend.core.auth import require_role
from backend.core.database import engine, get_db
from backend.core.diagnostic import _serialize_audit_log, _serialize_request_error
from backend.db.models import AuditLog, RequestError, User

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/admin/failures", tags=["admin-failures"])


def _ensure_phase25_applied() -> None:
    """Raise 503 if migration 032 has not added ``audit_logs.trace_id``.

    Called at request entry, not module import — keeps tests with stub
    schemas able to import this module while still exercising the guard.
    """
    try:
        insp = inspect(engine)
        cols = {c["name"] for c in insp.get_columns("audit_logs")}
    except Exception as exc:  # pragma: no cover — DB introspection failure
        logger.warning("admin_failures: schema introspection failed: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Phase 2.5 migration not applied (schema check failed)",
        )
    if "trace_id" not in cols:
        raise HTTPException(
            status_code=503,
            detail="Phase 2.5 migration not applied: audit_logs.trace_id missing",
        )


@router.get("")
async def list_failures(
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("admin")),
    trace_id: Optional[str] = Query(None, max_length=64),
    user_id: Optional[int] = None,
    route_like: Optional[str] = Query(None, max_length=200),
    status_code: Optional[int] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    source: Optional[str] = Query(None, max_length=30),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    """Paginated list of captured request failures.

    All filters are applied via parameterized SQLAlchemy expressions — no
    string interpolation (CWE-89 protection).
    """
    _ensure_phase25_applied()

    # F-R3-PH3-3: coerce tz-aware datetimes to naive UTC so comparisons
    # against naive ``created_at`` columns don't 500 under SQLAlchemy.
    def _to_naive_utc(dt: Optional[datetime]) -> Optional[datetime]:
        if dt is None:
            return None
        if dt.tzinfo is not None:
            return dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt

    since = _to_naive_utc(since)
    until = _to_naive_utc(until)

    # F-R3-PH3-1: bound the query with a mandatory time window to prevent
    # unbounded full scans on request_errors. Default window is the last
    # 24h when no explicit ``since`` is provided.
    if since is None:
        since = datetime.utcnow() - timedelta(hours=24)

    query = db.query(RequestError).filter(RequestError.created_at >= since)

    if trace_id:
        query = query.filter(RequestError.trace_id == trace_id)
    if user_id is not None:
        query = query.filter(RequestError.user_id == user_id)
    if route_like:
        # F-R3-PH3-1: prefix-only match so the index on ``route`` (or a
        # future one) is usable. Leading-wildcard LIKE degrades to full
        # scan even with an index; documented limitation.
        query = query.filter(RequestError.route.like(f"{route_like}%"))
    if status_code is not None:
        query = query.filter(RequestError.status_code == status_code)
    if until is not None:
        query = query.filter(RequestError.created_at <= until)
    if source:
        query = query.filter(RequestError.source == source)

    total = query.count()
    rows = (
        query.order_by(RequestError.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return {
        "items": [_serialize_request_error(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/{trace_id}")
async def failure_detail(
    trace_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("admin")),
):
    """Return all ``request_errors`` rows for ``trace_id`` plus joined audit logs.

    The trace_id key is shared between request_errors and audit_logs since
    Phase 2.5. ``celery_task_id`` is passed through from the request_error
    row when present.
    """
    _ensure_phase25_applied()

    if not trace_id or len(trace_id) > 64:
        raise HTTPException(status_code=400, detail="Invalid trace_id")

    error_rows = (
        db.query(RequestError)
        .filter(RequestError.trace_id == trace_id)
        .order_by(RequestError.created_at.asc())
        .all()
    )

    audit_rows = (
        db.query(AuditLog)
        .filter(AuditLog.trace_id == trace_id)
        .order_by(AuditLog.timestamp.asc())
        .all()
    )

    # F-R3-PH3-2: only 404 when BOTH sides are empty. A trace_id with only
    # audit rows (no errors) is still a valid forensic lookup target.
    if not error_rows and not audit_rows:
        raise HTTPException(status_code=404, detail="No records for trace_id")

    celery_task_ids = sorted({r.celery_task_id for r in error_rows if r.celery_task_id})

    return {
        "trace_id": trace_id,
        "request_errors": [_serialize_request_error(r) for r in error_rows],
        "audit_logs": [_serialize_audit_log(r) for r in audit_rows],
        "celery_task_ids": celery_task_ids,
    }
