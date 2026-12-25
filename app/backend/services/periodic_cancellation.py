"""Cooperative periodic cancellation; requests and stop acknowledgements are distinct."""
from contextlib import contextmanager
from datetime import datetime
from functools import wraps
from inspect import signature
import json
import uuid

from backend.core.redis_client import get_sync_redis

REQUEST_TTL = 7 * 24 * 3600


class PeriodicExecutionCancelled(BaseException):
    """Internal control flow, intentionally outside phase failure/retry handlers."""


def cancellation_key(execution_id):
    return f"liansec:periodic:{execution_id}:cancel"


def cancellation_requested(execution_id):
    try:
        return bool(get_sync_redis().get(cancellation_key(execution_id)))
    except Exception:
        raise RuntimeError("Periodic cancellation coordination is unavailable") from None


def check_cancellation(execution_id):
    if cancellation_requested(execution_id):
        raise PeriodicExecutionCancelled()


@contextmanager
def track_periodic_operation(task_id, execution_id=None, *, api_request=False):
    """Track a live operation, including synchronous MCP fetch/history requests."""
    redis = get_sync_redis()
    key = f"liansec:periodic:task:{task_id}:operations" if execution_id is None else f"liansec:periodic:{execution_id}:operations"
    from celery import current_task
    job_id = getattr(getattr(current_task, "request", None), "id", None)
    token = ("celery:" + job_id + ":" if job_id else "api:") + uuid.uuid4().hex
    redis.sadd(key, token)
    try:
        yield
    except PeriodicExecutionCancelled:
        if api_request:
            from fastapi import HTTPException
            raise HTTPException(409, "This execution is being cancelled") from None
        raise
    finally:
        redis.srem(key, token)


def operations_active(task_id, execution_id):
    redis = get_sync_redis()
    from backend.core.celery_app import celery_app
    active = False
    for key in [f"liansec:periodic:{execution_id}:operations", f"liansec:periodic:task:{task_id}:operations"]:
        for raw in redis.smembers(key):
            token = raw.decode() if isinstance(raw, bytes) else raw
            if token.startswith("celery:") and celery_app.AsyncResult(token.split(":", 2)[1]).state in {"SUCCESS", "FAILURE", "REVOKED"}:
                redis.srem(key, raw)
            else:
                # An elapsed TTL is never used as proof that an operation stopped.
                active = True
    return active


def cancellable_periodic_worker(function):
    """Keep the operation visible until all task cleanup/notification has ended."""
    parameters = signature(function)
    @wraps(function)
    def run(*args, **kwargs):
        bound = parameters.bind(*args, **kwargs)
        execution_id, task_id = bound.arguments["execution_id"], bound.arguments["task_id"]
        with track_periodic_operation(task_id, execution_id):
            try:
                from backend.core.database import SessionLocal
                from backend.db.models import SRCPeriodicExecution
                with SessionLocal() as guard_db:
                    execution = guard_db.query(SRCPeriodicExecution).filter_by(id=execution_id, task_id=task_id).first()
                    if execution and execution.status in {"cancelling", "cancelled"}:
                        return {"execution_id": execution_id, "status": execution.status}
                check_cancellation(execution_id)
                return function(*args, **kwargs)
            except PeriodicExecutionCancelled:
                return {"execution_id": execution_id, "status": "cancelling"}
    return run


def request_periodic_cancellation(execution_id, user_id):
    get_sync_redis().set(cancellation_key(execution_id), json.dumps({
        "requested_by": user_id, "requested_at": datetime.utcnow().isoformat(),
    }), ex=REQUEST_TTL, nx=True)


def release_execution_lock(db, execution_id, task_id):
    """An older cancelled/duplicate execution must not unlock a newer run."""
    from backend.db.models import SRCPeriodicTask, SRCPeriodicExecution
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).with_for_update().populate_existing().first()
    if not task:
        return
    latest = db.query(SRCPeriodicExecution).filter_by(task_id=task_id).order_by(SRCPeriodicExecution.id.desc()).first()
    if latest and latest.id > execution_id and latest.status not in {"completed", "failed", "cancelled"}:
        db.commit()
        return
    task.locked = False
    task.locked_at = None
    db.commit()
