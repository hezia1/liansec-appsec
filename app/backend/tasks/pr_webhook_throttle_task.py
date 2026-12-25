"""Celery task for evaluating pending PR webhook throttle states."""

import logging

from backend.core.celery_app import celery_app
from backend.core.database import SessionLocal
from backend.core.trace_context import (
    get_trace_id,
    new_trace_id,
    reset_trace_id,
    set_trace_id,
)
from backend.services.pr_webhook_throttle import evaluate_pr_webhook_throttle_state

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="pr_webhook_throttle.evaluate", max_retries=1)
def evaluate_pr_webhook_throttle_task(
    self,
    state_id: int,
    trace_id: str | None = None,
):
    token = set_trace_id(trace_id or get_trace_id() or new_trace_id())
    db = SessionLocal()
    try:
        return evaluate_pr_webhook_throttle_state(db, state_id)
    except Exception:
        logger.exception(
            "PR webhook throttle evaluator failed for state %s",
            state_id,
        )
        raise
    finally:
        db.close()
        reset_trace_id(token)


# Compatibility name used by existing task registration and dispatch callers.
pr_webhook_throttle_evaluation_task = evaluate_pr_webhook_throttle_task
