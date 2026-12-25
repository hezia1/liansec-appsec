"""Task dispatcher — Celery with BackgroundTasks fallback."""

from datetime import datetime
import logging
from typing import Optional

from backend.core.trace_context import (
    get_trace_id,
    new_trace_id,
    reset_trace_id,
    set_trace_id,
)

logger = logging.getLogger(__name__)

_redis_available: Optional[bool] = None


def _check_redis() -> bool:
    """Check if Redis and Celery are both available."""
    global _redis_available
    if _redis_available is not None:
        return _redis_available

    try:
        from backend.core.celery_app import _celery_available
        if not _celery_available:
            raise ImportError("Celery not installed")
        import redis
        from backend.core.celery_app import CELERY_BROKER_URL
        r = redis.from_url(CELERY_BROKER_URL, socket_timeout=2)
        r.ping()
        _redis_available = True
        logger.info("Redis available — using Celery for task dispatch")
    except Exception:
        _redis_available = False
        logger.warning("Redis/Celery unavailable — falling back to BackgroundTasks")
    return _redis_available


def reset_redis_check():
    """Reset cached Redis check (for testing)."""
    global _redis_available
    _redis_available = None


def dispatch_scan(
    task_id: int,
    project_name: str,
    scan_request_dict: dict,
    background_tasks=None,
    *,
    allow_unbounded_sast=False,
) -> dict:
    """Dispatch a scan task.

    Uses Celery if Redis is available, otherwise falls back to BackgroundTasks.

    Returns:
        {"dispatcher": "celery"|"background", "celery_task_id": str|None}
    """
    global _redis_available
    from backend.tasks.scan_task import execute_scan_task, execute_unbounded_source_scan_task
    selected_task = execute_scan_task
    if (allow_unbounded_sast and scan_request_dict.get('scan_type') == 'sast'
            and scan_request_dict.get('scan_mode', 'full') in ('full', 'file', 'pr', 'diff')):
        from backend.core.config import get_setting
        if get_setting('scan_timeout_seconds', '1800') == '0':
            selected_task = execute_unbounded_source_scan_task
    if _check_redis():
        try:
            result = selected_task.delay(
                task_id, project_name, scan_request_dict, trace_id=get_trace_id(),
            )
            logger.info(f"Scan {task_id} dispatched via Celery: {result.id}")
            return {"dispatcher": "celery", "celery_task_id": result.id}
        except Exception:
            _redis_available = False
            logger.exception(
                "Scan %s Celery enqueue failed; falling back to BackgroundTasks",
                task_id,
            )

    # Fallback to BackgroundTasks
    if background_tasks is None:
        raise RuntimeError("No BackgroundTasks provided and Redis unavailable")

    background_tasks.add_task(
        selected_task, task_id, project_name, scan_request_dict, trace_id=get_trace_id(),
    )
    logger.info(f"Scan {task_id} dispatched via BackgroundTasks")
    return {"dispatcher": "background", "celery_task_id": None}


def dispatch_pr_webhook_throttle_evaluation(
    state_id: int,
    eta: datetime | None = None,
    background_tasks=None,
) -> dict:
    global _redis_available
    trace_id = get_trace_id()
    if _check_redis():
        from backend.tasks.pr_webhook_throttle_task import (
            evaluate_pr_webhook_throttle_task,
        )
        try:
            result = evaluate_pr_webhook_throttle_task.apply_async(
                args=[state_id],
                eta=eta,
                kwargs={"trace_id": trace_id},
            )
            logger.info(
                "PR webhook throttle state %s evaluator dispatched: %s",
                state_id,
                result.id,
            )
            return {"dispatcher": "celery", "celery_task_id": result.id}
        except Exception:
            _redis_available = False
            logger.exception(
                "PR webhook throttle state %s Celery enqueue failed; "
                "falling back to BackgroundTasks",
                state_id,
            )

    if eta is not None and eta > datetime.utcnow():
        logger.warning(
            "PR webhook throttle state %s remains durable in the database until "
            "its future ETA because Redis is unavailable",
            state_id,
        )
        return {
            "dispatcher": "database_pending",
            "celery_task_id": None,
            "reason": "redis_unavailable_future_eta",
        }

    if background_tasks is None:
        raise RuntimeError("No BackgroundTasks provided and Redis unavailable")

    from backend.tasks.pr_webhook_throttle_task import evaluate_pr_webhook_throttle_task
    _bg_run = _make_fallback_runner(
        evaluate_pr_webhook_throttle_task,
        "pr_webhook_throttle.evaluate",
        trace_id,
    )

    background_tasks.add_task(_bg_run, state_id)
    return {"dispatcher": "background", "celery_task_id": None}


def recover_due_pr_webhook_throttle_evaluations(
    *,
    db=None,
    now: datetime | None = None,
) -> dict[str, int]:
    """Re-enqueue durable throttle rows whose ETA has elapsed.

    The API scheduler calls this on startup and at a short interval. It never
    waits in-process: if Redis is still unavailable, rows remain pending for
    the next pass. Evaluator delivery is idempotent, so overlapping scheduler
    processes are safe.
    """
    from backend.core.config import get_setting
    from backend.db.models import PRWebhookThrottleState

    owns_session = db is None
    if owns_session:
        from backend.core.database import SessionLocal

        db = SessionLocal()
    now = now or datetime.utcnow()
    try:
        try:
            batch_size = max(
                1,
                int(
                    get_setting(
                        "pr_webhook_throttle_recovery_batch_size",
                        "100",
                    )
                ),
            )
        except (TypeError, ValueError):
            batch_size = 100
        due_ids = [
            row[0]
            for row in (
                db.query(PRWebhookThrottleState.id)
                .filter(
                    PRWebhookThrottleState.decision_status == "pending",
                    PRWebhookThrottleState.next_eligible_at.is_not(None),
                    PRWebhookThrottleState.next_eligible_at <= now,
                )
                .order_by(PRWebhookThrottleState.next_eligible_at.asc())
                .limit(batch_size)
                .all()
            )
        ]
    finally:
        if owns_session:
            db.close()

    # A previous outage caches the negative probe. Each bounded sweep gets one
    # fresh Redis probe so recovery does not require another webhook delivery.
    reset_redis_check()
    dispatched = 0
    unavailable = 0
    for state_id in due_ids:
        try:
            dispatch_pr_webhook_throttle_evaluation(state_id)
            dispatched += 1
        except Exception as exc:
            unavailable += 1
            logger.warning(
                "PR webhook throttle due-state recovery could not dispatch "
                "state %s: %s",
                state_id,
                exc.__class__.__name__,
            )
    return {
        "due": len(due_ids),
        "dispatched": dispatched,
        "unavailable": unavailable,
    }


def dispatch_sbom_generation(
    project_id: int,
    branch: str,
    repo_url: str | None = None,
    local_path: str | None = None,
    background_tasks=None,
) -> dict:
    """Dispatch SBOM generation to worker."""
    trace_id = get_trace_id()

    if _check_redis():
        from backend.tasks.sbom_task import generate_sbom_task
        result = generate_sbom_task.delay(
            project_id, branch, repo_url, local_path, trace_id=trace_id,
        )
        logger.info(
            "SBOM generation for project %s/%s dispatched via Celery: %s",
            project_id,
            branch,
            result.id,
        )
        return {"dispatcher": "celery", "celery_task_id": result.id}

    if background_tasks is None:
        raise RuntimeError("No BackgroundTasks provided and Redis unavailable")

    from backend.tasks.sbom_task import generate_sbom_task
    _bg_run = _make_fallback_runner(
        generate_sbom_task, "generate_sbom", trace_id,
    )
    # Positional shape: (self, project_id, branch, repo_url, local_path) —
    # ``self`` is None because BackgroundTasks is not a bound Celery task.
    background_tasks.add_task(
        _bg_run, None, project_id, branch, repo_url, local_path,
    )
    logger.info(f"SBOM generation for project {project_id}/{branch} dispatched via BackgroundTasks")
    return {"dispatcher": "background", "celery_task_id": None}


def _make_fallback_runner(task_fn, task_name: str, captured_trace_id: Optional[str]):
    """Build the Invariant #11 closure for BackgroundTasks fallback paths.

    Captures ``trace_id`` at dispatch time (ContextVar may be cleared by the
    time BackgroundTasks actually run — F-R2-4). Installs the captured value
    into the ContextVar so the task body sees it via ``get_trace_id()``; any
    exception is recorded to ``request_errors`` with
    ``source='dispatcher_fallback'`` and re-raised.
    """
    # F-PH2-3: when Celery is not installed, ``task_fn`` is a ``_StubTask``
    # whose ``__call__`` injects ``None`` as the first arg (simulating
    # Celery's bound-``self``). Callers already pass ``None`` explicitly as
    # the first positional arg to keep the shape consistent with the
    # Celery-installed path, so invoking the stub would result in
    # ``(None, None, *rest)`` and crash the underlying function. Unwrap
    # to the plain function to avoid the double-self injection.
    unwrapped = getattr(task_fn, "_fn", task_fn)

    def _bg_run(*args, **kwargs):
        token = set_trace_id(captured_trace_id or new_trace_id())
        try:
            return unwrapped(*args, **kwargs)
        except Exception as exc:
            try:
                from backend.services import error_sink
                error_sink.record_task_failure(
                    task_id=None,
                    task_name=task_name,
                    exc=exc,
                    task_args=(args, kwargs),
                    trace_id=get_trace_id(),
                    source="dispatcher_fallback",
                )
            except Exception:
                logger.exception(
                    "dispatcher fallback error_sink.record_task_failure failed"
                )
            raise
        finally:
            reset_trace_id(token)

    return _bg_run




def dispatch_skill_creation(
    creation_task_id: int,
    config_dict: dict,
    background_tasks=None,
) -> dict:
    """Dispatch a skill creation task."""
    trace_id = get_trace_id()

    if _check_redis():
        from backend.tasks.skill_creation_task import create_skill_task
        result = create_skill_task.delay(
            creation_task_id, config_dict, trace_id=trace_id,
        )
        logger.info(f"Skill creation {creation_task_id} dispatched via Celery: {result.id}")
        return {"dispatcher": "celery", "celery_task_id": result.id}

    if background_tasks is None:
        raise RuntimeError("No BackgroundTasks provided and Redis unavailable")

    from backend.tasks.skill_creation_task import create_skill_task
    _bg_run = _make_fallback_runner(
        create_skill_task, "create_skill", trace_id,
    )
    # Positional shape unified with dispatch_vuln_test: pass ``None`` as
    # self-placeholder so both fallback paths look identical.
    background_tasks.add_task(_bg_run, None, creation_task_id, config_dict)
    logger.info(f"Skill creation {creation_task_id} dispatched via BackgroundTasks")
    return {"dispatcher": "background", "celery_task_id": None}
