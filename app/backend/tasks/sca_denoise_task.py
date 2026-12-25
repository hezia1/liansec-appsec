"""Celery task for SCA AI denoise.

Processes all HIGH+ severity SCA vulnerabilities in batches, assigns P0-P3
priority via Claude CLI /sca-ai-denoise skill.

Rev 2.1 PR2 Phase 2: body is now a thin wrapper around
``run_sca_denoise_and_propagate``. All batching / fallback / commit logic
lives in the helper so the auto (Quick SCA inline) and manual-retry paths
share a single implementation (D11).
"""

import json
import logging
from datetime import datetime

from backend.core.celery_app import celery_app
from backend.core.database import SessionLocal
from backend.core.trace_context import (
    new_trace_id,
    reset_trace_id,
    set_trace_id,
)
from backend.db.models import ProjectVulnerability, ScanTask
from backend.services.sca_denoise import run_sca_denoise_and_propagate
from backend.services.vuln_reconciler import reconcile_sca_vulnerabilities

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="sca_ai_denoise", max_retries=1)
def sca_ai_denoise_task(
    self,
    task_id: int,
    project_id: int,
    sbom_id: int,
    trace_id: str | None = None,
):
    """Run SCA AI denoise as a background Celery task.

    Thin wrapper around ``run_sca_denoise_and_propagate``. Handles Celery
    bookkeeping (status transitions, trace_id context, error_sink on
    catastrophic failure) and delegates the batching + AI calls to the
    helper.

    The helper never raises, so a ``denoise_failed`` outcome does NOT
    propagate an exception out of the task body — this avoids a Celery
    retry storm on persistent LLM failure. The user can explicitly retry
    from the UI banner (D11 / Phase 5).

    Args:
        trace_id: Optional upstream trace_id (Invariant #13).
    """
    # Invariant #13: set + reset ContextVar per task body.
    _trace_token = set_trace_id(trace_id or new_trace_id())
    db = SessionLocal()
    try:
        task = db.query(ScanTask).filter_by(id=task_id).first()
        if not task:
            logger.error(f"SCA denoise task {task_id} not found")
            return

        task.status = "running"
        task.started_at = datetime.utcnow()
        task.progress = 5
        db.commit()

        # Delegate all batching / AI / write-back to the shared helper.
        # Manual-retry progress range is wider than the inline auto path
        # because the task body is otherwise empty (B-M2).
        result = run_sca_denoise_and_propagate(
            db,
            task,
            sbom_id,
            progress_start=10,
            progress_end=95,
        )

        # Merge helper result into task.summary (D6). Preserve any keys a
        # previous run / caller may have written so we do not clobber
        # sibling metadata.
        existing_summary: dict = {}
        if task.summary:
            try:
                parsed = json.loads(task.summary)
                if isinstance(parsed, dict):
                    existing_summary = parsed
            except (json.JSONDecodeError, TypeError):
                existing_summary = {}

        existing_summary["denoise_failed"] = bool(result.get("failed"))
        existing_summary["denoise_reason"] = result.get("error")
        existing_summary["denoise_updated"] = result.get("updated", 0)
        existing_summary["denoise_total"] = result.get("total", 0)

        # Sync ai_priority into ProjectVulnerability via reconcile when
        # denoise actually updated rows. Manual trigger path does not run
        # a full scan pipeline, so reconcile must be called here.
        # Meta-fail pattern: reconcile failure does NOT change task.status
        # (denoise already succeeded; PV sync is a best-effort secondary step).
        if result.get("updated", 0) > 0 and not result.get("failed"):
            try:
                # The reconciler handles current and legacy rows. Never overwrite
                # unrelated versions by joining only on name and advisory.
                reconcile_sca_vulnerabilities(db, task_id, project_id, sbom_id)
                existing_summary["pv_synced"] = db.query(ProjectVulnerability).filter_by(
                    project_id=project_id, last_seen_scan_id=task_id, source="sca",
                ).count()
            except Exception:
                db.rollback()
                logger.exception("SCA priority synchronization failed for task %s", task_id)
                existing_summary["pv_sync_failed"] = True

        task.summary = json.dumps(existing_summary)

        # Always mark completed — helper-level failure is surfaced via
        # summary.denoise_failed, not via task.status. Raising out of here
        # would trigger Celery retries and, worse, wipe the summary on the
        # next attempt.
        task.status = "completed"
        task.progress = 100
        task.completed_at = datetime.utcnow()
        if task.started_at:
            task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
        db.commit()

        logger.info(
            f"SCA denoise task {task_id} completed: "
            f"{result.get('updated', 0)}/{result.get('total', 0)} updated, "
            f"{result.get('failed_batches', 0)} failed batches, "
            f"denoise_failed={bool(result.get('failed'))}"
        )

    except Exception as e:
        logger.error(f"SCA denoise task {task_id} failed: {e}", exc_info=True)
        # F-PH2-1: explicit error_sink call because we swallow the exception
        # below to update task.status — Celery's task_failure signal never
        # fires when the task body catches its own exceptions.
        try:
            from backend.services import error_sink
            from backend.core.trace_context import get_trace_id
            error_sink.record_task_failure(
                task_id=(
                    getattr(self.request, "id", None)
                    if self is not None and hasattr(self, "request")
                    else None
                ),
                task_name="sca_ai_denoise",
                exc=e,
                task_args=None,
                trace_id=get_trace_id(),
                source="celery",
            )
        except Exception:
            logger.exception("Failed to record task failure to error_sink")
        try:
            task = db.query(ScanTask).filter_by(id=task_id).first()
            if task:
                task.status = "failed"
                task.error_message = str(e)[:500]
                task.completed_at = datetime.utcnow()
                if task.started_at:
                    task.duration_ms = int(
                        (task.completed_at - task.started_at).total_seconds() * 1000
                    )
                db.commit()
        except Exception:
            pass
    finally:
        db.close()
        reset_trace_id(_trace_token)
