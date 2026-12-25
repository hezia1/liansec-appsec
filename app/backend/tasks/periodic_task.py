"""Celery tasks for periodic SRC verification pipeline."""

import logging
from datetime import datetime, timezone

from backend.core.celery_app import celery_app
from backend.core.database import SessionLocal
from backend.core.trace_context import (
    new_trace_id,
    reset_trace_id,
    set_trace_id,
)

from backend.services.periodic_cancellation import (
    cancellable_periodic_worker, check_cancellation, cancellation_requested,
    operations_active, release_execution_lock,
)

logger = logging.getLogger(__name__)

try:
    from celery.exceptions import Retry
except ImportError:
    class Retry(Exception):
        pass


@celery_app.task(bind=True, name="periodic_execution", soft_time_limit=3600, time_limit=4200)
@cancellable_periodic_worker
def periodic_execution_task(
    self,
    execution_id: int,
    task_id: int,
    trace_id: str | None = None,
):
    """Run a full periodic execution pipeline (fetch → parse → verify → submit → notify)."""
    _trace_token = set_trace_id(trace_id or new_trace_id())
    db = SessionLocal()
    try:
        from backend.db.models import SRCPeriodicExecution, SRCPeriodicTask
        from backend.services.periodic_executor import run_full_pipeline, release_lock

        execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id).first()
        task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()

        if not execution or not task:
            logger.error("Execution %s or task %s not found", execution_id, task_id)
            return

        if execution.status in ("completed", "failed", "cancelled", "cancelling"):
            logger.info("Execution %s already in terminal state %s", execution_id, execution.status)
            return

        result = run_full_pipeline(execution_id, task_id, db)

        # Send notification for terminal states
        check_cancellation(execution_id)
        if result.get("status") in ("completed", "failed"):
            from backend.services.periodic_executor import run_notify_phase
            execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id).first()
            task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
            if execution and task:
                try:
                    run_notify_phase(execution, task, db)
                except Exception as e:
                    logger.exception("Notify phase failed: %s", e)

        # Release lock only for terminal states. Keep it held for paused states
        # (awaiting_credentials, awaiting_review) so the scheduler won't start a
        # concurrent execution while the user is filling credentials or reviewing.
        # The continue_task will release the lock when the pipeline resumes.
        #
        # Note: manual "submitting" means the user picks findings manually and a
        # later scheduled run may proceed.  Auto "submitting" means the
        # submission poller is still running, so keep the lock held.
        terminal_states = ("completed", "failed")
        paused_states = ("awaiting_credentials", "awaiting_review")
        if result.get("status") in terminal_states:
            release_execution_lock(db, execution_id, task_id)
        elif result.get("status") == "submitting" and task.approval_mode == "auto":
            logger.info(
                "Execution %s submitting via poller — lock NOT released",
                execution_id,
            )
        elif result.get("status") == "submitting":
            release_execution_lock(db, execution_id, task_id)
        elif result.get("status") in paused_states:
            logger.info(
                "Execution %s paused at %s — lock NOT released, "
                "scheduler will skip until user resumes",
                execution_id, result.get("status"),
            )
        else:
            release_execution_lock(db, execution_id, task_id)

    except Exception as e:
        logger.exception("Periodic execution %s failed: %s", execution_id, e)
        try:
            from backend.services.periodic_executor import release_lock
            release_execution_lock(db, execution_id, task_id)
        except Exception:
            pass
    finally:
        db.close()
        reset_trace_id(_trace_token)


@celery_app.task(bind=True, name="periodic_execution_continue", soft_time_limit=3600, time_limit=4200)
@cancellable_periodic_worker
def periodic_execution_continue_task(
    self,
    execution_id: int,
    task_id: int,
    trace_id: str | None = None,
    start_from_phase: str = "verify",
):
    """Continue a paused periodic execution from the given phase.

    Default start_from_phase is "verify" (for awaiting_credentials).
    Use "testcase" when continuing after manual review.
    """
    _trace_token = set_trace_id(trace_id or new_trace_id())
    db = SessionLocal()
    try:
        from backend.db.models import SRCPeriodicExecution, SRCPeriodicTask
        from backend.services.periodic_executor import run_full_pipeline, release_lock

        execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id).first()
        task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()

        if not execution or not task:
            logger.error("Execution %s or task %s not found", execution_id, task_id)
            return

        valid_pause_states = {
            "verify": "awaiting_credentials",
            "testcase": "awaiting_review",
        }
        expected_status = valid_pause_states.get(start_from_phase)
        if expected_status and execution.status != expected_status:
            logger.warning(
                "Execution %s has status=%s, expected %s for start_from=%s",
                execution_id, execution.status, expected_status, start_from_phase,
            )
            return

        result = run_full_pipeline(execution_id, task_id, db, start_from_phase=start_from_phase)

        check_cancellation(execution_id)
        if result.get("status") in ("completed", "failed"):
            from backend.services.periodic_executor import run_notify_phase
            execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id).first()
            task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
            if execution and task:
                try:
                    run_notify_phase(execution, task, db)
                except Exception as e:
                    logger.exception("Notify phase failed: %s", e)

        if result.get("status") == "submitting" and task.approval_mode == "auto":
            logger.info(
                "Execution %s submitting via poller — lock NOT released",
                execution_id,
            )
        else:
            release_execution_lock(db, execution_id, task_id)

    except Exception as e:
        logger.exception("Continue execution %s failed: %s", execution_id, e)
        try:
            from backend.services.periodic_executor import release_lock
            release_execution_lock(db, execution_id, task_id)
        except Exception:
            pass
    finally:
        db.close()
        reset_trace_id(_trace_token)


@celery_app.task(
    bind=True,
    name="periodic_submission_poll",
    soft_time_limit=7200,
    time_limit=7500,
    default_retry_delay=60,
    max_retries=120,
)
@cancellable_periodic_worker
def periodic_submission_poll_task(self, execution_id: int, task_id: int):
    """Poll until SRC VulnTest jobs finish, then submit or draft report actions.

    This absorbs ADD-Strike's async submit fix while preserving the current
    product boundary: MCP-backed writeback creates external action drafts only;
    sending remains controlled by the separate approval/idempotency workflow.
    """
    db = SessionLocal()
    try:
        from collections import defaultdict

        from backend.db.models import SRCPeriodicExecution, SRCPeriodicTask, SRCReportFinding
        from backend.services.periodic_executor import (
            _source_kind,
            _submit_to_audit,
            _sync_vuln_test_results,
            _update_summary,
            release_lock,
        )
        from backend.services.src_report_status import (
            PERIODIC_PENDING_VERIFICATION,
            PERIODIC_VERIFIED,
        )

        def _fetch_context():
            db.rollback()
            execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id).first()
            task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
            findings = (
                db.query(SRCReportFinding)
                .filter_by(periodic_execution_id=execution_id)
                .all()
            )
            return execution, task, findings

        execution, task, all_findings = _fetch_context()
        if not execution or not task:
            logger.error("Submission poll for execution %s / task %s: not found", execution_id, task_id)
            return

        _sync_vuln_test_results(execution, db)
        db.commit()
        execution, task, all_findings = _fetch_context()

        by_report: dict[int, list[SRCReportFinding]] = defaultdict(list)
        for finding in all_findings:
            by_report[finding.report_id].append(finding)

        pending_values = {PERIODIC_PENDING_VERIFICATION, "pending_verification", "待验证"}
        verified_values = {PERIODIC_VERIFIED, "verified", "pending_submit", "已验证"}
        submitted_values = {"submitted", "已提交"}
        still_pending = sum(
            1
            for findings in by_report.values()
            if any(
                f.vuln_test_id and f.periodic_status in pending_values
                for f in findings
            )
        )
        submitted_reports = 0
        drafted_reports = 0

        if still_pending > 0:
            logger.info(
                "Submission poll execution %s: %d report(s) still pending, "
                "%d submitted, %d drafted; retry %d/%d",
                execution_id,
                still_pending,
                submitted_reports,
                drafted_reports,
                self.request.retries + 1,
                self.max_retries,
            )
            self.retry()

        for report_id, findings in by_report.items():
            check_cancellation(execution_id)
            if all(f.periodic_status in submitted_values for f in findings):
                continue

            report_findings = [
                f for f in findings
                if f.periodic_status in verified_values
            ]
            if not report_findings:
                continue

            if _source_kind(task) == "mcp":
                from backend.services.src_external_actions import create_external_action_drafts

                drafted = create_external_action_drafts(
                    db,
                    task,
                    execution,
                    findings=report_findings,
                )
                if drafted:
                    drafted_reports += 1
            elif (task.skill_md_raw or "").strip():
                submitted = _submit_to_audit(
                    execution,
                    task,
                    db,
                    findings=report_findings,
                )
                if submitted:
                    submitted_reports += 1

        check_cancellation(execution_id)
        _sync_vuln_test_results(execution, db)
        _update_summary(execution, db)
        execution.status = "completed"
        execution.completed_at = datetime.now(timezone.utc)
        db.commit()

        release_execution_lock(db, execution_id, task_id)
        logger.info(
            "Execution %s submission complete: %d submitted report(s), %d drafted report(s)",
            execution_id,
            submitted_reports,
            drafted_reports,
        )

    except Retry:
        raise
    except Exception as e:
        logger.exception("Submission poll execution %s failed: %s", execution_id, e)
        try:
            from backend.db.models import SRCPeriodicExecution
            from backend.services.periodic_executor import release_lock

            execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id).first()
            if execution:
                execution.status = "failed"
                execution.error_message = f"Submission poll failed: {str(e)}"
                db.commit()
            release_execution_lock(db, execution_id, task_id)
        except Exception:
            pass
    finally:
        db.close()


@celery_app.task(bind=True, name="periodic_cancel_execution", soft_time_limit=420, time_limit=480, max_retries=960)
def periodic_cancel_execution_task(self, execution_id: int, task_id: int):
    """Acknowledge stop only after active phases and owned verification children stop."""
    import asyncio
    import json
    import uuid
    from sqlalchemy import or_
    from backend.core.redis_client import get_sync_redis
    from backend.db.models import SRCPeriodicExecution, SRCReportFinding, SRCExternalAction, VulnTest, User
    from backend.services.periodic_cancellation import cancellation_key
    redis = get_sync_redis()
    lock_key = f"liansec:periodic:{execution_id}:cancel-confirmation"
    token = uuid.uuid4().hex
    if not redis.set(lock_key, token, nx=True, ex=600):
        raise self.retry(countdown=15)
    db = SessionLocal()
    try:
        execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id, task_id=task_id).first()
        if not execution or execution.status == "cancelled" or not cancellation_requested(execution_id):
            return
        if operations_active(task_id, execution_id):
            raise self.retry(countdown=15)
        test_ids = {test_id for (test_id,) in db.query(SRCReportFinding.vuln_test_id).filter_by(periodic_execution_id=execution_id).filter(SRCReportFinding.vuln_test_id.isnot(None)).all()}
        shared_ids = {test_id for (test_id,) in db.query(SRCReportFinding.vuln_test_id).filter(SRCReportFinding.vuln_test_id.in_(test_ids), or_(SRCReportFinding.periodic_execution_id != execution_id, SRCReportFinding.periodic_execution_id.is_(None))).all()}
        owned_ids = test_ids - shared_ids
        active_children = db.query(VulnTest).filter(VulnTest.id.in_(owned_ids), VulnTest.status.in_(["pending", "running"])).all()
        request = json.loads(redis.get(cancellation_key(execution_id)))
        tracked_children = set(request.get("cancelled_test_ids", [])) | {child.id for child in active_children}
        request["cancelled_test_ids"] = sorted(tracked_children)
        from backend.services.periodic_cancellation import REQUEST_TTL
        redis.set(cancellation_key(execution_id), json.dumps(request), ex=REQUEST_TTL)
        user = db.query(User).filter_by(id=request.get("requested_by")).first()
        async def cancel_child(test_id):
            raise RuntimeError("历史验证子任务仍显示活动，停止状态需人工核对；旧执行器已删除")
        async def cancel_batch():
            await asyncio.gather(*(cancel_child(test.id) for test in active_children[:10]))
        if active_children:
            asyncio.run(cancel_batch())
        db.rollback()
        children = db.query(VulnTest).filter(VulnTest.id.in_(owned_ids)).all()
        waiting = []
        for child in children:
            if child.status in {"pending", "running"}:
                waiting.append(child.id)
            elif child.started_at and child.id in tracked_children:
                if not child.celery_task_id:
                    waiting.append(child.id)
                elif celery_app.AsyncResult(child.celery_task_id).state not in {"SUCCESS", "FAILURE", "REVOKED"}:
                    waiting.append(child.id)
        if waiting or operations_active(task_id, execution_id):
            raise self.retry(countdown=15)
        execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id, task_id=task_id).with_for_update().populate_existing().first()
        if not execution:
            return
        # Unsent drafts belong to this execution; already sending/sent actions are preserved.
        drafts = db.query(SRCExternalAction).filter(SRCExternalAction.periodic_execution_id == execution_id, SRCExternalAction.status.in_(["draft", "approved"])).all()
        for draft in drafts:
            draft.status = "cancelled"
        execution.status = "cancelled"
        execution.completed_at = datetime.now(timezone.utc)
        execution.error_message = "Cancelled by user" + (f"; {len(shared_ids)} shared verification task(s) preserved" if shared_ids else "")
        db.commit()
        release_execution_lock(db, execution_id, task_id)
        from backend.core.audit import audit_logger
        audit_logger.log(action="periodic_execution.cancelled", user=user, resource_type="periodic_execution", resource_id=str(execution_id), details={"owned_tests": len(owned_ids), "shared_tests_preserved": len(shared_ids), "unsent_drafts_cancelled": len(drafts)})
        return {"execution_id": execution_id, "status": "cancelled"}
    except Retry:
        raise
    except Exception:
        db.rollback()
        execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id, task_id=task_id).first()
        if execution and execution.status != "cancelled":
            execution.status = "cancelling"
            execution.error_message = "Cancellation confirmation has not completed; retry cancellation or inspect Worker status"
            db.commit()
        raise
    finally:
        db.close()
        # Compare-and-delete cannot remove another confirmation job's renewed lock.
        redis.eval("if redis.call('get',KEYS[1]) == ARGV[1] then return redis.call('del',KEYS[1]) else return 0 end", 1, lock_key, token)


@celery_app.task(bind=True, name="periodic_connectivity_test", soft_time_limit=360, time_limit=420)
def periodic_connectivity_test_task(
    self,
    skill_md_content: str,
    task_id: int | None = None,
    trace_id: str | None = None,
):
    """Run connectivity test for fetch + audit APIs defined in skill.md."""
    _trace_token = set_trace_id(trace_id or new_trace_id())
    try:
        from backend.services.periodic_connectivity import run_connectivity_test
        return run_connectivity_test(skill_md_content, task_id)
    except Exception as e:
        logger.exception("Connectivity test failed: %s", e)
        return {
            "fetch_ok": False,
            "fetch_detail": f"测试异常: {str(e)}",
            "audit_ok": False,
            "audit_detail": f"测试异常: {str(e)}",
            "overall_ok": False,
        }
    finally:
        reset_trace_id(_trace_token)
