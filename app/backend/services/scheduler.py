"""Scan scheduler — manages periodic scan schedules."""

import logging
from datetime import datetime

from backend.core.config import get_setting
from backend.core.database import SessionLocal
from backend.db.models import ScanSchedule, ScanTask, Project
from backend.services.branch_policy import resolve_default_branch_from_policy
from backend.tasks.grype_db_task import update_grype_db_task

logger = logging.getLogger(__name__)

_scheduler = None


def init_scheduler():
    """Initialize the scheduler and load active schedules."""
    global _scheduler
    try:
        from apscheduler.schedulers.background import BackgroundScheduler

        _scheduler = BackgroundScheduler(timezone="UTC")
        _load_schedules()
        _load_periodic_tasks()
        _add_db_backup_job()
        _add_grype_db_update_job()
        _add_staging_cleanup_job()
        _add_pr_webhook_throttle_recovery_job()
        _add_scan_effect_recovery_job()
        _add_grc_callback_recovery_job()
        _scheduler.add_job(_update_vulnerability_sla, "interval", hours=1, id="vulnerability_sla",
                           replace_existing=True, coalesce=True, next_run_time=datetime.utcnow())
        _scheduler.start()
        logger.info("Scan scheduler started")
    except ImportError:
        logger.warning("APScheduler not installed — scheduled scans disabled")
    except Exception as e:
        logger.error(f"Failed to start scheduler: {e}")


def shutdown_scheduler():
    """Shutdown the scheduler."""
    if _scheduler:
        _scheduler.shutdown(wait=False)
        logger.info("Scan scheduler stopped")


def _update_vulnerability_sla():
    from backend.services.vulnerability_sla import update_sla_observations

    with SessionLocal() as db:
        update_sla_observations(db)


def _load_schedules():
    """Load active schedules from DB."""
    if not _scheduler:
        return

    from apscheduler.triggers.cron import CronTrigger

    db = SessionLocal()
    try:
        schedules = db.query(ScanSchedule).filter_by(is_active=True).all()
        for sched in schedules:
            try:
                trigger = CronTrigger.from_crontab(sched.cron_expression)
                _scheduler.add_job(
                    _run_scheduled_scan,
                    trigger=trigger,
                    args=[sched.id],
                    id=f"scan_schedule_{sched.id}",
                    replace_existing=True,
                )
                logger.info(f"Loaded schedule {sched.id}: {sched.cron_expression}")
            except Exception as e:
                logger.error(f"Failed to load schedule {sched.id}: {e}")
    finally:
        db.close()


def add_schedule(schedule_id: int, cron_expression: str):
    """Add or update a schedule in the running scheduler."""
    if not _scheduler:
        return

    from apscheduler.triggers.cron import CronTrigger

    try:
        trigger = CronTrigger.from_crontab(cron_expression)
        _scheduler.add_job(
            _run_scheduled_scan,
            trigger=trigger,
            args=[schedule_id],
            id=f"scan_schedule_{schedule_id}",
            replace_existing=True,
        )
    except Exception as e:
        logger.error(f"Failed to add schedule {schedule_id}: {e}")


def remove_schedule(schedule_id: int):
    """Remove a schedule from the running scheduler."""
    if not _scheduler:
        return
    try:
        _scheduler.remove_job(f"scan_schedule_{schedule_id}")
    except Exception:
        pass


def _add_db_backup_job():
    """Add daily DB backup job (02:00 UTC)."""
    if not _scheduler:
        return
    from apscheduler.triggers.cron import CronTrigger
    _scheduler.add_job(
        _run_db_backup,
        trigger=CronTrigger(hour=2, minute=0),
        id="db_backup",
        replace_existing=True,
    )
    logger.info("DB backup job scheduled (daily 02:00 UTC)")


def _add_staging_cleanup_job():
    """Clean up expired batch import staging directories every 30 minutes."""
    if not _scheduler:
        return
    from apscheduler.triggers.interval import IntervalTrigger
    _scheduler.add_job(
        _run_staging_cleanup,
        trigger=IntervalTrigger(minutes=30),
        id="batch_staging_cleanup",
        replace_existing=True,
    )
    logger.info("Batch staging cleanup job scheduled (every 30 min)")




def _add_pr_webhook_throttle_recovery_job():
    """Recover due durable PR throttle rows without request-thread sleeps."""
    if not _scheduler:
        return
    from apscheduler.triggers.interval import IntervalTrigger

    try:
        interval_seconds = max(
            5,
            int(
                get_setting(
                    "pr_webhook_throttle_recovery_interval_seconds",
                    "60",
                )
            ),
        )
    except (TypeError, ValueError):
        interval_seconds = 60
    _scheduler.add_job(
        _run_pr_webhook_throttle_recovery,
        trigger=IntervalTrigger(seconds=interval_seconds),
        id="pr_webhook_throttle_recovery",
        replace_existing=True,
        next_run_time=datetime.utcnow(),
    )
    logger.info(
        "PR webhook throttle recovery scheduled (every %ss)",
        interval_seconds,
    )


def _run_pr_webhook_throttle_recovery():
    """Dispatch due rows; keep them pending when Redis is still unavailable."""
    try:
        from backend.core.task_dispatcher import (
            recover_due_pr_webhook_throttle_evaluations,
        )

        result = recover_due_pr_webhook_throttle_evaluations()
        if result["due"]:
            logger.info("PR webhook throttle recovery result: %s", result)
    except Exception as exc:
        logger.error("PR webhook throttle recovery failed: %s", exc, exc_info=True)


def _add_scan_effect_recovery_job():
    """Recover pending/stale scan effect outbox rows."""
    if not _scheduler:
        return
    from apscheduler.triggers.interval import IntervalTrigger

    try:
        interval_seconds = int(
            get_setting("scan_effect_recovery_interval_seconds", "60")
        )
    except (TypeError, ValueError):
        interval_seconds = 60
    interval_seconds = max(10, min(3600, interval_seconds))
    _scheduler.add_job(
        _run_scan_effect_recovery,
        trigger=IntervalTrigger(seconds=interval_seconds),
        id="scan_effect_recovery",
        replace_existing=True,
        next_run_time=datetime.utcnow(),
    )
    logger.info("Scan effect recovery scheduled (every %ss)", interval_seconds)


def _run_scan_effect_recovery():
    """Dispatch effect rows to workers; never deliver provider effects in backend."""
    try:
        from backend.services.scan_effects import recover_scan_effect_deliveries

        dispatched = recover_scan_effect_deliveries()
        if dispatched:
            logger.info("Scan effect recovery dispatched %s rows", dispatched)
    except Exception as exc:
        logger.error("Scan effect recovery failed: %s", exc, exc_info=True)


def _add_grc_callback_recovery_job():
    """Recover GRC callback outbox rows on the existing 60-second cadence."""
    if not _scheduler:
        return
    from apscheduler.triggers.interval import IntervalTrigger

    _scheduler.add_job(
        _run_grc_callback_recovery,
        trigger=IntervalTrigger(seconds=60),
        id="grc_callback_recovery",
        replace_existing=True,
        next_run_time=datetime.utcnow(),
    )
    logger.info("GRC callback recovery scheduled (every 60s)")


def _run_grc_callback_recovery():
    """Finalize and dispatch rows; never perform callback HTTP in backend."""
    try:
        from backend.tasks.grc_callback_task import (
            recover_grc_callback_deliveries,
        )

        result = recover_grc_callback_deliveries()
        if any(result.values()):
            logger.info("GRC callback recovery result: %s", result)
    except Exception as exc:
        logger.error("GRC callback recovery failed: %s", exc, exc_info=True)




def _add_grype_db_update_job():
    """Add daily Grype vulnerability DB update job."""
    if not _scheduler:
        return
    import os
    if os.getenv('LIANSEC_MANAGED_UPDATES') == 'true':
        return  # Independent updater owns database schedules in this deployment.
    enabled = str(get_setting("grype_db_auto_update_enabled", "true")).lower()
    if enabled not in {"1", "true", "yes", "on"}:
        logger.info("Grype DB auto-update job disabled")
        return

    from apscheduler.triggers.cron import CronTrigger

    cron_expr = get_setting("grype_db_update_cron", "0 3 * * *")
    try:
        trigger = CronTrigger.from_crontab(cron_expr)
        _scheduler.add_job(
            _run_grype_db_update,
            trigger=trigger,
            id="grype_db_update",
            replace_existing=True,
        )
        logger.info("Grype DB update job scheduled (%s UTC)", cron_expr)
    except Exception as e:
        logger.error(f"Failed to schedule Grype DB update ({cron_expr}): {e}")


def _run_grype_db_update():
    """Dispatch Grype DB update to the worker container."""
    try:
        update_grype_db_task.delay(triggered_by="scheduler")
        logger.info("Scheduled Grype DB update dispatched to worker")
    except Exception as e:
        logger.error(f"Scheduled Grype DB update dispatch failed: {e}")


def _run_staging_cleanup():
    """Remove expired staging directories from batch CSV imports."""
    try:
        from backend.services.batch_service import cleanup_expired_staging
        cleanup_expired_staging()
    except Exception as e:
        logger.error(f"Staging cleanup error: {e}")


def _run_db_backup():
    """Run PostgreSQL backup via backup script.

    Backups are written to /app/data/backups which is bind-mounted from the
    host's ./backups/ directory, so they survive Docker volume deletion.
    """
    import os
    import subprocess
    script = "/app/scripts/backup-pg.sh"
    # Fallback to SQLite script for legacy deployments
    if not os.path.exists(script) or "postgresql" not in os.environ.get("DATABASE_URL", ""):
        script = "/app/scripts/backup-db.sh"
    try:
        result = subprocess.run(
            [script],
            capture_output=True, text=True, timeout=300,
        )
        if result.returncode == 0:
            last_line = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else "ok"
            logger.info(f"DB backup OK: {last_line}")
        else:
            logger.error(f"DB backup failed: {result.stderr[:500]}")
    except Exception as e:
        logger.error(f"DB backup error: {e}")


# ---------------------------------------------------------------------------
# Periodic SRC verification tasks
# ---------------------------------------------------------------------------


def _load_periodic_tasks():
    """Load active periodic SRC verification tasks from DB."""
    if not _scheduler:
        return

    from backend.db.models import SRCPeriodicTask

    db = SessionLocal()
    try:
        tasks = db.query(SRCPeriodicTask).filter_by(status="active").all()
        for task in tasks:
            try:
                _add_periodic_job(task)
                logger.info("Loaded periodic task %s: %s", task.id, task.schedule_type)
            except Exception as e:
                logger.error("Failed to load periodic task %s: %s", task.id, e)
    finally:
        db.close()


def add_periodic_task(task):
    """Add or update a periodic task in the scheduler. Accepts model or dict."""
    if not _scheduler:
        return
    _add_periodic_job(task)


def remove_periodic_task(task_id: int):
    """Remove a periodic task from the scheduler."""
    if not _scheduler:
        return
    try:
        _scheduler.remove_job(f"periodic_task_{task_id}")
        logger.info("Removed periodic task %s from scheduler", task_id)
    except Exception:
        pass


def _add_periodic_job(task):
    from apscheduler.triggers.cron import CronTrigger
    from apscheduler.triggers.interval import IntervalTrigger

    if task.schedule_type == "cron" and task.cron_expression:
        trigger = CronTrigger.from_crontab(task.cron_expression)
    elif task.schedule_type == "hourly":
        trigger = IntervalTrigger(hours=1)
    elif task.schedule_type == "weekly":
        trigger = CronTrigger(day_of_week="mon", hour=0, minute=0)
    else:  # daily (default)
        trigger = CronTrigger(hour=0, minute=0)

    _scheduler.add_job(
        _run_periodic_task,
        trigger=trigger,
        args=[task.id],
        id=f"periodic_task_{task.id}",
        replace_existing=True,
        misfire_grace_time=600,
        coalesce=True,
        max_instances=1,
    )


def _run_periodic_task(task_id: int):
    """Execute a periodic SRC verification run."""
    from datetime import datetime, timezone

    db = SessionLocal()
    try:
        from backend.db.models import SRCPeriodicTask, SRCPeriodicExecution
        from backend.services.periodic_executor import acquire_lock

        task = db.query(SRCPeriodicTask).filter_by(id=task_id, status="active").first()
        if not task:
            logger.warning("Periodic task %s not found or not active", task_id)
            return

        # Time window check
        if task.time_window_start and task.time_window_end:
            now = datetime.now(timezone.utc)
            current_time = now.strftime("%H:%M")
            if not (task.time_window_start <= current_time <= task.time_window_end):
                logger.debug(
                    "Periodic task %s outside time window (%s - %s)",
                    task_id, task.time_window_start, task.time_window_end,
                )
                return

        # Acquire lock
        if not acquire_lock(task_id, db):
            logger.warning("Periodic task %s is locked — skipping this cycle", task_id)
            return

        from sqlalchemy import func
        max_num = (
            db.query(func.max(SRCPeriodicExecution.execution_number))
            .filter_by(task_id=task_id)
            .scalar()
        )
        next_num = (max_num + 1) if max_num else 1
        execution = SRCPeriodicExecution(
            task_id=task_id,
            execution_number=next_num,
            status="running",
            phase="fetch",
            started_at=datetime.now(timezone.utc),
        )
        db.add(execution)
        db.commit()
        db.refresh(execution)

        try:
            from backend.tasks.periodic_task import periodic_execution_task
            periodic_execution_task.delay(execution.id, task_id)
            logger.info("Periodic task %s dispatched: execution=%s", task_id, execution.id)
        except Exception as e:
            logger.error("Failed to dispatch periodic task %s: %s", task_id, e)
            execution.status = "failed"
            execution.error_message = str(e)
            db.commit()
            from backend.services.periodic_executor import release_lock
            release_lock(task_id, db)

    except Exception as e:
        logger.error("Periodic task %s scheduler error: %s", task_id, e)
    finally:
        db.close()


def _run_scheduled_scan(schedule_id: int):
    """Execute a scheduled scan."""
    db = SessionLocal()
    try:
        schedule = db.query(ScanSchedule).filter_by(id=schedule_id, is_active=True).first()
        if not schedule:
            return

        project = db.query(Project).filter_by(id=schedule.project_id).first()
        if not project:
            return

        # Parse scan config
        import json
        scan_config = json.loads(schedule.scan_config) if schedule.scan_config else {}
        raw_scan_type = scan_config.get("scan_type", "sast")
        scan_type = {"ai": "sast", "tool": "sca"}.get(raw_scan_type, raw_scan_type)

        branch = scan_config.get("branch") or resolve_default_branch_from_policy(db, project.id)

        # Create scan task
        task = ScanTask(
            project_id=project.id,
            status="pending",
            trigger_type="scheduled",
            scan_type=scan_type,
            scan_mode=scan_config.get("scan_mode", "full"),
            branch=branch,
            triggered_by=f"schedule:{schedule_id}",
        )
        db.add(task)
        db.commit()
        db.refresh(task)

        # Update schedule
        schedule.last_run_at = datetime.utcnow()
        db.commit()

        # Dispatch
        from backend.core.task_dispatcher import dispatch_scan
        scan_request_dict = {
            "scan_type": scan_type,
            "scan_mode": scan_config.get("scan_mode", "full"),
            "branch": branch,
            "tool_types": scan_config.get("tool_types"),
            "enable_sca_denoise": scan_config.get("enable_sca_denoise", True),
        }
        dispatch_scan(task.id, project.name, scan_request_dict)

        logger.info(f"Scheduled scan triggered: schedule={schedule_id}, task={task.id}")

    except Exception as e:
        logger.error(f"Scheduled scan failed: {e}")
    finally:
        db.close()
