"""Celery application factory — graceful fallback when celery is not installed."""

import os
from pathlib import Path
from dotenv import load_dotenv

DOTENV_PATH = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(dotenv_path=DOTENV_PATH)

CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/0")
CELERY_RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND", "redis://localhost:6379/1")

_celery_available = False
UNBOUNDED_SOURCE_SCAN = 'execute_unbounded_source_scan'


class _DefaultTaskTimeLimits:
    """Keep the existing defaults per task so the prefork pool can allow exceptions."""

    def __init__(self, soft_limit, hard_limit):
        self.soft_limit = soft_limit
        self.hard_limit = hard_limit

    def annotate(self, task):
        if task.name == UNBOUNDED_SOURCE_SCAN:
            return None
        return {
            'soft_time_limit': task.soft_time_limit or self.soft_limit,
            'time_limit': task.time_limit or self.hard_limit,
        }


def _run_worker_startup_migrations():
    """Run legacy migrations best-effort but enforce feature invariants."""
    if os.getenv("SCHEMA_INITIALIZED_BY_API", "false").lower() == "true":
        from sqlalchemy import inspect
        from backend.core.database import engine
        required = {"scan_tasks", "local_usage_events", "agent_scan_tasks"}
        if not required.issubset(set(inspect(engine).get_table_names())):
            raise RuntimeError("Backend schema initialization is incomplete")
        return
    import logging

    from backend.core.database import engine
    from backend.db.migrations import (
        AgentScanFpMemorySchemaError,
        GRCIntegrationSchemaError,
        SCAMultiLicenseSchemaError,
        SASTPRWebhookRetestSchemaError,
        prepare_create_all_dependencies,
        run_pending_migrations,
    )

    try:
        prepare_create_all_dependencies(engine)
        run_pending_migrations(engine)
    except (
        AgentScanFpMemorySchemaError,
        GRCIntegrationSchemaError,
        SCAMultiLicenseSchemaError,
        SASTPRWebhookRetestSchemaError,
    ):
        logging.getLogger(__name__).exception(
            "worker_process_init: required feature schema is unsafe"
        )
        raise
    except Exception:
        logging.getLogger(__name__).exception(
            "worker_process_init: run_pending_migrations failed"
        )


def _handle_task_failure(
    sender=None,
    task_id=None,
    exception=None,
    args=None,
    kwargs=None,
    traceback=None,
    einfo=None,
    **_extra,
):
    """Celery ``task_failure`` signal handler — module-level so tests can
    import and invoke it directly.

    Invariant #2: records non-scan task failures into ``request_errors``.
    ``execute_scan`` writes its own ``log_text`` so we MUST early-return
    for that sender to avoid double-writing.
    """
    try:
        sender_name = getattr(sender, 'name', None)
        if sender_name == UNBOUNDED_SOURCE_SCAN:
            from billiard.exceptions import WorkerLostError
            if isinstance(exception, WorkerLostError) and args and isinstance(args[0], int):
                from datetime import datetime
                from backend.core.database import SessionLocal
                from backend.db.models import ScanTask
                with SessionLocal.begin() as db:
                    db.query(ScanTask).filter(
                        ScanTask.id == args[0], ScanTask.celery_task_id == task_id,
                        ScanTask.status.in_(['pending', 'running']),
                    ).update({'status': 'failed', 'completed_at': datetime.utcnow(),
                              'error_message': '源码审计 Worker 意外中断，已保存的发现可继续查看。'},
                             synchronize_session=False)
            return
        if sender_name == 'execute_scan':
            return
        from backend.services import error_sink

        task_name = getattr(sender, "name", None) or "unknown"
        trace_id = None
        if isinstance(kwargs, dict):
            trace_id = kwargs.get("trace_id")

        error_sink.record_task_failure(
            task_id=task_id,
            task_name=task_name,
            exc=exception or Exception("unknown"),
            task_args=args,
            trace_id=trace_id,
            source="celery",
        )
    except Exception:
        # Meta-fail safety — never raise out of a signal handler.
        import logging as _logging
        _logging.getLogger(__name__).exception(
            "task_failure signal handler failed"
        )


def _reap_orphan_agent_scan_tasks(db, now=None) -> dict[str, int]:
    """Mark Agent Scan rows abandoned by a previous worker as terminal.

    Agent Scan has two independent lifecycles on the same table:
    static/AI scan (`status`) and sandbox verification (`sandbox_status`).
    Worker startup used to reap only the static lifecycle, which left
    completed scans with `sandbox_status=pending/running` forever after a
    worker restart or crash.
    """
    from datetime import datetime

    from backend.agent_scan.models import AgentScanTask

    now = now or datetime.utcnow()
    counts = {"agent_scan": 0, "agent_sandbox": 0}

    agent_orphans = (
        db.query(AgentScanTask)
        .filter(AgentScanTask.status.in_(["pending", "running"]))
        .all()
    )
    for task in agent_orphans:
        task.status = "failed"
        task.error_message = (
            "Orphaned by worker restart — agent scan was interrupted. "
            "Retry to re-run."
        )
        task.completed_at = now
    counts["agent_scan"] = len(agent_orphans)

    sandbox_orphans = (
        db.query(AgentScanTask)
        .filter(AgentScanTask.sandbox_status.in_(["pending", "running"]))
        .all()
    )
    for task in sandbox_orphans:
        previous_result = (
            dict(task.sandbox_result)
            if isinstance(task.sandbox_result, dict)
            else {}
        )
        previous_result.update(
            {
                "classification": "orphaned_by_worker_restart",
                "error": (
                    "Orphaned by worker restart — sandbox verification "
                    "was interrupted. Retry sandbox verification."
                ),
                "previous_sandbox_status": task.sandbox_status,
            }
        )
        task.sandbox_status = "failed"
        task.sandbox_completed_at = now
        task.sandbox_result = previous_result
    counts["agent_sandbox"] = len(sandbox_orphans)

    return counts


try:
    from celery import Celery

    def _read_setting(key: str, default: str) -> int:
        """Read a setting from DB at worker startup. Falls back to env/default."""
        try:
            from backend.core.config import get_setting
            return int(get_setting(key, default))
        except Exception:
            return int(os.getenv(key.upper(), default))

    def make_celery() -> Celery:
        app = Celery(
            "security_scan",
            broker=CELERY_BROKER_URL,
            backend=CELERY_RESULT_BACKEND,
        )
        soft_limit = _read_setting("celery_soft_time_limit", "1800")
        hard_limit = _read_setting("celery_hard_time_limit", "1860")
        app.conf.update(
            task_serializer="json",
            accept_content=["json"],
            result_serializer="json",
            timezone="UTC",
            task_track_started=True,
            task_acks_late=True,
            task_reject_on_worker_lost=True,
            broker_transport_options={"visibility_timeout": 90000},
            worker_prefetch_multiplier=1,
            task_soft_time_limit=None,
            task_time_limit=None,
            broker_connection_retry_on_startup=True,
        )

        # Per-task time limit overrides (read from DB at worker startup)
        sandbox_soft = _read_setting("celery_sandbox_soft_time_limit", "630")
        sandbox_hard = _read_setting("celery_sandbox_hard_time_limit", "660")
        chain_soft = _read_setting("celery_chain_soft_time_limit", "900")
        chain_hard = _read_setting("celery_chain_hard_time_limit", "960")
        graph_soft = _read_setting("graph_build_timeout", "300")
        batch_soft = _read_setting(
            "batch_orchestrator_soft_time_limit", "86400"
        )
        batch_hard = _read_setting(
            "batch_orchestrator_hard_time_limit", "86700"
        )

        # Celery task_annotations: official per-task config mechanism
        app.conf.task_annotations = ({
            "execute_sandbox_verify": {
                "soft_time_limit": sandbox_soft,
                "time_limit": sandbox_hard,
            },
            "analyze_attack_chains": {
                "soft_time_limit": chain_soft,
                "time_limit": chain_hard,
            },
            "build_project_graph": {
                "soft_time_limit": graph_soft,
                "time_limit": graph_soft + 30,
            },
            "batch_orchestrator": {
                "soft_time_limit": batch_soft,
                "time_limit": batch_hard,
            },
        }, _DefaultTaskTimeLimits(soft_limit, hard_limit))

        # Route batch_orchestrator to a dedicated queue so it doesn't
        # block worker slots needed by actual work tasks (deadlock prevention)
        app.conf.task_routes = {
            "batch_orchestrator": {"queue": "orchestrator"},
        }

        app.autodiscover_tasks(["backend.tasks"])

        # Build custom CA bundle on worker startup (from Settings)
        from celery.signals import task_failure, worker_process_init, worker_ready

        @worker_process_init.connect
        def _init_ca_bundle(**kwargs):
            try:
                from backend.core.database import engine
                engine.dispose(close=False)
            except Exception:
                import logging as _logging
                _logging.getLogger(__name__).exception(
                    "worker_process_init: database engine dispose failed"
                )

            # F-LB7-M2 (Phase 7 deploy safety): the worker service depends
            # only on postgres+redis in docker-compose.yml, not on backend.
            # If the worker boots before the backend has applied pending
            # migrations (e.g. 037 adds ``scan_tasks.ai_scan_succeeded``,
            # 038 rewrites fingerprints to v2), the reconciler's Layer-2
            # AI guard in ``vuln_reconciler`` would crash on a missing
            # column. Re-run the idempotent migration runner here so the
            # worker self-heals regardless of startup order.
            # ``run_pending_migrations`` is guarded by ``inspect()`` on
            # every versioned migration so repeated invocation is a no-op
            # on an already-migrated DB (038 checks its sentinel row).
            from backend.db.migrations import (
                AgentScanFpMemorySchemaError,
                GRCIntegrationSchemaError,
                SCAMultiLicenseSchemaError,
                SASTPRWebhookRetestSchemaError,
            )

            try:
                _run_worker_startup_migrations()
            except (
                AgentScanFpMemorySchemaError,
                GRCIntegrationSchemaError,
                SCAMultiLicenseSchemaError,
                SASTPRWebhookRetestSchemaError,
            ) as exc:
                raise SystemExit(str(exc)) from exc

            try:
                from backend.core.ca_bundle import ensure_ca_bundle
                ensure_ca_bundle()
            except Exception:
                pass

            # Invariant #14: Celery hijacks root logger — re-install
            # TraceIdFilter on the celery.task / celery.worker loggers so
            # `%(trace_id)s` is populated inside task log lines.
            try:
                import logging as _logging
                from backend.core.logging_config import TraceIdFilter
                _filter = TraceIdFilter()
                for _name in ("celery.task", "celery.worker", "celery"):
                    _logging.getLogger(_name).addFilter(_filter)
            except Exception:
                pass

            # Ensure error_sink is importable in the worker so the
            # ``task_failure`` signal handler below can call it
            # (F-C1-3 — Phase 1 Challenger finding).
            try:
                import backend.services.error_sink  # noqa: F401
            except Exception:
                pass

        # Expose the actual signal receiver for executable startup tests.
        globals()["_worker_process_init_handler"] = _init_ca_bundle

        # Reap orphaned ScanTask / SkillCreationTask rows left behind by a
        # previous worker crash or restart. On a clean startup, any task row
        # still marked pending/running has no worker executing it — the
        # celery process that owned it is gone, so we mark it failed.
        # Fires once on MainProcess after worker is ready.
        @worker_ready.connect
        def _reap_orphan_tasks(sender=None, **kwargs):
            if os.getenv("DISABLE_GLOBAL_ORPHAN_REAPER", "false").lower() == "true":
                # Other live workers may own these rows; global startup state is not ownership evidence.
                return
            terminal_grc_group_ids = set()
            try:
                from datetime import datetime
                from backend.core.database import SessionLocal
                from backend.db.models import ScanTask, SkillCreationTask

                import logging
                _log = logging.getLogger(__name__)

                db = SessionLocal()
                try:
                    # ScanTask orphans
                    scan_orphans = (
                        db.query(ScanTask)
                        .filter(ScanTask.status.in_(["pending", "running"]))
                        .all()
                    )
                    terminal_grc_group_ids = {
                        str(task.group_id)
                        for task in scan_orphans
                        if task.group_id
                    }
                    for t in scan_orphans:
                        t.status = "failed"
                        t.error_message = (
                            "Orphaned by worker restart — scan was interrupted "
                            "mid-flight. Retry to re-run."
                        )
                        t.completed_at = datetime.utcnow()

                    # SkillCreationTask orphans — before marking failed, check
                    # whether the skill directory actually exists on disk.
                    # If it does, the subprocess succeeded but the status
                    # write got killed; mark completed instead.
                    from backend.core.config import config as app_config
                    from backend.db.models import SkillMapping
                    import json

                    skill_orphans = (
                        db.query(SkillCreationTask)
                        .filter(SkillCreationTask.status.in_(["pending", "running"]))
                        .all()
                    )
                    for t in skill_orphans:
                        try:
                            cfg = json.loads(t.config_json or "{}")
                        except (json.JSONDecodeError, TypeError):
                            cfg = {}
                        raw_name = cfg.get("name") or t.name or ""
                        full_name = (
                            raw_name
                            if raw_name.startswith("security-review-skill")
                            else f"security-review-skill-for-{raw_name}"
                        )
                        skill_path = os.path.join(app_config.SKILLS_DIR, full_name)
                        if raw_name and os.path.isdir(skill_path):
                            t.status = "completed"
                            t.result_skill_name = full_name
                            t.completed_at = datetime.utcnow()
                            # Ensure SkillMapping row exists
                            if not db.query(SkillMapping).filter_by(skill_name=full_name).first():
                                db.add(SkillMapping(
                                    skill_name=full_name,
                                    display_name=full_name,
                                    description="Auto-registered by orphan reaper",
                                    skill_type="project_specific" if cfg.get("mode") == "project" else "generic",
                                ))
                        else:
                            t.status = "failed"
                            t.error_message = (
                                "Orphaned by worker restart — skill creation "
                                "was interrupted before completion."
                            )
                            t.completed_at = datetime.utcnow()

                    agent_counts = _reap_orphan_agent_scan_tasks(db)

                    # BatchJob orphans
                    from backend.db.models import BatchJob
                    batch_orphans = (
                        db.query(BatchJob)
                        .filter(BatchJob.status == "running")
                        .all()
                    )
                    for t in batch_orphans:
                        t.status = "failed"
                        t.completed_at = datetime.utcnow()

                    db.commit()
                    agent_orphans = agent_counts["agent_scan"]
                    sandbox_orphans = agent_counts["agent_sandbox"]
                    if (
                        scan_orphans
                        or skill_orphans
                        or agent_orphans
                        or sandbox_orphans
                        or batch_orphans
                    ):
                        _log.warning(
                            f"Orphan reaper: cleaned {len(scan_orphans)} scan + "
                            f"{len(skill_orphans)} skill-creation + "
                            f"{agent_orphans} agent-scan + "
                            f"{sandbox_orphans} agent-sandbox + "
                            f"{len(batch_orphans)} batch tasks"
                        )
                finally:
                    db.close()

                if terminal_grc_group_ids:
                    try:
                        from backend.tasks.grc_callback_task import (
                            notify_grc_group_terminal,
                        )
                    except Exception:
                        _log.exception(
                            "Orphan reaper could not load GRC callback "
                            "notifier"
                        )
                    else:
                        for group_id in sorted(terminal_grc_group_ids):
                            try:
                                notify_grc_group_terminal(group_id)
                            except Exception:
                                _log.exception(
                                    "Orphan reaper failed to finalize GRC "
                                    "group %s",
                                    group_id,
                                )
            except Exception as e:
                import logging
                logging.getLogger(__name__).error(f"Orphan reaper failed: {e}", exc_info=True)

        globals()["_worker_ready_reaper"] = _reap_orphan_tasks

        # Invariant #2: task_failure handler records non-scan task failures
        # into ``request_errors``. ScanTask (name="execute_scan") writes its
        # own ``log_text`` — the module-level ``_handle_task_failure`` early-
        # returns for that sender to avoid double-writing. We keep this
        # signal connected as a safety net for tasks that DO raise; the four
        # non-scan task bodies (sca_denoise, vuln_test, report_analyze, sbom)
        # swallow their own exceptions to update DB status, so they call
        # ``error_sink.record_task_failure`` explicitly from inside the
        # except-block instead of relying on this signal.
        task_failure.connect(_handle_task_failure)

        return app

    celery_app = make_celery()
    _celery_available = True

except ImportError:
    # Celery not installed — provide a stub so decorators don't break at import time
    class _StubTask:
        """Stub that mimics @celery_app.task(bind=True) decorator."""
        def __init__(self, fn, **kwargs):
            self._fn = fn
            self.name = kwargs.get("name", fn.__name__)

        def __call__(self, *args, **kwargs):
            return self._fn(None, *args, **kwargs)

        def delay(self, *args, **kwargs):
            raise RuntimeError("Celery not installed")

        def apply_async(self, *args, **kwargs):
            raise RuntimeError("Celery not installed")

    class _StubCelery:
        """Stub Celery app that makes @celery_app.task() a no-op decorator."""
        def task(self, *deco_args, **deco_kwargs):
            # Support both @celery_app.task and @celery_app.task(bind=True)
            if len(deco_args) == 1 and callable(deco_args[0]):
                return _StubTask(deco_args[0], **deco_kwargs)
            def wrapper(fn):
                return _StubTask(fn, **deco_kwargs)
            return wrapper

    celery_app = _StubCelery()
