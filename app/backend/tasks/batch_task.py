"""Batch orchestrator Celery task."""

import json
import logging
import os
import re
import time
import uuid
from contextlib import contextmanager
from datetime import datetime

from backend.core.celery_app import celery_app
from backend.core.config import get_setting
from backend.db.models import BatchJob, Project, ScanTask, SkillCreationTask
from backend.services.branch_policy import resolve_default_branch_from_policy
from backend.services.scan_admission import acquire_global_scan_admission

logger = logging.getLogger(__name__)


def _batch_scan_task_count(options: dict) -> int:
    """Return how many ScanTask rows one batch scan item will create."""
    from backend.api.batch import normalize_batch_scan_options

    normalized = normalize_batch_scan_options(options)
    return 2 if normalized["enable_sast"] and normalized["enable_sca"] else 1


def _redact_workspace_error(text: str) -> str:
    """Redact URL credentials from workspace diagnostics."""
    def replace_credentials(match: re.Match) -> str:
        replacement = "***:***@" if ":" in match.group("userinfo") else "***@"
        return f"{match.group('scheme')}{replacement}"

    return re.sub(
        r"(?P<scheme>https?://)(?P<userinfo>[^/@\s]+)@",
        replace_credentials,
        text or "",
    )


def _workspace_unavailable_error(
    project: Project,
    clone_error: Exception | None,
) -> str:
    """Build a specific, secret-safe message for graph workspace failures."""
    reasons: list[str] = []
    if project.repo_url:
        if clone_error is not None:
            redacted_error = _redact_workspace_error(str(clone_error))
            reasons.append(f"git clone failed: {redacted_error}")
        else:
            reasons.append("git clone did not return a workspace")
    else:
        reasons.append("repo_url is empty")

    if project.local_path:
        if not os.path.exists(project.local_path):
            reasons.append(f"local_path {project.local_path} does not exist")
        elif not os.path.isdir(project.local_path):
            reasons.append(
                f"local_path {project.local_path} is not a directory"
            )
    else:
        reasons.append("local_path is not set")

    reason_text = "; ".join(reasons)
    return f"No workspace available for {project.name}: {reason_text}"


@contextmanager
def get_db_session():
    """Get a fresh DB session for the Celery task."""
    from backend.core.database import SessionLocal

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@celery_app.task(
    name="batch_orchestrator",
    bind=True,
    max_retries=0,
)
def batch_orchestrator_task(self, batch_job_id: int):
    """Orchestrate batch operations with concurrency control."""
    from celery.exceptions import SoftTimeLimitExceeded

    try:
        _run_orchestrator(batch_job_id)
    except SoftTimeLimitExceeded:
        logger.error("Batch orchestrator timed out for job %d", batch_job_id)
        with get_db_session() as db:
            job = db.query(BatchJob).filter(BatchJob.id == batch_job_id).with_for_update().first()
            if job and job.status == "running":
                job.status = "failed"
                job.completed_at = datetime.utcnow()
                db.commit()
    except Exception as e:
        logger.error("Batch orchestrator failed for job %d: %s", batch_job_id, e)
        with get_db_session() as db:
            job = db.query(BatchJob).filter(BatchJob.id == batch_job_id).with_for_update().first()
            if job and job.status == "running":
                job.status = "failed"
                job.completed_at = datetime.utcnow()
                db.commit()


def _run_orchestrator(batch_job_id: int):
    """Main orchestrator loop."""
    # Wait for other batch orchestrators to finish first (prevent worker pool deadlock)
    while True:
        with get_db_session() as db:
            earlier_running = (
                db.query(BatchJob)
                .filter(BatchJob.status == "running", BatchJob.id < batch_job_id)
                .count()
            )
        if earlier_running == 0:
            break
        logger.info("Batch job %d waiting for %d earlier jobs to finish", batch_job_id, earlier_running)
        batch_orchestrator_task.apply_async(args=[batch_job_id], countdown=10)
        return

    while True:
        with get_db_session() as db:
            job = db.query(BatchJob).filter(BatchJob.id == batch_job_id).with_for_update().first()
            if not job or job.status not in ("running",):
                return

            items = json.loads(job.items)
            options = json.loads(job.options) if job.options else {}
            concurrency = job.concurrency

            # Count running items
            running = [it for it in items if it["status"] == "running"]
            pending = [it for it in items if it["status"] == "pending"]

            # Check if all done
            if not running and not pending:
                job.status = (
                    "completed" if job.failed_count == 0 else "partial_failure"
                )
                job.completed_at = datetime.utcnow()
                db.commit()
                logger.info(
                    "Batch job %d finished: %s", batch_job_id, job.status
                )
                return

            # Check running items for completion
            for item in running:
                completed = _check_item_status(item, job.job_type, db)
                if completed is not None:
                    item["status"] = "completed" if completed else "failed"
                    if completed:
                        job.success_count += 1
                    else:
                        job.failed_count += 1

            # Dispatch pending items up to concurrency limit
            slots = concurrency - len(
                [it for it in items if it["status"] == "running"]
            )

            dispatched = 0
            for item in items:
                if dispatched >= slots:
                    break
                if item["status"] != "pending":
                    continue
                if job.job_type == "scan":
                    # Every producer shares this transaction lock from the
                    # global COUNT through _dispatch_item's task-row commit.
                    acquire_global_scan_admission(db)
                    max_scans = int(get_setting("max_concurrent_scans", "4"))
                    active_scans = (
                        db.query(ScanTask)
                        .filter(ScanTask.status.in_(["pending", "running"]))
                        .count()
                    )
                    required_scan_slots = _batch_scan_task_count(options)
                    if active_scans + required_scan_slots > max_scans:
                        break

                try:
                    item["license_consumed_by_batch_job_id"] = job.id
                    task_id = _dispatch_item(item, job.job_type, options, db)
                    item["status"] = "running"
                    item["task_id"] = task_id
                    dispatched += 1
                except Exception as e:
                    logger.warning(
                        "Failed to dispatch %s: %s", item["project_name"], e
                    )
                    item["status"] = "failed"
                    item["error"] = str(e)
                    job.failed_count += 1

            job.items = json.dumps(items)
            db.commit()

        # Release the Worker slot so child tasks can run even at concurrency=1.
        batch_orchestrator_task.apply_async(args=[batch_job_id], countdown=5)
        return


def _dispatch_item(item: dict, job_type: str, options: dict, db) -> str | None:
    """Dispatch a single item. Returns task_id string or None."""
    from backend.services.git_manager import clone_repo
    from backend.tasks.graph_task import build_project_graph_task
    from backend.tasks.scan_task import execute_scan_task
    from backend.tasks.skill_creation_task import create_skill_task

    project = db.query(Project).filter(Project.id == item["project_id"]).first()
    if not project:
        raise RuntimeError("Project %d not found" % item["project_id"])

    if job_type == "build_graph":
        workspace_dir = None
        clone_error = None
        if project.repo_url:
            try:
                workspace_dir = clone_repo(
                    repo_url=project.repo_url,
                    project_name=project.name,
                    platform=project.git_platform or "",
                )
            except Exception as e:
                clone_error = e
                logger.warning(
                    "Git clone failed for %s: %s",
                    project.name,
                    _redact_workspace_error(str(e)),
                )
        if not workspace_dir and project.local_path:
            if os.path.isdir(project.local_path):
                workspace_dir = project.local_path
        if not workspace_dir:
            raise RuntimeError(_workspace_unavailable_error(project, clone_error))

        result = build_project_graph_task.delay(project.id, workspace_dir)
        return result.id

    elif job_type == "scan":
        from backend.api.batch import normalize_batch_scan_options

        normalized = normalize_batch_scan_options(options)
        if not normalized["enable_sast"] and not normalized["enable_sca"]:
            raise RuntimeError("At least one scan module must be enabled: SAST or SCA")
        split_both = normalized["enable_sast"] and normalized["enable_sca"]

        # Resolve branch from options → ScanPolicy.branch_include first concrete entry → None (git default)
        branch = options.get("branch") or resolve_default_branch_from_policy(db, project.id)

        scan_request = {
            "project_name": project.name,
            "branch": branch,
            "enable_sast": normalized["enable_sast"],
            "enable_sca": normalized["enable_sca"],
            "enable_sca_denoise": options.get("enable_sca_denoise", True),
            "scan_mode": options.get("scan_mode", "full"),
            "license_consumed_by_batch_job_id": item.get("license_consumed_by_batch_job_id"),
        }
        request_by_kind = {
            "sast": {
                **scan_request,
                "enable_sast": True,
                "enable_sca": False,
                "enable_sca_denoise": False,
                "scan_type": "sast",
            },
            "sca": {
                **scan_request,
                "enable_sast": False,
                "enable_sca": True,
                "scan_type": "sca",
                "tool_types": ["sca"],
            },
        } if split_both else {
            "sca" if normalized["enable_sca"] else "sast": {
                **scan_request,
                "scan_type": "sca" if normalized["enable_sca"] else "sast",
            },
        }
        group_id = str(uuid.uuid4()) if split_both else None
        primary_kind = "sast" if "sast" in request_by_kind else next(
            iter(request_by_kind)
        )
        created_tasks: dict[str, ScanTask] = {}

        for kind, task_request in request_by_kind.items():
            scan_task = ScanTask(
                project_id=project.id,
                status="pending",
                trigger_type="api",
                branch=branch,
                scan_type=task_request["scan_type"],
                scan_mode=options.get("scan_mode", "full"),
                scan_config=json.dumps({
                    **task_request,
                    "split_from_both": split_both,
                    "split_kind": kind,
                }),
                group_id=group_id,
            )
            db.add(scan_task)
            db.flush()
            created_tasks[kind] = scan_task

            result = execute_scan_task.delay(
                scan_task.id,
                project.name,
                task_request,
            )
            scan_task.celery_task_id = result.id

        if split_both:
            item["task_ids"] = {
                kind: str(task.id) for kind, task in created_tasks.items()
            }
            item["group_id"] = group_id
        db.flush()
        return str(created_tasks[primary_kind].id)

    elif job_type == "create_skill":
        from backend.core.trace_context import get_trace_id

        config_dict = {
            "name": project.name,
            "mode": options.get("mode", "project"),
            "project_id": project.id,
            "language": project.language,
            "framework": project.framework,
        }
        skill_task = SkillCreationTask(
            name=config_dict["name"],
            mode=config_dict["mode"],
            config_json=json.dumps(config_dict),
            status="pending",
        )
        db.add(skill_task)
        db.flush()

        trace_id = get_trace_id()
        result = create_skill_task.delay(skill_task.id, config_dict, trace_id)
        skill_task.celery_task_id = result.id
        db.flush()
        return str(skill_task.id)

    else:
        raise RuntimeError("Unknown job type: %s" % job_type)


def _check_item_status(
    item: dict, job_type: str, db
) -> bool | None:
    """Check if a running item has completed.

    Returns True=success, False=fail, None=still running.
    """
    task_id = item.get("task_id")
    task_ids = item.get("task_ids")
    if not task_id and not task_ids:
        return None

    if job_type == "scan":
        if isinstance(task_ids, dict) and task_ids:
            ids = [int(value) for value in task_ids.values()]
        else:
            ids = [int(task_id)]
        scans = [
            db.query(ScanTask).filter(ScanTask.id == scan_id).first()
            for scan_id in ids
        ]
        if any(scan is None for scan in scans):
            item["error"] = "Scan task missing"
            return False
        if all(
            scan.status in ("completed", "completed_partial")
            for scan in scans
        ):
            return True
        failed = [
            scan for scan in scans
            if scan.status in ("failed", "timeout", "cancelled")
        ]
        if failed:
            item["error"] = "; ".join(
                scan.error_message or f"Scan {scan.id} {scan.status}"
                for scan in failed
            ) or "Scan failed"
            return False

    elif job_type == "build_graph":
        result = celery_app.AsyncResult(task_id)
        if result.ready():
            if result.successful():
                return True
            item["error"] = (
                str(result.result) if result.result else "Graph build failed"
            )
            return False

    elif job_type == "create_skill":
        skill = (
            db.query(SkillCreationTask)
            .filter(SkillCreationTask.id == int(task_id))
            .first()
        )
        if not skill:
            return False
        if skill.status in (
            "completed",
            "completed_with_warn",
            "completed_with_warnings",
            "completed_with_warni",
        ):
            return True
        if skill.status in ("failed", "failed_quality_gate", "timeout", "cancelled"):
            item["error"] = skill.error_message or "Skill creation failed"
            return False

    return None
