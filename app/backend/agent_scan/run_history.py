"""Agent Scan run-history helpers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from backend.agent_scan.models import (
    AgentScanFinding,
    AgentScanTarget,
    AgentScanTask,
    AgentScanTaskRun,
)
from backend.agent_scan.target_metadata import target_snapshot
from backend.core.config import get_setting

REQUESTED_EXECUTION_MODES = {"auto", "retest", "rescan"}
RESOLVED_EXECUTION_MODES = {"retest", "rescan"}
ELIGIBLE_BASELINE_LIFECYCLE_STATUSES = {
    None,
    "",
    "new",
    "still_open",
    "needs_review",
    "not_reachable",
}
RETEST_BASELINE_LIFECYCLE_STATUSES = {
    *ELIGIBLE_BASELINE_LIFECYCLE_STATUSES,
    "fixed",
}


@dataclass(frozen=True)
class AgentScanExecutionPlan:
    requested_execution_mode: str
    execution_mode: str
    baseline_run_id: int | None
    reason: str


def normalize_requested_execution_mode(
    value: str | None,
    force_rescan: bool | None = False,
) -> str:
    if force_rescan:
        return "rescan"
    normalized = (value or "auto").strip().lower()
    if normalized not in REQUESTED_EXECUTION_MODES:
        raise ValueError(
            "execution_mode must be one of auto, retest, or rescan"
        )
    return normalized


def _retest_window_days() -> int:
    raw = get_setting("agent_scan_retest_window_days", "7") or "7"
    try:
        return max(1, int(raw))
    except (TypeError, ValueError):
        return 7


def latest_completed_run_for_task(
    db: Session,
    task_id: int,
) -> AgentScanTaskRun | None:
    return (
        db.query(AgentScanTaskRun)
        .filter(
            AgentScanTaskRun.task_id == task_id,
            AgentScanTaskRun.status == "completed",
        )
        .order_by(
            AgentScanTaskRun.completed_at.is_(None),
            AgentScanTaskRun.completed_at.desc(),
            AgentScanTaskRun.id.desc(),
        )
        .first()
    )


def latest_completed_run_for_target(
    db: Session,
    target_id: int,
) -> AgentScanTaskRun | None:
    return (
        db.query(AgentScanTaskRun)
        .join(AgentScanTask, AgentScanTask.id == AgentScanTaskRun.task_id)
        .filter(
            AgentScanTask.target_id == target_id,
            AgentScanTaskRun.status == "completed",
        )
        .order_by(
            AgentScanTaskRun.completed_at.is_(None),
            AgentScanTaskRun.completed_at.desc(),
            AgentScanTaskRun.id.desc(),
        )
        .first()
    )


def _target_scope_signature(
    snapshot: dict[str, Any] | None,
) -> tuple[str, ...] | None:
    if not isinstance(snapshot, dict):
        return None
    nested_snapshot = snapshot.get("target_snapshot")
    if isinstance(nested_snapshot, dict):
        snapshot = nested_snapshot
    source_hash = str(snapshot.get("source_hash") or "").strip()
    if not source_hash:
        return None
    return (
        str(snapshot.get("target_type") or "").strip(),
        str(snapshot.get("source_type") or "").strip(),
        source_hash,
        str(snapshot.get("git_ref") or "").strip(),
        str(snapshot.get("source_subdir") or "").strip(),
    )


def latest_completed_run_for_equivalent_target(
    db: Session,
    target_id: int,
    *,
    now: datetime | None = None,
) -> AgentScanTaskRun | None:
    """Find a baseline across duplicate rows for one logical target scope."""
    target = db.query(AgentScanTarget).filter_by(id=target_id).first()
    if not target or target.created_by is None or not target.source_hash:
        return None

    current_signature = _target_scope_signature(target_snapshot(target))
    if current_signature is None:
        return None
    cutoff = (now or datetime.utcnow()) - timedelta(
        days=_retest_window_days(),
    )

    candidates = (
        db.query(AgentScanTaskRun)
        .join(AgentScanTask, AgentScanTask.id == AgentScanTaskRun.task_id)
        .join(AgentScanTarget, AgentScanTarget.id == AgentScanTask.target_id)
        .filter(
            AgentScanTask.target_id != target_id,
            AgentScanTaskRun.status == "completed",
            AgentScanTarget.created_by == target.created_by,
            AgentScanTask.target_type == target.target_type,
            or_(
                AgentScanTaskRun.completed_at >= cutoff,
                and_(
                    AgentScanTaskRun.completed_at.is_(None),
                    AgentScanTaskRun.created_at >= cutoff,
                ),
            ),
        )
        .order_by(
            AgentScanTaskRun.completed_at.is_(None),
            AgentScanTaskRun.completed_at.desc(),
            AgentScanTaskRun.id.desc(),
        )
    )
    for run in candidates.yield_per(100):
        if _target_scope_signature(run.target_snapshot) == current_signature:
            return run
    return None


def eligible_baseline_findings(
    db: Session,
    run_id: int,
) -> list[AgentScanFinding]:
    lifecycle_values = list(
        ELIGIBLE_BASELINE_LIFECYCLE_STATUSES - {None}
    )
    return (
        db.query(AgentScanFinding)
        .filter(AgentScanFinding.scan_run_id == run_id)
        .filter(AgentScanFinding.suppression_type.is_(None))
        .filter(
            (AgentScanFinding.ai_verdict.is_(None))
            | (AgentScanFinding.ai_verdict != "FP")
        )
        .filter(
            (AgentScanFinding.lifecycle_status.is_(None))
            | (AgentScanFinding.lifecycle_status.in_(lifecycle_values))
        )
        .order_by(AgentScanFinding.id.asc())
        .all()
    )


def retest_baseline_findings(
    db: Session,
    run_id: int,
) -> list[AgentScanFinding]:
    """Rows that may be rolled forward as retest lifecycle evidence.

    This is intentionally broader than ``eligible_baseline_findings``.
    Windowed retest is a lifecycle view, so already-fixed rows and manual FP
    rows must be allowed to carry forward into the next retest instead of
    causing the scheduler to fall back to a full rescan. Deterministically
    suppressed target-memory rows remain excluded: they are not vulnerabilities
    to verify, and full rescans will suppress them again through FP memory.
    """
    lifecycle_values = list(
        RETEST_BASELINE_LIFECYCLE_STATUSES - {None}
    )
    return (
        db.query(AgentScanFinding)
        .filter(AgentScanFinding.scan_run_id == run_id)
        .filter(AgentScanFinding.suppression_type.is_(None))
        .filter(
            (AgentScanFinding.lifecycle_status.is_(None))
            | (AgentScanFinding.lifecycle_status.in_(lifecycle_values))
        )
        .order_by(AgentScanFinding.id.asc())
        .all()
    )


def _baseline_is_recent(run: AgentScanTaskRun, now: datetime) -> bool:
    completed_at = run.completed_at or run.created_at
    if not completed_at:
        return False
    return completed_at >= now - timedelta(days=_retest_window_days())


def resolve_execution_plan(
    db: Session,
    *,
    target_id: int,
    task_id: int | None,
    requested_execution_mode: str | None,
    force_rescan: bool | None,
    now: datetime | None = None,
) -> AgentScanExecutionPlan:
    requested = normalize_requested_execution_mode(
        requested_execution_mode,
        force_rescan=force_rescan,
    )
    if requested == "rescan":
        return AgentScanExecutionPlan(
            requested, "rescan", None, "force_rescan"
        )

    current_time = now or datetime.utcnow()
    equivalent_target_baseline = False
    if task_id is not None:
        baseline = latest_completed_run_for_task(db, task_id)
    else:
        baseline = latest_completed_run_for_target(db, target_id)
        if baseline is None:
            baseline = latest_completed_run_for_equivalent_target(
                db,
                target_id,
                now=current_time,
            )
            equivalent_target_baseline = baseline is not None
    if baseline and _baseline_is_recent(baseline, current_time):
        return AgentScanExecutionPlan(
            requested,
            "retest",
            baseline.id,
            (
                "recent_completed_equivalent_target_baseline"
                if equivalent_target_baseline
                else "recent_completed_baseline"
            ),
        )

    if requested == "retest":
        return AgentScanExecutionPlan(
            requested,
            "rescan",
            None,
            "no_recent_completed_baseline",
        )
    return AgentScanExecutionPlan(
        requested,
        "rescan",
        None,
        "no_recent_completed_baseline",
    )


def next_run_number(db: Session, task_id: int) -> int:
    latest = (
        db.query(AgentScanTaskRun)
        .filter(AgentScanTaskRun.task_id == task_id)
        .order_by(
            AgentScanTaskRun.run_number.desc(),
            AgentScanTaskRun.id.desc(),
        )
        .first()
    )
    return int(latest.run_number if latest else 0) + 1


def create_task_run(
    db: Session,
    *,
    task: AgentScanTask,
    requested_execution_mode: str,
    execution_mode: str,
    baseline_run: AgentScanTaskRun | None,
    scan_mode: str,
    scan_config: dict[str, Any] | None,
    created_by: int | None,
) -> AgentScanTaskRun:
    run = AgentScanTaskRun(
        task_id=task.id,
        run_number=next_run_number(db, task.id),
        requested_execution_mode=requested_execution_mode,
        execution_mode=execution_mode,
        baseline_run_id=baseline_run.id if baseline_run else None,
        scan_mode=scan_mode,
        scan_config=scan_config or None,
        target_snapshot=(scan_config or {}).get("target_snapshot"),
        status="pending",
        progress=0,
        sandbox_enabled=bool((scan_config or {}).get("sandbox_enabled")),
        sandbox_agent=(scan_config or {}).get("sandbox_agent"),
        created_by=created_by,
    )
    db.add(run)
    db.flush()
    task.current_run_id = run.id
    mirror_run_to_task(task, run)
    return run


def mirror_run_to_task(task: AgentScanTask, run: AgentScanTaskRun) -> None:
    task.current_run_id = run.id
    task.status = run.status
    task.scan_mode = run.scan_mode
    task.scan_config = run.scan_config
    task.progress = run.progress
    task.started_at = run.started_at
    task.completed_at = run.completed_at
    task.duration_ms = run.duration_ms
    task.error_message = run.error_message
    task.log_text = run.log_text
    task.summary = run.summary
    task.trust_score = run.trust_score
    task.checklist = run.checklist
    task.sandbox_enabled = run.sandbox_enabled
    task.sandbox_agent = run.sandbox_agent
    task.sandbox_status = run.sandbox_status
    task.sandbox_result = run.sandbox_result
    task.sandbox_started_at = run.sandbox_started_at
    task.sandbox_completed_at = run.sandbox_completed_at
    task.sandbox_container_id = run.sandbox_container_id
    task.celery_task_id = run.celery_task_id
