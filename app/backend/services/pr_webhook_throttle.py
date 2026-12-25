"""Settings parser for PR webhook throttling."""

from __future__ import annotations

from collections.abc import Iterable
from copy import deepcopy
from datetime import datetime, timedelta
from fnmatch import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from backend.core.config import config, get_setting
from backend.core.license_entitlements import consume_quota, preflight_quota
from backend.core.task_dispatcher import (
    dispatch_pr_webhook_throttle_evaluation,
    dispatch_scan,
)
from backend.db.models import (
    LocalUsageEvent,
    PRWebhookThrottleState,
    Project,
    ScanTask,
)
from backend.services.container_iac.discovery import (
    has_relevant_container_iac_changes,
)
from backend.services.sca_policy import has_relevant_sca_changes
from backend.services.scan_lane_fanout import (
    LaneExecution,
    _build_lane_scan_requests,
    create_lane_scan_tasks,
)
from backend.services.scan_admission import acquire_global_scan_admission
from backend.services.sast_pr_webhook_retest import (
    SASTPRScope,
    resolution_public_dict,
    resolve_sast_pr_webhook_mode,
)

PR_THROTTLE_SCAN_SUCCESS_STATUSES = {"completed", "completed_partial"}
PR_THROTTLE_SCAN_TERMINAL_STATUSES = (
    PR_THROTTLE_SCAN_SUCCESS_STATUSES | {"failed", "timeout"}
)


@dataclass(frozen=True)
class PRWebhookThrottleSettings:
    enabled: bool
    quiet_window_minutes: int
    cooldown_minutes: int
    max_delay_minutes: int
    open_immediate: bool
    high_risk_bypass_enabled: bool
    high_risk_patterns: list[str]


@dataclass(frozen=True)
class PRWebhookThrottleDecision:
    decision: Literal["immediate", "eligible", "throttled", "duplicate", "disabled"]
    reason: str
    next_eligible_at: datetime | None = None


@dataclass(frozen=True)
class PRWebhookContext:
    provider: str
    repo_key: str
    pr_id: str
    project_id: int
    event_kind: Literal["open", "reopened", "update"]
    source_branch: str | None
    target_branch: str | None
    latest_commit_sha: str | None
    changed_files: list[str] | None
    pr_identity: dict
    git_fetch_refs: list[str]
    notify: dict
    scan_request_dict: dict
    display_name: str
    pr_url: str | None


@dataclass(frozen=True)
class PRWebhookThrottleResult:
    status: str
    decision: str
    reason: str
    state_id: int | None
    next_eligible_at: datetime | None
    latest_commit: str | None


def repo_key_for_pr(provider: str, owner_or_project: str, repo_slug: str) -> str:
    return f"{provider.strip()}:{owner_or_project.strip()}/{repo_slug.strip()}"


def merge_changed_files(
    existing: Iterable[str] | str | None,
    incoming: Iterable[str] | str | None,
) -> list[str] | None:
    if existing is None and incoming is None:
        return None
    values: set[str] = set()
    for collection in (existing, incoming):
        if collection is None:
            continue
        if isinstance(collection, str):
            candidates = [collection]
        else:
            candidates = list(collection)
        for item in candidates:
            if isinstance(item, str) and item.strip():
                values.add(item.strip())
    return sorted(values)


def _high_risk_match(patterns: list[str], changed_files: list[str] | None) -> bool:
    if not patterns or not changed_files:
        return False
    return any(
        fnmatch(path, pattern)
        for path in changed_files
        for pattern in patterns
    )


def compute_pr_webhook_throttle_decision(
    *,
    settings: PRWebhookThrottleSettings,
    event_kind: Literal["open", "reopened", "update"],
    now: datetime,
    latest_event_at: datetime,
    first_pending_at: datetime,
    last_scan_created_at: datetime | None,
    last_scanned_commit_sha: str | None,
    latest_commit_sha: str | None,
    active_scan_task_ids: list[int],
    changed_files: list[str] | None,
) -> PRWebhookThrottleDecision:
    if not settings.enabled:
        return PRWebhookThrottleDecision("disabled", "throttle_disabled")

    if (
        event_kind == "update"
        and latest_commit_sha
        and latest_commit_sha == last_scanned_commit_sha
    ):
        return PRWebhookThrottleDecision("duplicate", "same_commit_already_scanned")

    quiet_delta = timedelta(minutes=settings.quiet_window_minutes)
    if active_scan_task_ids:
        return PRWebhookThrottleDecision(
            "throttled",
            "active_scan_running",
            now + quiet_delta,
        )

    if event_kind in {"open", "reopened"} and settings.open_immediate:
        return PRWebhookThrottleDecision("immediate", "pr_open_immediate")

    quiet_ready_at = latest_event_at + quiet_delta
    max_delay_ready_at = first_pending_at + timedelta(
        minutes=settings.max_delay_minutes
    )
    cooldown_ready_at = (
        last_scan_created_at + timedelta(minutes=settings.cooldown_minutes)
        if last_scan_created_at is not None
        else now
    )
    high_risk_bypass = (
        settings.high_risk_bypass_enabled
        and _high_risk_match(settings.high_risk_patterns, changed_files)
    )
    if high_risk_bypass:
        cooldown_ready_at = now

    if now < cooldown_ready_at:
        return PRWebhookThrottleDecision(
            "throttled",
            "cooldown_active",
            max(cooldown_ready_at, min(quiet_ready_at, max_delay_ready_at)),
        )

    if now >= max_delay_ready_at:
        return PRWebhookThrottleDecision("eligible", "max_delay_elapsed")

    if now >= quiet_ready_at:
        reason = "high_risk_bypass" if high_risk_bypass else "quiet_window_elapsed"
        return PRWebhookThrottleDecision("eligible", reason)

    return PRWebhookThrottleDecision(
        "throttled",
        "quiet_window_active",
        min(quiet_ready_at, max_delay_ready_at),
    )


def _truthy(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().lower()
    if not normalized:
        return default
    return normalized in {"1", "true", "yes", "y", "on", "enabled"}


def _clamp_minutes(
    value: Any, default: int, minimum: int = 1, maximum: int = 1440
) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        parsed = default
    return max(minimum, min(maximum, parsed))


def _pattern_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [item.strip() for item in re.split(r"[\n,]+", str(value)) if item.strip()]


def parse_pr_webhook_throttle_settings() -> PRWebhookThrottleSettings:
    return PRWebhookThrottleSettings(
        enabled=_truthy(get_setting("pr_webhook_throttle_enabled", "true"), True),
        quiet_window_minutes=_clamp_minutes(
            get_setting("pr_webhook_quiet_window_minutes", "120"),
            120,
        ),
        cooldown_minutes=_clamp_minutes(
            get_setting("pr_webhook_cooldown_minutes", "240"),
            240,
        ),
        max_delay_minutes=_clamp_minutes(
            get_setting("pr_webhook_max_delay_minutes", "720"),
            720,
        ),
        open_immediate=_truthy(get_setting("pr_webhook_open_immediate", "true"), True),
        high_risk_bypass_enabled=_truthy(
            get_setting("pr_webhook_throttle_high_risk_bypass_enabled", "false"),
            False,
        ),
        high_risk_patterns=_pattern_list(
            get_setting("pr_webhook_throttle_high_risk_patterns", "")
        ),
    )


def _json_list(value) -> list:
    return value if isinstance(value, list) else []


def _state_query(db: Session, ctx: PRWebhookContext):
    query = db.query(PRWebhookThrottleState).filter_by(
        provider=ctx.provider,
        project_id=ctx.project_id,
        pr_id=ctx.pr_id,
    )
    try:
        return query.with_for_update()
    except Exception:
        return query


def _manifest_files(changed_files: list[str] | None) -> list[str]:
    if not changed_files:
        return []
    return [
        path
        for path in changed_files
        if has_relevant_sca_changes([path])
    ]


def _iac_files(changed_files: list[str] | None) -> list[str]:
    if not changed_files:
        return []
    return [
        path
        for path in changed_files
        if has_relevant_container_iac_changes([path])
    ]


def _scan_request_with_merged_files(
    ctx: PRWebhookContext,
    merged_files: list[str] | None,
) -> dict:
    request = dict(ctx.scan_request_dict)
    request["target_files"] = merged_files
    request["commit_sha"] = ctx.latest_commit_sha
    request["branch"] = ctx.source_branch
    request["base_branch"] = ctx.target_branch
    request["git_fetch_refs"] = list(ctx.git_fetch_refs)
    request["notify"] = dict(ctx.notify)
    request["pr_identity"] = dict(ctx.pr_identity)

    manifest_files = _manifest_files(merged_files)
    if request.get("sca_policy_mode") == "auto":
        request["sca_changed_manifest_files"] = manifest_files
        request["enable_sca"] = bool(manifest_files)
        request["sca_auto_deferred"] = not manifest_files

    iac_files = _iac_files(merged_files)
    if request.get("container_iac_policy_mode") == "auto":
        request["enable_container_iac"] = bool(iac_files)
        request["container_iac_auto_deferred"] = not iac_files

    return request


def _active_scan_task_ids(db: Session, task_ids: list) -> list[int]:
    normalized_ids = [task_id for task_id in task_ids if isinstance(task_id, int)]
    if not normalized_ids:
        return []
    rows = (
        db.query(ScanTask.id)
        .filter(
            ScanTask.id.in_(normalized_ids),
            ScanTask.status.in_(("pending", "running")),
        )
        .all()
    )
    return sorted(row[0] for row in rows)


def _latest_same_commit_lane_tasks(db: Session, task: ScanTask) -> list[ScanTask]:
    if not task.commit_sha:
        return [task]

    rows = (
        db.query(ScanTask)
        .filter(
            ScanTask.project_id == task.project_id,
            ScanTask.pr_id == task.pr_id,
            ScanTask.pr_source == task.pr_source,
            ScanTask.commit_sha == task.commit_sha,
            ScanTask.trigger_type == "pr_webhook",
        )
        .order_by(ScanTask.id.asc())
        .all()
    )
    if task.id is not None and all(row.id != task.id for row in rows):
        rows.append(task)
    latest_by_lane: dict[str, ScanTask] = {}
    for row in rows:
        lane = _task_lane_kind(row) or f"task:{row.id}"
        latest_by_lane[lane] = row
    return list(latest_by_lane.values())


def _license_units_from_request(scan_request_dict: dict) -> dict[str, int]:
    units: dict[str, int] = {}
    sast_family_units = int(bool(scan_request_dict.get("enable_sast"))) + int(
        bool(scan_request_dict.get("enable_container_iac"))
    )
    if sast_family_units:
        units["sast"] = sast_family_units
    if scan_request_dict.get("enable_sca"):
        units["sca"] = 1
    return units


def _quota_task_ids_for_lane_group(
    units: dict[str, int],
    lane_group,
) -> dict[str, list[int]]:
    task_ids: dict[str, list[int]] = {}
    if "sast" in units:
        sast_family_ids = [
            lane_group.tasks_by_kind[lane].id
            for lane in ("sast", "container_iac")
            if lane in lane_group.tasks_by_kind
        ]
        if sast_family_ids:
            task_ids["sast"] = sast_family_ids
    if "sca" in units and "sca" in lane_group.tasks_by_kind:
        task_ids["sca"] = [lane_group.tasks_by_kind["sca"].id]
    return task_ids


def _scan_request_for_lanes(scan_request_dict: dict, lanes: Iterable[str]) -> dict:
    lane_set = set(lanes)
    request = dict(scan_request_dict)
    request["enable_sast"] = "sast" in lane_set
    request["enable_sca"] = "sca" in lane_set
    request["enable_container_iac"] = "container_iac" in lane_set
    return request


def _task_lane_kind(task: ScanTask) -> str | None:
    config = _task_scan_config(task)
    if config.get("split_kind"):
        return str(config["split_kind"])
    if task.scan_type in {"sast", "sca", "container_iac"}:
        return task.scan_type
    return None


def _task_scan_config(task: ScanTask) -> dict:
    if not task.scan_config:
        return {}
    try:
        config = json.loads(task.scan_config)
    except (TypeError, json.JSONDecodeError):
        return {}
    return config if isinstance(config, dict) else {}


def _write_task_scan_config(task: ScanTask, config: dict) -> None:
    task.scan_config = json.dumps(config, ensure_ascii=False)


def _target_files_from_task(task: ScanTask) -> list[str] | str | None:
    if not task.target_files:
        return None
    try:
        parsed = json.loads(task.target_files)
    except (TypeError, json.JSONDecodeError):
        return task.target_files
    return parsed if isinstance(parsed, list) else task.target_files


def _scan_request_from_task(task: ScanTask, project_id: int) -> dict:
    request = dict(_task_scan_config(task))
    request["project_id"] = project_id
    for key, value in (
        ("scan_mode", task.scan_mode),
        ("branch", task.branch),
        ("base_branch", task.base_branch),
        ("commit_sha", task.commit_sha),
        ("base_commit_sha", task.base_commit_sha),
        ("pr_id", task.pr_id),
        ("pr_url", task.pr_url),
        ("pr_source", task.pr_source),
        ("callback_url", task.callback_url),
    ):
        if value is not None:
            request[key] = value
    target_files = _target_files_from_task(task)
    if target_files is not None:
        request["target_files"] = target_files
    return request


def _mark_task_pr_throttle_dispatch(
    task: ScanTask,
    *,
    status: str,
    dispatch_result: dict | None = None,
) -> None:
    config = _task_scan_config(task)
    pr_throttle = config.get("pr_throttle")
    if not isinstance(pr_throttle, dict):
        pr_throttle = {}
    pr_throttle["dispatch_status"] = status
    if dispatch_result is not None:
        dispatcher = dispatch_result.get("dispatcher")
        if dispatcher:
            pr_throttle["dispatcher"] = dispatcher
    config["pr_throttle"] = pr_throttle
    _write_task_scan_config(task, config)


def _is_recoverable_pr_throttle_task(
    task: ScanTask,
    state: PRWebhookThrottleState,
) -> bool:
    if task.status != "pending" or task.celery_task_id:
        return False
    config = _task_scan_config(task)
    pr_throttle = config.get("pr_throttle")
    if not isinstance(pr_throttle, dict):
        return False
    if pr_throttle.get("dispatch_status") != "created":
        return False
    try:
        marker_state_id = int(pr_throttle.get("state_id"))
    except (TypeError, ValueError):
        return False
    if marker_state_id != state.id:
        return False
    marker_commit = pr_throttle.get("latest_commit")
    return marker_commit in {None, state.latest_commit_sha}


def _recover_pr_throttle_dispatches(
    db: Session,
    state: PRWebhookThrottleState,
    project: Project,
    tasks: Iterable[ScanTask],
    *,
    background_tasks=None,
) -> list[dict]:
    recovered: list[dict] = []
    for task in sorted(tasks, key=lambda item: item.id or 0):
        if not _is_recoverable_pr_throttle_task(task, state):
            continue
        result = dispatch_scan(
            task_id=task.id,
            project_name=project.name,
            scan_request_dict=_scan_request_from_task(task, project.id),
            background_tasks=background_tasks,
        ) or {}
        if result.get("celery_task_id"):
            task.celery_task_id = result["celery_task_id"]
        _mark_task_pr_throttle_dispatch(
            task,
            status="dispatched",
            dispatch_result=result,
        )
        db.commit()
        recovered.append(
            {
                "task_id": task.id,
                "dispatcher": result.get("dispatcher"),
                "celery_task_id": result.get("celery_task_id"),
            }
        )
    return recovered


def _dispatch_recovery_failure_result(
    db: Session,
    state: PRWebhookThrottleState,
    exc: Exception,
    *,
    now: datetime,
    background_tasks=None,
) -> dict:
    retry_at = now + timedelta(minutes=5)
    dispatch_error = _dispatch_error_message(exc)
    state.decision_status = "pending"
    state.decision_reason = "dispatch_failed"
    state.next_eligible_at = retry_at
    db.commit()
    dispatch_result = _schedule_evaluator_retry(
        state.id,
        retry_at=retry_at,
        background_tasks=background_tasks,
    )
    return {
        "status": "accepted",
        "decision": "throttled",
        "reason": "dispatch_failed",
        "state_id": state.id,
        "next_eligible_at": retry_at,
        "latest_commit": state.latest_commit_sha,
        "dispatch_error": dispatch_error,
        "dispatch_result": dispatch_result,
    }


def _stable_pr_throttle_request_id(
    *,
    provider: str,
    project_id: int,
    pr_id: str,
    latest_commit: str | None,
    required_lanes: Iterable[str],
    event_kind: str = "update",
) -> str:
    lane_key = "+".join(sorted(required_lanes))
    raw = (
        f"{provider}:{project_id}:{pr_id}:{latest_commit or ''}:"
        f"{event_kind}:{lane_key}"
    )
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    short_pr_id = str(pr_id)[:30]
    short_commit = (latest_commit or "")[:12]
    request_id = (
        f"webhook-throttle:{provider}:{project_id}:"
        f"{short_pr_id}:{short_commit}:{event_kind}:{lane_key}:{digest}"
    )
    if len(request_id) <= 120:
        return request_id
    return f"webhook-throttle:{provider[:20]}:{project_id}:{digest}:{lane_key[:30]}"


def stable_pr_webhook_delivery_id(
    scope: SASTPRScope,
    commit_sha: str | None,
    lanes: Iterable[str],
    *,
    event_kind: str = "update",
) -> str:
    normalized_lanes = tuple(
        sorted(str(lane).strip() for lane in lanes if str(lane).strip())
    )
    payload = {
        "provider": str(scope.provider),
        "project_id": int(scope.project_id),
        "repo_key": str(scope.repo_key),
        "pr_id": str(scope.pr_id),
        "source_branch": str(scope.source_branch),
        "target_branch": str(scope.target_branch),
        "commit_sha": commit_sha or "",
        "event_kind": event_kind,
        "lanes": normalized_lanes,
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:24]
    lane_key = "+".join(normalized_lanes)
    return f"webhook-pr:{scope.provider}:{scope.project_id}:{digest}:{lane_key}"


def _event_kind_from_lane_policy(
    lane_policy: dict[str, Any],
) -> Literal["open", "reopened", "update"]:
    value = lane_policy.get("event_kind", "update")
    return value if value in {"open", "reopened", "update"} else "update"


def _sast_lane_execution_for_resolution(
    resolution,
) -> LaneExecution:
    public_resolution = resolution_public_dict(resolution)
    return LaneExecution(
        scan_mode=resolution.resolved_sast_mode,
        retest_vuln_ids=(
            resolution.baseline_vulnerability_ids
            if resolution.resolved_sast_mode == "retest"
            else None
        ),
        scan_config={"sast_resolution": public_resolution},
    )


def _consume_quota_once(
    db: Session,
    units: dict[str, int],
    *,
    request_id: str,
    task_ids: dict[str, list[int]],
    project_id: int,
    metadata: dict,
) -> dict:
    remaining_units = _quota_units_requiring_consumption(db, request_id, units)
    if not remaining_units:
        return {"skipped": True, "request_id": request_id}
    remaining_task_ids = {
        module: list(task_ids.get(module) or [])[:count]
        for module, count in remaining_units.items()
    }
    return consume_quota(
        db,
        remaining_units,
        reason="scan_create",
        task_type="scan",
        task_ids=remaining_task_ids,
        project_id=project_id,
        request_id=request_id,
        metadata=metadata,
    )


def _quota_units_requiring_consumption(
    db: Session,
    request_id: str,
    units: dict[str, int],
) -> dict[str, int]:
    requested = {
        module: count
        for module, value in units.items()
        if (count := _positive_int(value)) > 0
    }
    if not requested:
        return {}
    consumed_counts = dict.fromkeys(requested, 0)
    rows = (
        db.query(LocalUsageEvent.module)
        .filter(LocalUsageEvent.request_id == request_id)
        .filter(LocalUsageEvent.module.in_(requested))
        .filter(LocalUsageEvent.delta > 0)
        .all()
    )
    for (module,) in rows:
        consumed_counts[module] = consumed_counts.get(module, 0) + 1
    return {
        module: remaining
        for module, requested_count in requested.items()
        if (
            remaining := requested_count - consumed_counts.get(module, 0)
        ) > 0
    }


def _positive_int(value: Any) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return 0
    return max(parsed, 0)


def _max_concurrent_scans() -> int:
    try:
        parsed = int(
            get_setting("max_concurrent_scans", str(config.MAX_CONCURRENT_SCANS))
        )
    except (TypeError, ValueError):
        parsed = config.MAX_CONCURRENT_SCANS
    return max(1, parsed)


def _locked_state_by_id(db: Session, state_id: int):
    query = db.query(PRWebhookThrottleState).filter(
        PRWebhookThrottleState.id == state_id
    ).populate_existing()
    try:
        return query.with_for_update().one_or_none()
    except SQLAlchemyError:
        # Some test/local dialects may reject SELECT ... FOR UPDATE; do not
        # hide non-SQLAlchemy programming errors here.
        return query.one_or_none()


def _mark_evaluator_blocked(
    db: Session,
    state: PRWebhookThrottleState,
    reason: str,
) -> dict:
    state.decision_status = "blocked"
    state.decision_reason = reason
    state.next_eligible_at = None
    db.commit()
    return {
        "status": "blocked",
        "decision": "blocked",
        "reason": reason,
        "state_id": state.id,
        "next_eligible_at": None,
        "latest_commit": state.latest_commit_sha,
    }


def _post_dispatch_noop_for_missing_scan_request(
    db: Session,
    state: PRWebhookThrottleState,
    project: Project,
    *,
    now: datetime,
    background_tasks=None,
) -> dict | None:
    active_task_ids = _active_scan_task_ids(
        db,
        _json_list(state.active_scan_task_ids_json),
    )
    is_post_dispatch_state = state.decision_status in {"running", "idle"}
    has_task_evidence = bool(active_task_ids or state.last_scan_task_id)
    if not is_post_dispatch_state and not has_task_evidence:
        return None

    existing_tasks = (
        db.query(ScanTask)
        .filter(
            ScanTask.project_id == state.project_id,
            ScanTask.pr_id == state.pr_id,
            ScanTask.pr_source == state.provider,
            ScanTask.commit_sha == state.latest_commit_sha,
            ScanTask.trigger_type == "pr_webhook",
            ScanTask.status.in_(
                ("pending", "running", "completed", "completed_partial")
            ),
        )
        .order_by(ScanTask.id.desc())
        .all()
    )
    primary_task = next(
        (
            task
            for task in existing_tasks
            if task.id == state.last_scan_task_id
        ),
        existing_tasks[0] if existing_tasks else None,
    )
    if primary_task is None and state.last_scan_task_id:
        primary_task = db.get(ScanTask, state.last_scan_task_id)

    existing_active_task_ids = sorted(
        task.id
        for task in existing_tasks
        if task.status in ("pending", "running")
    )
    active_task_ids = sorted(
        set(active_task_ids) | set(existing_active_task_ids)
    )
    try:
        recovered_dispatches = _recover_pr_throttle_dispatches(
            db,
            state,
            project,
            existing_tasks,
            background_tasks=background_tasks,
        )
    except Exception as exc:
        return _dispatch_recovery_failure_result(
            db,
            state,
            exc,
            now=now,
            background_tasks=background_tasks,
        )
    has_running_scan = bool(active_task_ids)
    state.active_scan_task_ids_json = active_task_ids
    state.next_eligible_at = None
    if has_running_scan:
        state.decision_status = "running"
        state.decision_reason = "same_commit_scan_running"
    else:
        state.decision_status = "idle"
        state.decision_reason = "same_commit_already_scanned_or_running"
        if existing_tasks and all(
            task.status in ("completed", "completed_partial")
            for task in existing_tasks
        ):
            state.last_scanned_commit_sha = state.latest_commit_sha
    db.commit()

    task_ids_by_lane = {
        lane: task.id
        for task in existing_tasks
        if (lane := _task_lane_kind(task)) is not None
    }
    result = {
        "status": "accepted",
        "decision": "duplicate",
        "reason": "same_commit_already_scanned_or_running",
        "state_id": state.id,
        "next_eligible_at": None,
        "latest_commit": state.latest_commit_sha,
        "task_id": primary_task.id if primary_task is not None else None,
        "task_ids": task_ids_by_lane if len(task_ids_by_lane) > 1 else None,
    }
    if has_running_scan:
        result["running_task_ids"] = active_task_ids
    if recovered_dispatches:
        result["recovered_dispatches"] = recovered_dispatches
    return result


def _dispatch_error_message(exc: Exception) -> str:
    message = str(exc).strip() or exc.__class__.__name__
    return message[:500]


def _retry_dispatch_exception_types() -> tuple[type[BaseException], ...]:
    types: list[type[BaseException]] = [
        RuntimeError,
        ConnectionError,
        TimeoutError,
        OSError,
    ]
    try:
        from celery.exceptions import CeleryError

        types.append(CeleryError)
    except ImportError:
        pass
    try:
        from kombu.exceptions import OperationalError

        types.append(OperationalError)
    except ImportError:
        pass
    try:
        from redis.exceptions import RedisError

        types.append(RedisError)
    except ImportError:
        pass
    return tuple(types)


def _schedule_evaluator_retry(
    state_id: int,
    *,
    retry_at: datetime,
    background_tasks=None,
) -> dict:
    try:
        return dispatch_pr_webhook_throttle_evaluation(
            state_id,
            eta=retry_at,
            background_tasks=background_tasks,
        )
    except _retry_dispatch_exception_types() as exc:
        return {
            "dispatcher": "unavailable",
            "celery_task_id": None,
            "reason": _dispatch_error_message(exc),
        }


def evaluate_pr_webhook_throttle_state(
    db: Session,
    state_id: int,
    now: datetime | None = None,
    background_tasks=None,
) -> dict:
    now = now or datetime.utcnow()
    state = _locked_state_by_id(db, state_id)
    if state is None:
        return {
            "status": "missing_state",
            "decision": "missing",
            "reason": "missing_state",
            "state_id": state_id,
            "next_eligible_at": None,
            "latest_commit": None,
        }

    project = db.get(Project, state.project_id)
    if project is None or not project.is_active:
        return _mark_evaluator_blocked(db, state, "project_missing_or_inactive")

    lane_policy = (
        state.pending_lane_policy_json
        if isinstance(state.pending_lane_policy_json, dict)
        else {}
    )
    event_kind = _event_kind_from_lane_policy(lane_policy)
    scan_request_dict = lane_policy.get("scan_request_dict")
    if not isinstance(scan_request_dict, dict):
        duplicate_result = _post_dispatch_noop_for_missing_scan_request(
            db,
            state,
            project,
            now=now,
            background_tasks=background_tasks,
        )
        if duplicate_result is not None:
            return duplicate_result
        return _mark_evaluator_blocked(db, state, "missing_scan_request")

    scan_request_dict = dict(scan_request_dict)
    scan_request_dict["commit_sha"] = state.latest_commit_sha
    scan_request_dict["branch"] = state.source_branch
    scan_request_dict["base_branch"] = state.target_branch
    scan_request_dict["target_files"] = _json_list(state.pending_changed_files_json)
    scan_request_dict["git_fetch_refs"] = _json_list(state.pending_git_fetch_refs_json)
    scan_request_dict["notify"] = (
        dict(state.pending_notify_json)
        if isinstance(state.pending_notify_json, dict)
        else {}
    )
    scan_request_dict["pr_identity"] = (
        dict(state.pending_pr_identity_json)
        if isinstance(state.pending_pr_identity_json, dict)
        else {}
    )
    required_request_by_kind = _build_lane_scan_requests(scan_request_dict)
    if not required_request_by_kind:
        return _mark_evaluator_blocked(db, state, "no_scan_modules_enabled")
    required_lanes = list(required_request_by_kind)

    active_task_ids = _active_scan_task_ids(
        db,
        _json_list(state.active_scan_task_ids_json),
    )
    state.active_scan_task_ids_json = active_task_ids
    existing_tasks = (
        db.query(ScanTask)
        .filter(
            ScanTask.project_id == state.project_id,
            ScanTask.pr_id == state.pr_id,
            ScanTask.pr_source == state.provider,
            ScanTask.commit_sha == state.latest_commit_sha,
            ScanTask.trigger_type == "pr_webhook",
            ScanTask.status.in_(
                ("pending", "running", "completed", "completed_partial")
            ),
        )
        .order_by(ScanTask.id.desc())
        .all()
    )
    existing_by_lane: dict[str, ScanTask] = {}
    for task in existing_tasks:
        lane = _task_lane_kind(task)
        if lane in required_request_by_kind and lane not in existing_by_lane:
            existing_by_lane[lane] = task
    same_commit_active_task_ids = sorted(
        task.id
        for task in existing_tasks
        if task.status in ("pending", "running")
    )
    if event_kind in {"open", "reopened"}:
        throttle_active_task_ids = sorted(
            set(active_task_ids).union(same_commit_active_task_ids)
        )
        state.active_scan_task_ids_json = throttle_active_task_ids
        existing_by_lane = {}
    else:
        same_commit_active_task_id_set = set(same_commit_active_task_ids)
        throttle_active_task_ids = [
            task_id
            for task_id in active_task_ids
            if task_id not in same_commit_active_task_id_set
        ]
    missing_lanes = [
        lane for lane in required_lanes if lane not in existing_by_lane
    ]
    existing_active_task_ids = sorted(
        task.id
        for task in existing_by_lane.values()
        if task.status in ("pending", "running")
    )
    all_existing_lanes_completed = all(
        task.status in ("completed", "completed_partial")
        for task in existing_by_lane.values()
    )
    if not missing_lanes:
        primary_lane = "sast" if "sast" in existing_by_lane else required_lanes[0]
        task_ids_by_lane = {
            lane: existing_by_lane[lane].id
            for lane in required_lanes
        }
        try:
            recovered_dispatches = _recover_pr_throttle_dispatches(
                db,
                state,
                project,
                existing_by_lane.values(),
                background_tasks=background_tasks,
            )
        except Exception as exc:
            return _dispatch_recovery_failure_result(
                db,
                state,
                exc,
                now=now,
                background_tasks=background_tasks,
            )
        if existing_active_task_ids:
            state.decision_status = "running"
            state.decision_reason = "same_commit_scan_running"
        else:
            state.decision_status = "idle"
            state.decision_reason = "same_commit_already_scanned_or_running"
        state.last_scan_task_id = existing_by_lane[primary_lane].id
        state.active_scan_task_ids_json = existing_active_task_ids
        state.next_eligible_at = None
        if all_existing_lanes_completed:
            state.last_scanned_commit_sha = state.latest_commit_sha
        db.commit()
        result = {
            "status": "accepted",
            "decision": "duplicate",
            "reason": "same_commit_already_scanned_or_running",
            "state_id": state.id,
            "next_eligible_at": None,
            "latest_commit": state.latest_commit_sha,
            "task_id": existing_by_lane[primary_lane].id,
            "task_ids": task_ids_by_lane if len(task_ids_by_lane) > 1 else None,
        }
        if existing_active_task_ids:
            result["running_task_ids"] = existing_active_task_ids
        if recovered_dispatches:
            result["recovered_dispatches"] = recovered_dispatches
        return result

    settings = parse_pr_webhook_throttle_settings()
    decision = compute_pr_webhook_throttle_decision(
        settings=settings,
        event_kind=event_kind,
        now=now,
        latest_event_at=state.latest_event_at,
        first_pending_at=state.first_pending_at,
        last_scan_created_at=state.last_scan_created_at,
        last_scanned_commit_sha=None,
        latest_commit_sha=state.latest_commit_sha,
        active_scan_task_ids=throttle_active_task_ids,
        changed_files=_json_list(state.pending_changed_files_json),
    )
    if decision.decision not in {"eligible", "immediate", "disabled"}:
        state.decision_status = "pending"
        state.decision_reason = decision.reason
        state.next_eligible_at = decision.next_eligible_at
        db.commit()
        return PRWebhookThrottleResult(
            status="accepted",
            decision=decision.decision,
            reason=decision.reason,
            state_id=state.id,
            next_eligible_at=decision.next_eligible_at,
            latest_commit=state.latest_commit_sha,
        ).__dict__

    if decision.decision == "disabled":
        state.decision_status = "disabled"
        state.decision_reason = decision.reason
        state.next_eligible_at = None
        db.commit()
        return PRWebhookThrottleResult(
            status="accepted",
            decision=decision.decision,
            reason=decision.reason,
            state_id=state.id,
            next_eligible_at=None,
            latest_commit=state.latest_commit_sha,
        ).__dict__

    missing_scan_request_dict = _scan_request_for_lanes(
        scan_request_dict,
        missing_lanes,
    )
    request_by_kind = _build_lane_scan_requests(missing_scan_request_dict)

    acquire_global_scan_admission(db)
    active_count = (
        db.query(ScanTask)
        .filter(ScanTask.status.in_(("pending", "running")))
        .count()
    )
    required_scan_slots = len(request_by_kind)
    max_concurrent = _max_concurrent_scans()
    if active_count + required_scan_slots > max_concurrent:
        retry_at = now + timedelta(minutes=5)
        state.decision_status = "pending"
        state.decision_reason = "concurrency_limit_active"
        state.next_eligible_at = retry_at
        db.commit()
        dispatch_result = _schedule_evaluator_retry(
            state.id,
            retry_at=retry_at,
            background_tasks=background_tasks,
        )
        result = PRWebhookThrottleResult(
            status="accepted",
            decision="throttled",
            reason="concurrency_limit_active",
            state_id=state.id,
            next_eligible_at=retry_at,
            latest_commit=state.latest_commit_sha,
        ).__dict__
        result["dispatch_result"] = dispatch_result
        return result

    units = _license_units_from_request(missing_scan_request_dict)
    stable_request_id = stable_pr_webhook_delivery_id(
        SASTPRScope(
            provider=state.provider,
            project_id=project.id,
            repo_key=state.repo_key,
            pr_id=state.pr_id,
            source_branch=state.source_branch,
            target_branch=state.target_branch,
        ),
        state.latest_commit_sha,
        required_lanes,
        event_kind=event_kind,
    )
    license_context = {
        "entry_point": "webhook_throttle",
        "provider": state.provider,
        "project_id": project.id,
        "pr_id": state.pr_id,
        "scan_kinds": required_lanes,
    }
    units_requiring_quota = _quota_units_requiring_consumption(
        db,
        stable_request_id,
        units,
    )
    if units_requiring_quota:
        preflight_quota(db, units_requiring_quota, context=license_context)
    coalesced_updates = state.pending_update_count
    pending_snapshot = {
        "pending_changed_files_json": deepcopy(state.pending_changed_files_json),
        "pending_lane_policy_json": deepcopy(state.pending_lane_policy_json),
        "pending_pr_identity_json": deepcopy(state.pending_pr_identity_json),
        "pending_git_fetch_refs_json": deepcopy(state.pending_git_fetch_refs_json),
        "pending_notify_json": deepcopy(state.pending_notify_json),
        "pending_update_count": state.pending_update_count,
        "first_pending_at": state.first_pending_at,
        "last_scan_task_id": state.last_scan_task_id,
        "last_scan_created_at": state.last_scan_created_at,
        "last_scanned_commit_sha": state.last_scanned_commit_sha,
    }
    dispatch_commit_sha = state.latest_commit_sha
    dispatch_latest_event_at = state.latest_event_at
    scan_request_dict["pr_throttle"] = {
        "state_id": state.id,
        "decision": "coalesced",
        "reason": decision.reason,
        "coalesced_updates": coalesced_updates,
        "latest_commit": state.latest_commit_sha,
        "dispatch_status": "created",
    }
    missing_scan_request_dict["pr_throttle"] = dict(scan_request_dict["pr_throttle"])
    lane_execution: dict[str, LaneExecution] | None = None
    sast_resolution = None
    if "sast" in request_by_kind:
        resolution = resolve_sast_pr_webhook_mode(
            db,
            state=state,
            event_kind=event_kind,
            now=now,
        )
        sast_resolution = resolution_public_dict(resolution)
        lane_execution = {
            "sast": _sast_lane_execution_for_resolution(resolution)
        }
    lane_group = create_lane_scan_tasks(
        db=db,
        base_scan_request=missing_scan_request_dict,
        project=project,
        trigger_type="pr_webhook",
        triggered_by="pr-webhook-throttle",
        display_name=lane_policy.get("display_name"),
        scan_mode="pr",
        branch=state.source_branch,
        base_branch=state.target_branch,
        commit_sha=state.latest_commit_sha,
        pr_id=state.pr_id,
        pr_url=lane_policy.get("pr_url"),
        pr_source=state.provider,
        notify_primary_only=True,
        lane_execution=lane_execution,
    )
    if sast_resolution is not None and "sast" in lane_group.request_by_kind:
        lane_group.request_by_kind["sast"]["sast_resolution"] = sast_resolution
    quota_task_ids = _quota_task_ids_for_lane_group(
        units_requiring_quota,
        lane_group,
    )
    if units_requiring_quota:
        _consume_quota_once(
            db,
            units_requiring_quota,
            request_id=stable_request_id,
            task_ids=quota_task_ids,
            project_id=project.id,
            metadata=license_context,
        )
    mark_pr_webhook_scan_created(
        db,
        state,
        task_ids=lane_group.task_ids,
        primary_task_id=lane_group.task_ids[lane_group.primary_kind],
        commit_sha=state.latest_commit_sha,
        now=now,
    )
    state.active_scan_task_ids_json = sorted(
        set(existing_active_task_ids) | set(lane_group.task_ids.values())
    )
    db.commit()

    dispatched_task_ids: list[int] = []
    try:
        for kind, task in lane_group.tasks_by_kind.items():
            dispatch_result = dispatch_scan(
                task_id=task.id,
                project_name=project.name,
                scan_request_dict=lane_group.request_by_kind[kind],
                background_tasks=background_tasks,
            ) or {}
            dispatched_task_ids.append(task.id)
            if dispatch_result.get("celery_task_id"):
                task.celery_task_id = dispatch_result["celery_task_id"]
            _mark_task_pr_throttle_dispatch(
                task,
                status="dispatched",
                dispatch_result=dispatch_result,
            )
            db.commit()
    except Exception as exc:
        retry_at = now + timedelta(minutes=5)
        dispatch_error = _dispatch_error_message(exc)
        affected_task_ids = [
            task.id
            for task in lane_group.tasks_by_kind.values()
            if task.id not in dispatched_task_ids
        ]
        for task in lane_group.tasks_by_kind.values():
            if task.id in affected_task_ids:
                task.status = "failed"
                task.error_message = dispatch_error
                task.completed_at = now
        state = _locked_state_by_id(db, state.id)
        if state is None:
            raise
        newer_event_arrived = (
            state.latest_commit_sha != dispatch_commit_sha
            or state.latest_event_at != dispatch_latest_event_at
            or bool(state.pending_update_count)
            or state.pending_lane_policy_json is not None
        )
        if not newer_event_arrived:
            for field, value in pending_snapshot.items():
                setattr(state, field, deepcopy(value))
        state.active_scan_task_ids_json = _active_scan_task_ids(
            db,
            sorted(
                set(state.active_scan_task_ids_json or [])
                | set(existing_active_task_ids)
                | set(dispatched_task_ids)
            ),
        )
        state.decision_status = "pending"
        result_reason = (
            "dispatch_failed_newer_event_preserved"
            if newer_event_arrived
            else "dispatch_failed"
        )
        state.decision_reason = result_reason
        if newer_event_arrived and state.next_eligible_at is not None:
            retry_at = max(retry_at, state.next_eligible_at)
        state.next_eligible_at = retry_at
        db.commit()
        dispatch_result = _schedule_evaluator_retry(
            state.id,
            retry_at=retry_at,
            background_tasks=background_tasks,
        )
        result = {
            "status": "accepted",
            "decision": "throttled",
            "reason": result_reason,
            "state_id": state.id,
            "next_eligible_at": retry_at,
            "latest_commit": state.latest_commit_sha,
            "task_id": lane_group.task_ids[lane_group.primary_kind],
            "task_ids": lane_group.task_ids if lane_group.split_multi else None,
            "dispatch_error": dispatch_error,
            "dispatch_result": dispatch_result,
        }
        if sast_resolution is not None:
            result["sast_resolution"] = sast_resolution
        return result

    result = {
        "status": "scan_triggered",
        "decision": decision.decision,
        "reason": decision.reason,
        "state_id": state.id,
        "next_eligible_at": None,
        "latest_commit": state.latest_commit_sha,
        "task_id": lane_group.task_ids[lane_group.primary_kind],
        "task_ids": {
            **{lane: task.id for lane, task in existing_by_lane.items()},
            **lane_group.task_ids,
        } if len(required_lanes) > 1 else None,
        "coalesced_updates": coalesced_updates,
    }
    if sast_resolution is not None:
        result["sast_resolution"] = sast_resolution
    return result


def upsert_pr_webhook_throttle_state(
    db: Session,
    ctx: PRWebhookContext,
    *,
    now: datetime,
    settings: PRWebhookThrottleSettings,
) -> PRWebhookThrottleResult:
    state = _state_query(db, ctx).one_or_none()
    if state is None:
        try:
            with db.begin_nested():
                state = PRWebhookThrottleState(
                    provider=ctx.provider,
                    project_id=ctx.project_id,
                    repo_key=ctx.repo_key,
                    pr_id=ctx.pr_id,
                    target_branch=ctx.target_branch,
                    source_branch=ctx.source_branch,
                    latest_commit_sha=ctx.latest_commit_sha,
                    latest_event_at=now,
                    first_pending_at=now,
                    pending_update_count=0,
                    decision_status="idle",
                )
                db.add(state)
                db.flush()
        except IntegrityError:
            state = _state_query(db, ctx).one_or_none()
            if state is None:
                raise

    scope_changed = (
        state.repo_key != ctx.repo_key
        or state.source_branch != ctx.source_branch
        or state.target_branch != ctx.target_branch
    )
    if scope_changed:
        state.first_pending_at = now
        state.last_scan_task_id = None
        state.last_sast_discovery_task_id = None
        state.last_sast_discovery_completed_at = None
        state.last_sast_discovery_vulnerability_ids_json = None
        state.last_scanned_commit_sha = None
        state.last_scan_created_at = None
        state.active_scan_task_ids_json = []
        state.pending_changed_files_json = []
        state.pending_pr_identity_json = None
        state.pending_git_fetch_refs_json = None
        state.pending_notify_json = None
        state.pending_lane_policy_json = None
        state.pending_update_count = 0
        state.decision_status = "idle"
        state.decision_reason = "scope_changed"
        state.next_eligible_at = None

    state.repo_key = ctx.repo_key
    state.target_branch = ctx.target_branch
    state.source_branch = ctx.source_branch
    state.latest_commit_sha = ctx.latest_commit_sha
    state.latest_event_at = now
    if (
        not state.first_pending_at
        or state.decision_status in {"idle", "disabled"}
        or not state.pending_update_count
    ):
        state.first_pending_at = now

    merged_files = merge_changed_files(
        _json_list(state.pending_changed_files_json),
        ctx.changed_files,
    )
    state.pending_changed_files_json = merged_files
    state.pending_pr_identity_json = dict(ctx.pr_identity)
    state.pending_git_fetch_refs_json = list(ctx.git_fetch_refs)
    state.pending_notify_json = dict(ctx.notify)
    merged_scan_request = _scan_request_with_merged_files(ctx, merged_files)
    state.pending_lane_policy_json = {
        "event_kind": ctx.event_kind,
        "scan_request_dict": merged_scan_request,
        "display_name": ctx.display_name,
        "pr_url": ctx.pr_url,
    }
    state.pending_update_count = (state.pending_update_count or 0) + 1

    active_task_ids = _active_scan_task_ids(
        db,
        _json_list(state.active_scan_task_ids_json),
    )
    state.active_scan_task_ids_json = active_task_ids
    decision = compute_pr_webhook_throttle_decision(
        settings=settings,
        event_kind=ctx.event_kind,
        now=now,
        latest_event_at=state.latest_event_at,
        first_pending_at=state.first_pending_at,
        last_scan_created_at=state.last_scan_created_at,
        last_scanned_commit_sha=state.last_scanned_commit_sha,
        latest_commit_sha=state.latest_commit_sha,
        active_scan_task_ids=active_task_ids,
        changed_files=merged_files,
    )
    state.decision_status = (
        "pending" if decision.decision == "throttled" else decision.decision
    )
    state.decision_reason = decision.reason
    state.next_eligible_at = decision.next_eligible_at
    db.flush()

    return PRWebhookThrottleResult(
        status="accepted",
        decision=decision.decision,
        reason=decision.reason,
        state_id=state.id,
        next_eligible_at=decision.next_eligible_at,
        latest_commit=state.latest_commit_sha,
    )


def mark_pr_webhook_scan_created(
    db: Session,
    state: PRWebhookThrottleState,
    *,
    task_ids: dict[str, int],
    primary_task_id: int,
    commit_sha: str | None,
    now: datetime,
) -> None:
    state.last_scan_task_id = primary_task_id
    state.last_scan_created_at = now
    state.active_scan_task_ids_json = sorted(task_ids.values())
    state.pending_changed_files_json = None
    state.pending_lane_policy_json = None
    state.pending_pr_identity_json = None
    state.pending_git_fetch_refs_json = None
    state.pending_notify_json = None
    state.pending_update_count = 0
    state.first_pending_at = now
    state.decision_status = "running"
    state.decision_reason = "scan_created"
    state.next_eligible_at = None
    db.flush()


def _scan_config_dict(task: ScanTask) -> dict[str, Any]:
    if not task.scan_config:
        return {}
    try:
        value = json.loads(task.scan_config)
    except (TypeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _positive_int_ids(value: Any) -> list[int]:
    if not isinstance(value, list):
        return []
    ids: set[int] = set()
    for item in value:
        if isinstance(item, bool):
            continue
        if isinstance(item, int) and item > 0:
            ids.add(item)
    return sorted(ids)


def _pr_identity_matches_state(
    task: ScanTask,
    state: PRWebhookThrottleState,
    scan_config: dict[str, Any],
) -> bool:
    identity = scan_config.get("pr_identity")
    if not isinstance(identity, dict):
        identity = {}

    repo_key = identity.get("repo_key")
    if isinstance(repo_key, str) and repo_key and repo_key != state.repo_key:
        return False

    provider = identity.get("provider")
    if isinstance(provider, str) and provider and provider != state.provider:
        return False

    pr_id = identity.get("pr_id")
    if isinstance(pr_id, str) and pr_id and pr_id != state.pr_id:
        return False

    source_branch = identity.get("source_branch")
    if (
        isinstance(source_branch, str)
        and source_branch
        and source_branch != state.source_branch
    ):
        return False

    target_branch = identity.get("target_branch")
    if (
        isinstance(target_branch, str)
        and target_branch
        and target_branch != state.target_branch
    ):
        return False

    return (
        task.pr_source == state.provider
        and str(task.pr_id or "") == str(state.pr_id or "")
        and task.project_id == state.project_id
        and (not task.branch or task.branch == state.source_branch)
        and (not task.base_branch or task.base_branch == state.target_branch)
    )


def _record_sast_discovery_anchor(
    state: PRWebhookThrottleState,
    task: ScanTask,
) -> bool:
    scan_config = _scan_config_dict(task)
    if (
        task.trigger_type != "pr_webhook"
        or task.status != "completed"
        or task.scan_type != "sast"
        or task.scan_mode != "pr"
        or task.completed_at is None
        or task.ai_scan_succeeded is not True
        or task.sast_reconcile_succeeded is not True
        or scan_config.get("split_kind") != "sast"
        or not _pr_identity_matches_state(task, state, scan_config)
    ):
        return False

    if (
        state.last_sast_discovery_completed_at is not None
        and task.completed_at <= state.last_sast_discovery_completed_at
    ):
        return False

    state.last_sast_discovery_task_id = task.id
    state.last_sast_discovery_completed_at = task.completed_at
    state.last_sast_discovery_vulnerability_ids_json = _positive_int_ids(
        scan_config.get("sast_discovery_vulnerability_ids")
    )
    return True


def mark_pr_webhook_scan_completed(
    db: Session,
    task: ScanTask,
    *,
    now: datetime | None = None,
    background_tasks=None,
) -> dict:
    now = now or datetime.utcnow()
    if (
        task.trigger_type != "pr_webhook"
        or not task.pr_id
        or not task.pr_source
    ):
        return {"status": "ignored"}
    if task.status not in PR_THROTTLE_SCAN_TERMINAL_STATUSES:
        return {"status": "ignored_non_terminal"}

    state = (
        db.query(PRWebhookThrottleState)
        .filter_by(
            provider=task.pr_source,
            project_id=task.project_id,
            pr_id=task.pr_id,
        )
        .first()
    )
    if state is None:
        return {"status": "missing_state"}

    original_tracked_ids = _json_list(state.active_scan_task_ids_json)
    tracked_ids = [
        task_id
        for task_id in original_tracked_ids
        if task_id != task.id
    ]
    active_ids = _active_scan_task_ids(db, tracked_ids)
    tracked_tasks = _latest_same_commit_lane_tasks(db, task)
    same_commit_active_ids = {
        row.id
        for row in tracked_tasks
        if isinstance(row.id, int) and row.status in {"pending", "running"}
    }
    active_ids = sorted(set(active_ids) | same_commit_active_ids)
    state.active_scan_task_ids_json = active_ids

    all_tracked_successful = bool(tracked_tasks) and all(
        row.status in PR_THROTTLE_SCAN_SUCCESS_STATUSES
        for row in tracked_tasks
    )

    if active_ids:
        db.commit()
        return {
            "status": "running",
            "state_id": state.id,
            "active_scan_task_ids": active_ids,
        }

    if all_tracked_successful and task.commit_sha:
        state.last_scanned_commit_sha = task.commit_sha
        _record_sast_discovery_anchor(state, task)

    newer_head_pending = (
        bool(state.latest_commit_sha)
        and bool(task.commit_sha)
        and state.latest_commit_sha != task.commit_sha
    )
    if newer_head_pending:
        settings = parse_pr_webhook_throttle_settings()
        retry_at = state.latest_event_at + timedelta(
            minutes=settings.quiet_window_minutes
        )
        state.decision_status = "pending"
        state.decision_reason = "pending_newer_head_after_scan_completion"
        state.next_eligible_at = retry_at
        db.commit()
        dispatch_result = _schedule_evaluator_retry(
            state.id,
            retry_at=retry_at,
            background_tasks=background_tasks,
        )
        return {
            "status": "pending_newer_head",
            "state_id": state.id,
            "next_eligible_at": retry_at,
            "dispatch_result": dispatch_result,
        }

    if all_tracked_successful and task.commit_sha:
        state.decision_status = "idle"
        state.decision_reason = "latest_head_scanned"
        state.next_eligible_at = None
        db.commit()
        return {"status": "idle", "state_id": state.id}

    state.decision_status = "idle"
    state.decision_reason = "latest_head_scan_incomplete"
    state.next_eligible_at = None
    db.commit()
    return {
        "status": "idle_incomplete",
        "state_id": state.id,
    }
