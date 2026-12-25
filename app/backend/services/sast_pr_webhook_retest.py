"""Exact-scope mode resolution for automatic SAST PR webhook retests."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
import json
import shutil
from typing import Literal

from sqlalchemy.orm import Session

from backend.core.config import get_setting
from backend.db.models import (
    PRWebhookThrottleState,
    ProjectVulnerability,
    ScanTask,
)

__all__ = [
    "SASTPRModeResolution",
    "SASTPRRetestSettings",
    "SASTRetestRuntimeReadiness",
    "SASTPRScope",
    "parse_sast_pr_webhook_retest_settings",
    "reset_state_for_scope_transition",
    "resolution_public_dict",
    "resolve_sast_pr_webhook_mode",
    "sast_retest_runtime_readiness",
]


@dataclass(frozen=True)
class SASTPRRetestSettings:
    enabled: bool
    window_days: int
    max_baseline_ids: int


@dataclass(frozen=True)
class SASTRetestRuntimeReadiness:
    ready: bool
    reason: str


@dataclass(frozen=True)
class SASTPRScope:
    provider: str
    project_id: int
    repo_key: str
    pr_id: str
    source_branch: str
    target_branch: str


@dataclass(frozen=True)
class SASTPRModeResolution:
    requested_mode: Literal["auto"]
    resolved_sast_mode: Literal["pr", "retest"]
    resolution_reason: str
    baseline_task_id: int | None
    baseline_completed_at: datetime | None
    baseline_vulnerability_ids: tuple[int, ...]
    window_days: int


def _setting_bool(key: str, default: bool) -> bool:
    value = get_setting(key, "true" if default else "false")
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    normalized = str(value).strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    return default


def _bounded_int(key: str, default: int, lower: int, upper: int) -> int:
    try:
        value = int(get_setting(key, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(lower, min(value, upper))


def parse_sast_pr_webhook_retest_settings() -> SASTPRRetestSettings:
    return SASTPRRetestSettings(
        enabled=_setting_bool("sast_pr_webhook_retest_enabled", True),
        window_days=_bounded_int(
            "sast_pr_webhook_retest_window_days", 3, 1, 365
        ),
        max_baseline_ids=_bounded_int(
            "sast_pr_webhook_retest_max_baseline_ids", 1000, 1, 10000
        ),
    )


def sast_retest_runtime_readiness() -> SASTRetestRuntimeReadiness:
    """Side-effect-free readiness check for the shared SAST retest runtime."""
    if shutil.which("claude") is None:
        return SASTRetestRuntimeReadiness(False, "binary_missing")
    return SASTRetestRuntimeReadiness(True, "ready")


def _scope_for_state(state: PRWebhookThrottleState) -> SASTPRScope:
    return SASTPRScope(
        provider=state.provider,
        project_id=state.project_id,
        repo_key=state.repo_key,
        pr_id=state.pr_id,
        source_branch=state.source_branch or "",
        target_branch=state.target_branch or "",
    )


def _scan_config(task: ScanTask) -> dict:
    try:
        value = json.loads(task.scan_config or "{}")
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _repository_key(config: dict, provider: str) -> str | None:
    identity = config.get("pr_identity")
    repository = (
        identity.get("repository") if isinstance(identity, dict) else None
    )
    full_name = (
        repository.get("full_name") if isinstance(repository, dict) else None
    )
    identity_provider = (
        identity.get("provider") if isinstance(identity, dict) else None
    )
    if identity_provider != provider or not isinstance(full_name, str):
        return None
    parts = full_name.strip().split("/", 1)
    if len(parts) != 2 or not all(parts):
        return None
    return f"{provider.strip()}:{parts[0].strip()}/{parts[1].strip()}"


def _authoritative_for_scope(task: ScanTask, scope: SASTPRScope) -> bool:
    config = _scan_config(task)
    return (
        task.project_id == scope.project_id
        and task.pr_source == scope.provider
        and task.pr_id == scope.pr_id
        and task.branch == scope.source_branch
        and task.base_branch == scope.target_branch
        and _repository_key(config, scope.provider) == scope.repo_key
        and task.trigger_type == "pr_webhook"
        and task.scan_type == "sast"
        and task.status == "completed"
        and task.scan_mode == "pr"
        and config.get("split_kind") == "sast"
        and config.get("enable_sast") is True
        and task.ai_scan_succeeded is True
        and task.sast_reconcile_succeeded is True
        and task.completed_at is not None
    )


def _snapshot(config_or_value: object, maximum: int) -> tuple[int, ...] | None:
    value = (
        config_or_value.get("sast_discovery_vulnerability_ids")
        if isinstance(config_or_value, dict)
        else config_or_value
    )
    if not isinstance(value, list) or len(value) > maximum:
        return None
    if any(
        isinstance(item, bool) or not isinstance(item, int) or item <= 0
        for item in value
    ):
        return None
    return tuple(sorted(set(value)))


def _clear_anchor(state: PRWebhookThrottleState) -> None:
    state.last_sast_discovery_task_id = None
    state.last_sast_discovery_completed_at = None
    state.last_sast_discovery_vulnerability_ids_json = None


def _historical_task(
    db: Session, scope: SASTPRScope, maximum: int
) -> tuple[ScanTask, tuple[int, ...] | None] | None:
    watermark_text = str(
        get_setting("sast_pr_webhook_retest_evidence_activated_at", "") or ""
    ).strip()
    try:
        watermark = datetime.fromisoformat(watermark_text)
    except ValueError:
        return None
    candidates = (
        db.query(ScanTask)
        .filter(
            ScanTask.project_id == scope.project_id,
            ScanTask.pr_source == scope.provider,
            ScanTask.pr_id == scope.pr_id,
            ScanTask.branch == scope.source_branch,
            ScanTask.base_branch == scope.target_branch,
            ScanTask.trigger_type == "pr_webhook",
            ScanTask.scan_type == "sast",
            ScanTask.scan_mode == "pr",
            ScanTask.status == "completed",
            ScanTask.ai_scan_succeeded.is_(True),
            ScanTask.sast_reconcile_succeeded.is_(True),
            ScanTask.created_at >= watermark,
        )
        .order_by(ScanTask.completed_at.desc(), ScanTask.id.desc())
        .limit(20)
        .all()
    )
    for task in candidates:
        if not _authoritative_for_scope(task, scope):
            continue
        snapshot = _snapshot(_scan_config(task), maximum)
        return task, snapshot
    return None


def _resolution(
    reason: str,
    settings: SASTPRRetestSettings,
    *,
    mode: Literal["pr", "retest"] = "pr",
    task_id: int | None = None,
    completed_at: datetime | None = None,
    ids: tuple[int, ...] = (),
) -> SASTPRModeResolution:
    return SASTPRModeResolution(
        "auto", mode, reason, task_id, completed_at, ids, settings.window_days
    )


def resolve_sast_pr_webhook_mode(
    db: Session,
    *,
    state: PRWebhookThrottleState,
    event_kind: Literal["open", "reopened", "update"],
    now: datetime,
) -> SASTPRModeResolution:
    settings = parse_sast_pr_webhook_retest_settings()
    if not settings.enabled:
        return _resolution("feature_disabled", settings)
    if event_kind == "open":
        return _resolution("first_open", settings)
    if event_kind == "reopened":
        return _resolution("reopened", settings)

    scope = _scope_for_state(state)
    anchor_presence = (
        state.last_sast_discovery_task_id is not None,
        state.last_sast_discovery_completed_at is not None,
        state.last_sast_discovery_vulnerability_ids_json is not None,
    )
    if any(anchor_presence) and not all(anchor_presence):
        _clear_anchor(state)
        return _resolution("baseline_failed", settings)
    if all(anchor_presence):
        task = db.get(ScanTask, state.last_sast_discovery_task_id)
        snapshot = _snapshot(
            state.last_sast_discovery_vulnerability_ids_json,
            settings.max_baseline_ids,
        )
        task_snapshot = (
            _snapshot(_scan_config(task), settings.max_baseline_ids)
            if task is not None
            else None
        )
        if (
            task is None
            or not _authoritative_for_scope(task, scope)
            or snapshot is None
            or task_snapshot is None
            or snapshot != task_snapshot
            or state.last_sast_discovery_completed_at != task.completed_at
        ):
            _clear_anchor(state)
            return _resolution("baseline_failed", settings)
    else:
        historical = _historical_task(db, scope, settings.max_baseline_ids)
        if historical is None:
            return _resolution("no_baseline", settings)
        task, snapshot = historical
        if snapshot is None:
            return _resolution("baseline_failed", settings)
        state.last_sast_discovery_task_id = task.id
        state.last_sast_discovery_completed_at = task.completed_at
        state.last_sast_discovery_vulnerability_ids_json = list(snapshot)

    completed_at = state.last_sast_discovery_completed_at
    window = timedelta(days=settings.window_days)
    if completed_at is None or now >= completed_at + window:
        return _resolution(
            "window_expired",
            settings,
            task_id=task.id,
            completed_at=completed_at,
        )

    eligible_ids = (
        tuple(
            row[0]
            for row in db.query(ProjectVulnerability.id)
            .filter(
                ProjectVulnerability.id.in_(snapshot),
                ProjectVulnerability.project_id == state.project_id,
                ProjectVulnerability.branch == state.source_branch,
                ProjectVulnerability.status == "open",
                ProjectVulnerability.is_fp.is_(False),
                ProjectVulnerability.suppressed_at.is_(None),
                ProjectVulnerability.source_class == "sast",
            )
            .order_by(ProjectVulnerability.id)
            .all()
        )
        if snapshot
        else ()
    )
    readiness = sast_retest_runtime_readiness()
    if not readiness.ready:
        return _resolution(
            "retest_runtime_unavailable",
            settings,
            task_id=task.id,
            completed_at=completed_at,
            ids=eligible_ids,
        )
    return _resolution(
        "recent_full_baseline",
        settings,
        mode="retest",
        task_id=task.id,
        completed_at=completed_at,
        ids=eligible_ids,
    )


def resolution_public_dict(
    resolution: SASTPRModeResolution,
) -> dict[str, object]:
    return {
        "requested_mode": resolution.requested_mode,
        "resolved_sast_mode": resolution.resolved_sast_mode,
        "resolution_reason": resolution.resolution_reason,
        "baseline_task_id": resolution.baseline_task_id,
        "baseline_completed_at": (
            resolution.baseline_completed_at.isoformat()
            if resolution.baseline_completed_at is not None
            else None
        ),
        "baseline_vulnerability_count": len(
            resolution.baseline_vulnerability_ids
        ),
        "window_days": resolution.window_days,
    }


def reset_state_for_scope_transition(
    state: PRWebhookThrottleState, incoming: SASTPRScope, now: datetime
) -> bool:
    changed = (
        state.repo_key != incoming.repo_key
        or (state.source_branch or "") != incoming.source_branch
        or (state.target_branch or "") != incoming.target_branch
    )
    if not changed:
        return False
    _clear_anchor(state)
    for field in (
        "pending_changed_files_json",
        "pending_pr_identity_json",
        "pending_git_fetch_refs_json",
        "pending_notify_json",
        "pending_lane_policy_json",
        "active_scan_task_ids_json",
        "last_scan_task_id",
        "last_scanned_commit_sha",
        "last_scan_created_at",
        "decision_reason",
        "next_eligible_at",
        "latest_commit_sha",
    ):
        setattr(state, field, None)
    state.pending_update_count = 0
    state.decision_status = "idle"
    state.repo_key = incoming.repo_key
    state.source_branch = incoming.source_branch
    state.target_branch = incoming.target_branch
    state.first_pending_at = now
    return True
