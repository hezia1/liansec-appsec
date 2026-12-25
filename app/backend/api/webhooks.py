"""Webhook endpoints for Bitbucket, GitLab, GitHub, Jenkins, Lark."""

import hashlib
import hmac
import json
import logging
import posixpath
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import quote

import httpx
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from sqlalchemy import func, or_

from backend.core.audit import audit_logger
from backend.core import task_dispatcher
from backend.core.config import config, get_setting
from backend.core.database import SessionLocal
from backend.core.license_entitlements import LicenseBlocked, consume_quota, preflight_quota
from backend.core.license_errors import as_http_exception
from backend.db.models import Project, ScanTask, ScanPolicy
from backend.db.models import PRWebhookThrottleState
from backend.services.container_iac.discovery import resolve_container_iac_policy
from backend.services.pr_identity import (
    normalize_bitbucket_pr_identity,
    normalize_github_pr_identity,
    normalize_gitlab_pr_identity,
)
from backend.services.pr_webhook_throttle import (
    PRWebhookContext,
    _consume_quota_once,
    _quota_units_requiring_consumption,
    mark_pr_webhook_scan_created,
    parse_pr_webhook_throttle_settings,
    repo_key_for_pr,
    stable_pr_webhook_delivery_id,
    upsert_pr_webhook_throttle_state,
)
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
from backend.services.sca_policy import (
    has_relevant_sca_changes,
    normalize_sca_mode,
    resolve_sca_policy,
)


def _webhook_license_units(
    enable_sast: bool,
    enable_sca: bool,
    enable_container_iac: bool = False,
) -> dict[str, int]:
    units: dict[str, int] = {}
    sast_family_units = int(enable_sast) + int(enable_container_iac)
    if sast_family_units:
        units["sast"] = sast_family_units
    if enable_sca:
        units["sca"] = 1
    return units


def _webhook_quota_task_ids(units: dict[str, int], task_ids: dict[str, int]) -> dict[str, list[int]]:
    """Map webhook lane task ids to license modules."""
    quota_task_ids: dict[str, list[int]] = {}
    if "sast" in units:
        sast_ids = [
            task_ids[kind]
            for kind in ("sast", "container_iac")
            if kind in task_ids
        ]
        if sast_ids:
            quota_task_ids["sast"] = sast_ids
    if "sca" in units and "sca" in task_ids:
        quota_task_ids["sca"] = [task_ids["sca"]]
    return quota_task_ids


def _resolve_webhook_sca(
    policy: ScanPolicy | None,
    changed_files: list[str] | None,
):
    policy_mode = "auto"
    if policy:
        if policy.enable_sca is not None and policy.enable_sca_mode in {
            None,
            "",
            "auto",
        }:
            policy_mode = policy.enable_sca
        elif policy.enable_sca_mode:
            policy_mode = policy.enable_sca_mode
        elif policy.enable_sca is not None:
            policy_mode = policy.enable_sca
    normalized_mode = normalize_sca_mode(policy_mode)
    manifest_files = [
        path for path in changed_files or [] if has_relevant_sca_changes([path])
    ]
    auto_deferred = normalized_mode == "auto" and changed_files is None
    enable_sca = False if auto_deferred else resolve_sca_policy(
        normalized_mode,
        changed_files,
        scan_mode="pr",
    )
    return normalized_mode, enable_sca, auto_deferred, manifest_files


def _resolve_webhook_container_iac(
    policy: ScanPolicy | None,
    changed_files: list[str] | None,
):
    policy_mode = (
        policy.enable_container_iac
        if policy and policy.enable_container_iac
        else "auto"
    )
    normalized_mode = str(policy_mode or "auto").strip().lower()
    auto_deferred = normalized_mode == "auto" and changed_files is None
    enable_container_iac = (
        False
        if auto_deferred
        else resolve_container_iac_policy(
            normalized_mode,
            changed_files,
            has_repo_targets=False,
            scan_mode="pr",
        )
    )
    enable_container_iac_ai = (
        policy.enable_container_iac_ai
        if policy and policy.enable_container_iac_ai is not None
        else True
    )
    return (
        normalized_mode,
        enable_container_iac,
        bool(enable_container_iac_ai),
        auto_deferred,
    )


def _build_webhook_base_scan_request(
    *,
    project_name: str,
    policy: ScanPolicy | None,
    changed_files: list[str] | None,
    changed_files_complete: bool = True,
    changed_files_status: str = "payload",
    pr_identity: dict,
    notify: dict,
    branch: str,
    base_branch: str,
    commit_sha: str,
) -> dict:
    enable_sast = True
    enable_sca_denoise = True
    skill_override = None
    if policy:
        enable_sast = (
            policy.enable_ai_scan if policy.enable_ai_scan is not None else True
        )
        skill_override = policy.skill_override
        enable_sca_denoise = (
            policy.enable_sca_denoise
            if policy.enable_sca_denoise is not None
            else True
        )

    (
        sca_policy_mode,
        enable_sca,
        sca_auto_deferred,
        sca_changed_manifest_files,
    ) = _resolve_webhook_sca(policy, changed_files)
    (
        container_iac_policy_mode,
        enable_container_iac,
        enable_container_iac_ai,
        container_iac_auto_deferred,
    ) = _resolve_webhook_container_iac(policy, changed_files)

    effective_target_files = changed_files or []
    if not changed_files_complete:
        # A partial provider response is not evidence that dependency or IaC
        # files were unchanged. Auto policies must fail open to a repo-wide
        # scan instead of silently dropping those lanes.
        effective_target_files = []
        if sca_policy_mode == "auto":
            enable_sca = True
            sca_auto_deferred = False
            sca_changed_manifest_files = []
        if container_iac_policy_mode == "auto":
            enable_container_iac = True
            container_iac_auto_deferred = False

    scan_request = {
        "project_name": project_name,
        "enable_sast": bool(enable_sast),
        "enable_sca": bool(enable_sca),
        "enable_sca_denoise": enable_sca_denoise,
        "enable_container_iac": bool(enable_container_iac),
        "enable_container_iac_ai": enable_container_iac_ai,
        "scan_mode": "pr",
        "branch": branch,
        "base_branch": base_branch,
        "commit_sha": commit_sha,
        "skill_override": skill_override,
        "notify": notify,
        "pr_identity": pr_identity,
        "pr_source": pr_identity.get("provider"),
        "pr_id": pr_identity.get("pr_id"),
        "pr_url": pr_identity.get("pr_url"),
        "target_files": effective_target_files,
        "changed_files_complete": bool(changed_files_complete),
        "changed_files_status": changed_files_status,
        "sca_policy_mode": sca_policy_mode,
        "sca_auto_deferred": sca_auto_deferred,
        "sca_changed_manifest_files": sca_changed_manifest_files,
        "container_iac_policy_mode": container_iac_policy_mode,
        "container_iac_auto_deferred": container_iac_auto_deferred,
    }
    if policy:
        scan_request.update(
            {
                "container_iac_disabled_tools": policy.container_iac_disabled_tools,
                "container_iac_skill_mode": policy.container_iac_skill_mode,
                "container_iac_skill_overrides": policy.container_iac_skill_overrides,
                "container_iac_disabled_default_skills": (
                    policy.container_iac_disabled_default_skills
                ),
            }
        )
    pr_ref = _provider_pr_ref(pr_identity.get("provider"), pr_identity.get("pr_id"))
    if pr_ref:
        scan_request["git_clone_branch"] = base_branch
        scan_request["git_fetch_refs"] = [pr_ref]
    return scan_request


def _provider_pr_ref(provider: str | None, pr_id: str | None) -> str | None:
    if not provider or not pr_id:
        return None
    normalized_provider = str(provider).strip().lower()
    normalized_pr_id = str(pr_id).strip()
    if not normalized_pr_id:
        return None
    if normalized_provider == "github":
        return f"refs/pull/{normalized_pr_id}/head"
    if normalized_provider == "gitlab":
        return f"refs/merge-requests/{normalized_pr_id}/head"
    if normalized_provider == "bitbucket":
        return f"refs/pull-requests/{normalized_pr_id}/from"
    return None


def _bitbucket_pr_event_kind(event_key: str) -> str | None:
    return {
        "pr:opened": "open",
        "pr:from_ref_updated": "update",
    }.get(event_key)


def _gitlab_mr_event_kind(action: str) -> str | None:
    return {
        "open": "open",
        "reopen": "reopened",
        "update": "update",
    }.get(action)


def _github_pr_event_kind(action: str) -> str | None:
    return {
        "opened": "open",
        "reopened": "reopened",
        "synchronize": "update",
    }.get(action)


def _lane_decisions_from_requests(
    base_scan_request: dict,
    request_by_kind: dict[str, dict],
) -> dict[str, dict]:
    return {
        "sast": {
            "enabled": "sast" in request_by_kind,
        },
        "sca": {
            "enabled": "sca" in request_by_kind,
            "policy_mode": base_scan_request.get("sca_policy_mode"),
            "auto_deferred": bool(base_scan_request.get("sca_auto_deferred")),
            "changed_files_complete": bool(
                base_scan_request.get("changed_files_complete", True)
            ),
            "changed_files_status": base_scan_request.get(
                "changed_files_status", "payload"
            ),
            "changed_manifest_files": base_scan_request.get(
                "sca_changed_manifest_files"
            )
            or [],
        },
        "container_iac": {
            "enabled": "container_iac" in request_by_kind,
            "policy_mode": base_scan_request.get("container_iac_policy_mode"),
            "auto_deferred": bool(
                base_scan_request.get("container_iac_auto_deferred")
            ),
            "changed_files_complete": bool(
                base_scan_request.get("changed_files_complete", True)
            ),
            "changed_files_status": base_scan_request.get(
                "changed_files_status", "payload"
            ),
        },
    }


def _sast_lane_execution_for_resolution(resolution) -> LaneExecution:
    return LaneExecution(
        scan_mode=resolution.resolved_sast_mode,
        retest_vuln_ids=(
            resolution.baseline_vulnerability_ids
            if resolution.resolved_sast_mode == "retest"
            else None
        ),
        scan_config={"sast_resolution": resolution_public_dict(resolution)},
    )


def _sast_scope_from_state(state: PRWebhookThrottleState) -> SASTPRScope:
    return SASTPRScope(
        provider=state.provider,
        project_id=state.project_id,
        repo_key=state.repo_key,
        pr_id=state.pr_id,
        source_branch=state.source_branch or "",
        target_branch=state.target_branch or "",
    )


def _event_kind_from_state(
    state: PRWebhookThrottleState | None,
) -> str:
    if state is None or not isinstance(state.pending_lane_policy_json, dict):
        return "update"
    value = state.pending_lane_policy_json.get("event_kind")
    return value if value in {"open", "reopened", "update"} else "update"


def _persist_webhook_lane_group(
    *,
    db,
    project: Project,
    base_scan_request: dict,
    request_by_kind: dict[str, dict],
    provider: str,
    trigger_type: str,
    triggered_by: str,
    display_name: str,
    branch: str,
    base_branch: str,
    commit_sha: str,
    pr_id: str,
    pr_url: str | None,
    target_files: list[str] | None,
    throttle_state: PRWebhookThrottleState | None = None,
):
    acquire_global_scan_admission(db)
    active_count = (
        db.query(ScanTask)
        .filter(ScanTask.status.in_(["pending", "running"]))
        .count()
    )
    lane_count = len(request_by_kind)
    concurrent_limit = _webhook_int_setting(
        "max_concurrent_scans",
        config.MAX_CONCURRENT_SCANS,
    )
    if active_count + lane_count > concurrent_limit:
        logger.warning(
            "Concurrent scan limit reached (%s + %s/%s)",
            active_count,
            lane_count,
            concurrent_limit,
        )
        return None, {"status": "rate_limited", "detail": "Too many concurrent scans"}

    units = _webhook_license_units(
        bool(base_scan_request.get("enable_sast")),
        bool(base_scan_request.get("enable_sca")),
        bool(base_scan_request.get("enable_container_iac")),
    )
    license_context = {
        "entry_point": "webhook",
        "provider": provider,
        "project_id": project.id,
        "pr_id": pr_id,
    }
    stable_request_id = None
    units_requiring_quota = dict(units)
    event_kind = _event_kind_from_state(throttle_state)
    if units and throttle_state is not None:
        stable_request_id = stable_pr_webhook_delivery_id(
            _sast_scope_from_state(throttle_state),
            commit_sha,
            request_by_kind.keys(),
            event_kind=event_kind,
        )
        units_requiring_quota = _quota_units_requiring_consumption(
            db,
            stable_request_id,
            units,
        )
    try:
        if units_requiring_quota:
            preflight_quota(db, units_requiring_quota, context=license_context)
    except LicenseBlocked as error:
        raise as_http_exception(error)

    lane_execution: dict[str, LaneExecution] | None = None
    sast_resolution = None
    if "sast" in request_by_kind and throttle_state is not None:
        resolution = resolve_sast_pr_webhook_mode(
            db,
            state=throttle_state,
            event_kind=event_kind,
            now=datetime.utcnow(),
        )
        sast_resolution = resolution_public_dict(resolution)
        lane_execution = {
            "sast": _sast_lane_execution_for_resolution(resolution)
        }

    group = create_lane_scan_tasks(
        db=db,
        base_scan_request=base_scan_request,
        project=project,
        trigger_type=trigger_type,
        triggered_by=triggered_by,
        display_name=display_name,
        scan_mode="pr",
        branch=branch,
        base_branch=base_branch,
        commit_sha=commit_sha,
        pr_id=pr_id,
        pr_url=pr_url,
        pr_source=provider,
        target_files=target_files,
        notify_primary_only=True,
        lane_execution=lane_execution,
    )
    if sast_resolution is not None and "sast" in group.request_by_kind:
        group.request_by_kind["sast"]["sast_resolution"] = sast_resolution
    setattr(group, "sast_resolution", sast_resolution)
    primary_kind = getattr(group, "primary_kind", next(iter(group.task_ids)))
    primary_task_id = group.task_ids[primary_kind]
    try:
        if units:
            metadata = {
                "entry_point": "webhook",
                "provider": provider,
                "pr_id": pr_id,
                "scan_kind_markers": group.scan_kind_markers,
            }
            quota_task_ids = _webhook_quota_task_ids(units, group.task_ids)
            if stable_request_id is not None:
                _consume_quota_once(
                    db,
                    units,
                    request_id=stable_request_id,
                    task_ids=quota_task_ids,
                    project_id=project.id,
                    metadata=metadata,
                )
            else:
                consume_quota(
                    db,
                    units,
                    reason="scan_create",
                    task_type="scan",
                    task_ids=quota_task_ids,
                    project_id=project.id,
                    request_id=f"webhook:{provider}:{primary_kind}:{primary_task_id}",
                    metadata=metadata,
                )
        if throttle_state is not None:
            mark_pr_webhook_scan_created(
                db,
                throttle_state,
                task_ids=group.task_ids,
                primary_task_id=primary_task_id,
                commit_sha=commit_sha,
                now=datetime.utcnow(),
            )
        db.commit()
    except LicenseBlocked as error:
        db.rollback()
        raise as_http_exception(error)
    return group, None


def _dispatch_webhook_lane_group(group, project_name: str, background_tasks) -> None:
    for kind, task_id in group.task_ids.items():
        task_dispatcher.dispatch_scan(
            task_id=task_id,
            project_name=project_name,
            scan_request_dict=group.request_by_kind[kind],
            background_tasks=background_tasks,
        )


def _throttle_payload(result) -> dict:
    return {
        "decision": result.decision,
        "reason": result.reason,
        "state_id": result.state_id,
        "next_eligible_at": result.next_eligible_at,
        "latest_commit": result.latest_commit,
    }


def _maybe_throttle_pr_update(
    *,
    db,
    provider: str,
    repo_key: str,
    event_kind: str,
    project: Project,
    source_branch: str | None,
    target_branch: str | None,
    commit_sha: str | None,
    changed_files: list[str] | None,
    pr_identity: dict,
    notify: dict,
    base_scan_request: dict,
    display_name: str,
    background_tasks,
):
    ctx = PRWebhookContext(
        provider=provider,
        repo_key=repo_key,
        pr_id=str(pr_identity.get("pr_id") or ""),
        project_id=project.id,
        event_kind=event_kind,
        source_branch=source_branch,
        target_branch=target_branch,
        latest_commit_sha=commit_sha,
        changed_files=changed_files,
        pr_identity=pr_identity,
        git_fetch_refs=list(base_scan_request.get("git_fetch_refs") or []),
        notify=notify,
        scan_request_dict=base_scan_request,
        display_name=display_name,
        pr_url=pr_identity.get("pr_url"),
    )
    result = upsert_pr_webhook_throttle_state(
        db,
        ctx,
        now=datetime.utcnow(),
        settings=parse_pr_webhook_throttle_settings(),
    )
    if result.decision == "throttled":
        db.commit()
        try:
            task_dispatcher.dispatch_pr_webhook_throttle_evaluation(
                result.state_id,
                eta=result.next_eligible_at,
                background_tasks=background_tasks,
            )
        except Exception as exc:
            logger.exception(
                "PR webhook throttle state %s accepted but evaluator dispatch failed",
                result.state_id,
            )
            state = db.get(PRWebhookThrottleState, result.state_id)
            if state is not None:
                lane_policy = dict(state.pending_lane_policy_json or {})
                lane_policy["dispatch_status"] = "deferred_manual_retry"
                lane_policy["dispatch_error"] = exc.__class__.__name__
                state.pending_lane_policy_json = lane_policy
                try:
                    db.commit()
                except Exception:
                    db.rollback()
                    logger.exception(
                        "Failed to persist PR webhook throttle dispatch diagnostic"
                    )
        return {
            "status": "throttled",
            "throttle": _throttle_payload(result),
            **(
                {"sast_resolution_status": "pending"}
                if base_scan_request.get("enable_sast")
                else {}
            ),
        }
    if result.decision == "duplicate":
        db.commit()
        return {
            "status": "duplicate",
            "throttle": _throttle_payload(result),
        }
    return {"throttle": _throttle_payload(result)}


def _prepare_incomplete_changed_files_bypass(
    *,
    db,
    provider: str,
    repo_key: str,
    event_kind: str,
    project: Project,
    source_branch: str | None,
    target_branch: str | None,
    commit_sha: str | None,
    pr_identity: dict,
    notify: dict,
    base_scan_request: dict,
    display_name: str,
) -> PRWebhookThrottleState:
    """Supersede stale narrow pending state before repo-wide bypass creation."""
    now = datetime.utcnow()
    ctx = PRWebhookContext(
        provider=provider,
        repo_key=repo_key,
        pr_id=str(pr_identity.get("pr_id") or ""),
        project_id=project.id,
        event_kind=event_kind,
        source_branch=source_branch,
        target_branch=target_branch,
        latest_commit_sha=commit_sha,
        changed_files=[],
        pr_identity=pr_identity,
        git_fetch_refs=list(base_scan_request.get("git_fetch_refs") or []),
        notify=notify,
        scan_request_dict=base_scan_request,
        display_name=display_name,
        pr_url=pr_identity.get("pr_url"),
    )
    result = upsert_pr_webhook_throttle_state(
        db,
        ctx,
        now=now,
        settings=parse_pr_webhook_throttle_settings(),
    )
    state = db.get(PRWebhookThrottleState, result.state_id)
    if state is None:
        raise RuntimeError("PR webhook throttle state unavailable")
    # Empty is authoritative here: provider evidence is incomplete, so B must
    # replace A's narrow paths with a repository-wide request.
    state.pending_changed_files_json = []
    state.pending_lane_policy_json = {
        "event_kind": event_kind,
        "scan_request_dict": dict(base_scan_request),
        "display_name": display_name,
        "pr_url": pr_identity.get("pr_url"),
    }
    state.pending_update_count = 1
    state.first_pending_at = now
    state.decision_status = "immediate"
    state.decision_reason = "incomplete_changed_files_repo_wide_bypass"
    state.next_eligible_at = None
    db.flush()
    return state


logger = logging.getLogger(__name__)
router = APIRouter(tags=["webhooks"])


@dataclass(frozen=True)
class _WebhookFileLimits:
    path_length: int
    file_count: int
    nesting: int
    traversal: int


@dataclass(frozen=True)
class _ProviderChangedFilesResult:
    files: list[str]
    complete: bool
    status: str


def _provider_changed_files_result(value) -> _ProviderChangedFilesResult:
    """Normalize provider fetch results, including older test/integration hooks."""
    if isinstance(value, _ProviderChangedFilesResult):
        return value
    if isinstance(value, list):
        return _ProviderChangedFilesResult(value, True, "complete")
    return _ProviderChangedFilesResult([], False, "unavailable")


def _webhook_file_limits() -> _WebhookFileLimits:
    return _WebhookFileLimits(
        path_length=_webhook_int_setting(
            "webhook_changed_file_max_path_length", 500
        ),
        file_count=_webhook_int_setting("webhook_changed_file_max_count", 200),
        nesting=_webhook_int_setting("webhook_changed_file_max_nesting", 20),
        traversal=_webhook_int_setting(
            "webhook_changed_file_max_traversal", 250
        ),
    )


def _scalar_text_or_empty(value, limits: _WebhookFileLimits) -> str:
    if value is None or isinstance(value, (dict, list, tuple, set)):
        return ""
    return str(value).strip()[: limits.path_length]


def _normalize_changed_file_path(value, limits: _WebhookFileLimits) -> str:
    text = _scalar_text_or_empty(value, limits)
    if not text:
        return ""
    if text.startswith(("/", "\\")):
        return ""
    normalized = posixpath.normpath(text.replace("\\", "/")).strip("/")
    if normalized in {"", "."} or normalized == ".." or normalized.startswith("../"):
        return ""
    if ":" in normalized:
        return ""
    return normalized[: limits.path_length]


def _normalize_repo_identifier(value: object) -> str:
    return str(value or "").strip().lower()


def _dict_or_empty(value) -> dict:
    return value if isinstance(value, dict) else {}


def _append_changed_file(
    files: list[str], path: str, limits: _WebhookFileLimits
) -> None:
    if path and len(files) < limits.file_count:
        files.append(path)


def _collect_changed_file_values(
    value,
    *,
    depth: int = 0,
    budget: dict[str, int] | None = None,
    limits: _WebhookFileLimits | None = None,
) -> list[str]:
    limits = limits or _webhook_file_limits()
    if budget is None:
        budget = {"remaining": limits.traversal}
    if depth > limits.nesting or budget["remaining"] <= 0:
        return []
    budget["remaining"] -= 1
    files: list[str] = []
    if isinstance(value, list):
        for item in value:
            if len(files) >= limits.file_count or budget["remaining"] <= 0:
                break
            files.extend(
                _collect_changed_file_values(
                    item,
                    depth=depth + 1,
                    budget=budget,
                    limits=limits,
                )
            )
    elif isinstance(value, dict):
        for key in ("filename", "path", "new_path", "old_path", "toString"):
            if budget["remaining"] <= 0:
                break
            text = _normalize_changed_file_path(value.get(key), limits)
            if text:
                _append_changed_file(files, text, limits)
        for key in ("added", "files", "modified", "removed"):
            if len(files) >= limits.file_count or budget["remaining"] <= 0:
                break
            files.extend(
                _collect_changed_file_values(
                    value.get(key),
                    depth=depth + 1,
                    budget=budget,
                    limits=limits,
                )
            )
    else:
        text = _normalize_changed_file_path(value, limits)
        if text:
            _append_changed_file(files, text, limits)
    return files[: limits.file_count]


def _extract_changed_files(body: dict) -> list[str]:
    body = _dict_or_empty(body)
    limits = _webhook_file_limits()
    traversal_budget = {"remaining": limits.traversal}
    files: list[str] = []
    for key in ("changed_files", "files", "changes"):
        files.extend(
            _collect_changed_file_values(
                body.get(key), budget=traversal_budget, limits=limits
            )
        )

    pull_request = _dict_or_empty(body.get("pull_request"))
    github_changed_files = pull_request.get("changed_files")
    if isinstance(github_changed_files, list):
        for item in github_changed_files:
            if (
                len(files) >= limits.file_count
                or traversal_budget["remaining"] <= 0
            ):
                break
            traversal_budget["remaining"] -= 1
            if isinstance(item, dict):
                files.extend(
                    _collect_changed_file_values(
                        item,
                        depth=1,
                        budget=traversal_budget,
                        limits=limits,
                    )
                )

    pull_request = _dict_or_empty(body.get("pullRequest"))
    properties = _dict_or_empty(pull_request.get("properties"))
    files.extend(
        _collect_changed_file_values(
            properties.get("changed_files"),
            budget=traversal_budget,
            limits=limits,
        )
    )

    object_attributes = _dict_or_empty(body.get("object_attributes"))
    files.extend(
        _collect_changed_file_values(
            object_attributes.get("changed_files"),
            budget=traversal_budget,
            limits=limits,
        )
    )

    return list(dict.fromkeys(path for path in files if path))[: limits.file_count]


def _extract_changed_files_for_policy(body: dict) -> list[str] | None:
    changed_files = _extract_changed_files(body)
    if changed_files:
        return changed_files
    return None


def _webhook_int_setting(key: str, default: int, *, minimum: int = 1) -> int:
    try:
        return max(minimum, int(get_setting(key, str(default))))
    except (TypeError, ValueError):
        return default


async def _fetch_provider_changed_files(
    *,
    provider: str,
    repo_owner: str,
    repo_slug: str,
    project_id: int | str | None,
    pr_id: str,
) -> _ProviderChangedFilesResult:
    """Fetch the changed-file list omitted by native PR webhook payloads.

    Every URL is anchored to an administrator-configured provider base URL;
    webhook-controlled values are encoded only as path segments. Redirects are
    disabled so a provider response cannot pivot the request to another host.
    """
    max_files = _webhook_int_setting("webhook_changed_file_max_count", 200)
    max_pages = _webhook_int_setting("webhook_changed_file_max_pages", 10)
    timeout = _webhook_int_setting("webhook_changed_file_fetch_timeout_seconds", 15)
    limits = _webhook_file_limits()
    files: list[str] = []
    truncated = False

    def add(raw) -> None:
        nonlocal truncated
        path = _normalize_changed_file_path(raw, limits)
        if not path or path in files:
            return
        if len(files) >= max_files:
            truncated = True
            return
        files.append(path)

    try:
        headers = {"Accept": "application/json", "User-Agent": "LianSec-webhook"}
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
        ) as client:
            if provider == "github":
                base = str(
                    get_setting("github_base_url", "https://api.github.com")
                    or "https://api.github.com"
                ).rstrip("/")
                token = str(get_setting("github_token", "") or "")
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                url = (
                    f"{base}/repos/{quote(repo_owner, safe='')}/"
                    f"{quote(repo_slug, safe='')}/pulls/{quote(pr_id, safe='')}/files"
                )
                page_size = min(max_files + 1, 100)
                for page in range(1, max_pages + 1):
                    response = await client.get(
                        url,
                        headers=headers,
                        params={"per_page": page_size, "page": page},
                    )
                    response.raise_for_status()
                    values = response.json()
                    if not isinstance(values, list):
                        return _ProviderChangedFilesResult(
                            files, False, "invalid_response"
                        )
                    for item in values:
                        if isinstance(item, dict):
                            add(item.get("filename"))
                    if truncated or len(values) < page_size:
                        break
                    if page == max_pages:
                        truncated = True

            elif provider == "gitlab":
                base = str(
                    get_setting("gitlab_base_url", "")
                    or getattr(config, "GITLAB_BASE_URL", "")
                ).rstrip("/")
                if not base:
                    return _ProviderChangedFilesResult([], False, "unavailable")
                token = str(
                    get_setting("gitlab_token", "")
                    or getattr(config, "GITLAB_TOKEN", "")
                    or ""
                )
                if token:
                    headers["PRIVATE-TOKEN"] = token
                project_ref = str(project_id or f"{repo_owner}/{repo_slug}")
                url = (
                    f"{base}/api/v4/projects/{quote(project_ref, safe='')}/"
                    f"merge_requests/{quote(pr_id, safe='')}/changes"
                )
                response = await client.get(url, headers=headers)
                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, dict):
                    return _ProviderChangedFilesResult(
                        files, False, "invalid_response"
                    )
                changes = payload.get("changes", [])
                if not isinstance(changes, list):
                    return _ProviderChangedFilesResult(
                        files, False, "invalid_response"
                    )
                if payload.get("overflow"):
                    truncated = True
                for item in changes:
                    if isinstance(item, dict):
                        add(item.get("new_path") or item.get("old_path"))

            elif provider == "bitbucket":
                base = str(
                    get_setting("bitbucket_base_url", "")
                    or getattr(config, "BITBUCKET_BASE_URL", "")
                ).rstrip("/")
                if not base:
                    return _ProviderChangedFilesResult([], False, "unavailable")
                token = str(
                    get_setting("bitbucket_token", "")
                    or getattr(config, "BITBUCKET_TOKEN", "")
                    or ""
                )
                username = str(
                    get_setting("bitbucket_username", "")
                    or getattr(config, "BITBUCKET_USERNAME", "")
                    or ""
                )
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                url = (
                    f"{base}/rest/api/1.0/projects/{quote(repo_owner, safe='')}/"
                    f"repos/{quote(repo_slug, safe='')}/pull-requests/"
                    f"{quote(pr_id, safe='')}/changes"
                )
                start = 0
                for _page in range(max_pages):
                    response = await client.get(
                        url,
                        headers=headers,
                        params={"limit": min(max_files, 1000), "start": start},
                        auth=(username, token) if username and token else None,
                    )
                    response.raise_for_status()
                    payload = response.json()
                    if not isinstance(payload, dict):
                        return _ProviderChangedFilesResult(
                            files, False, "invalid_response"
                        )
                    values = payload.get("values", [])
                    if not isinstance(values, list):
                        return _ProviderChangedFilesResult(
                            files, False, "invalid_response"
                        )
                    for item in values:
                        if not isinstance(item, dict):
                            continue
                        path_value = item.get("path")
                        if isinstance(path_value, dict):
                            path_value = path_value.get("toString") or path_value.get("name")
                        add(path_value)
                    is_last_page = bool(payload.get("isLastPage", True))
                    if truncated:
                        break
                    if is_last_page:
                        break
                    next_start = payload.get("nextPageStart")
                    if not isinstance(next_start, int) or next_start <= start:
                        truncated = True
                        break
                    start = next_start
                else:
                    truncated = True
    except (httpx.HTTPError, OSError, ValueError, TypeError) as exc:
        logger.warning(
            "Unable to fetch %s PR changed files for %s/%s#%s: %s",
            provider,
            repo_owner,
            repo_slug,
            pr_id,
            exc.__class__.__name__,
        )
        return _ProviderChangedFilesResult([], False, "fetch_error")

    return _ProviderChangedFilesResult(
        files,
        not truncated,
        "truncated" if truncated else "complete",
    )


def _find_bitbucket_project(db, project_key: str, repo_slug: str) -> Project | None:
    normalized_project = _normalize_repo_identifier(project_key)
    normalized_repo = _normalize_repo_identifier(repo_slug)
    if not normalized_project or not normalized_repo:
        return None
    return (
        db.query(Project)
        .filter(
            func.lower(Project.bitbucket_project) == normalized_project,
            func.lower(Project.bitbucket_repo) == normalized_repo,
            Project.is_active.is_(True),
        )
        .first()
    )


def _find_gitlab_project(
    db,
    gitlab_project_id: int | str | None,
    gitlab_path: str,
) -> Project | None:
    normalized_path = _normalize_repo_identifier(gitlab_path)
    filters = []
    if gitlab_project_id not in (None, ""):
        filters.append(Project.gitlab_project_id == gitlab_project_id)
    if normalized_path:
        filters.append(func.lower(Project.gitlab_path) == normalized_path)
    if not filters:
        return None
    return (
        db.query(Project)
        .filter(Project.is_active.is_(True))
        .filter(filters[0] if len(filters) == 1 else or_(*filters))
        .first()
    )


def _find_github_project(db, github_owner: str, github_repo: str) -> Project | None:
    normalized_owner = _normalize_repo_identifier(github_owner)
    normalized_repo = _normalize_repo_identifier(github_repo)
    if not normalized_owner or not normalized_repo:
        return None
    return (
        db.query(Project)
        .filter(Project.is_active.is_(True))
        .filter(func.lower(Project.github_owner) == normalized_owner)
        .filter(func.lower(Project.github_repo) == normalized_repo)
        .first()
    )


def _allow_unsigned_webhooks() -> bool:
    """Only allow unsigned webhooks when explicitly opted in for isolated local dev."""
    import os
    return os.getenv("WEBHOOK_ALLOW_UNSIGNED", "false").lower() == "true"


def _verify_bitbucket_signature(body: bytes, signature_header: str | None) -> bool:
    """Verify Bitbucket webhook HMAC-SHA256 signature (fails closed when secret unset)."""
    secret = get_setting(
        "bitbucket_webhook_secret",
        getattr(config, "BITBUCKET_WEBHOOK_SECRET", ""),
    )
    if not secret:
        if _allow_unsigned_webhooks():
            return True
        logger.warning("Bitbucket webhook rejected: bitbucket_webhook_secret is not configured")
        return False

    if not signature_header:
        logger.warning("Bitbucket webhook missing X-Hub-Signature header")
        return False

    # Bitbucket sends: sha256=<hex digest>
    prefix = "sha256="
    if not signature_header.startswith(prefix):
        logger.warning(f"Bitbucket webhook signature has unexpected format: {signature_header[:20]}")
        return False

    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    received = signature_header[len(prefix):]
    return hmac.compare_digest(expected, received)


def _verify_gitlab_token(token_header: str | None) -> bool:
    """Verify GitLab webhook secret token (fails closed when secret unset)."""
    secret = get_setting(
        "gitlab_webhook_secret",
        getattr(config, "GITLAB_WEBHOOK_SECRET", ""),
    )
    if not secret:
        if _allow_unsigned_webhooks():
            return True
        logger.warning("GitLab webhook rejected: gitlab_webhook_secret is not configured")
        return False

    if not token_header:
        logger.warning("GitLab webhook missing X-Gitlab-Token header")
        return False

    return hmac.compare_digest(secret, token_header)


def _verify_github_signature(body: bytes, signature_header: str | None) -> bool:
    """Verify GitHub webhook HMAC-SHA256 signature (fails closed when secret unset)."""
    from backend.core.config import get_setting
    secret = get_setting("github_webhook_secret", "")
    if not secret:
        if _allow_unsigned_webhooks():
            return True
        logger.warning("GitHub webhook rejected: github_webhook_secret is not configured")
        return False

    if not signature_header:
        logger.warning("GitHub webhook missing X-Hub-Signature-256 header")
        return False

    prefix = "sha256="
    if not signature_header.startswith(prefix):
        logger.warning(f"GitHub webhook signature unexpected format: {signature_header[:20]}")
        return False

    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    received = signature_header[len(prefix):]
    return hmac.compare_digest(expected, received)


@router.post("/webhook/bitbucket")
async def webhook_bitbucket(request: Request, background_tasks: BackgroundTasks):
    """Handle Bitbucket PR webhooks."""
    raw_body = await request.body()

    # HMAC signature verification
    signature = request.headers.get("X-Hub-Signature")
    if not _verify_bitbucket_signature(raw_body, signature):
        raise HTTPException(status_code=403, detail="Invalid webhook signature")

    body = json.loads(raw_body)
    event_key = body.get("eventKey", "")
    event_kind = _bitbucket_pr_event_kind(event_key)

    if event_kind is None:
        return {"status": "ignored", "event": event_key}

    pr = body.get("pullRequest", {})
    pr_id = str(pr.get("id", ""))
    from_ref = pr.get("fromRef", {})
    to_ref = pr.get("toRef", {})
    source_branch = from_ref.get("displayId", "")
    target_branch = to_ref.get("displayId", "")
    commit_sha = from_ref.get("latestCommit", "")

    repo = to_ref.get("repository", {})
    repo_slug = repo.get("slug", "")
    project_key = repo.get("project", {}).get("key", "")

    logger.info(f"Bitbucket webhook: {event_key} PR#{pr_id} {project_key}/{repo_slug} {source_branch} -> {target_branch}")

    db = SessionLocal()
    try:
        # Find project. Bitbucket Server may send user project keys as
        # "~WINSTON.XU" while operators configure "~winston.xu".
        project = _find_bitbucket_project(db, project_key, repo_slug)
        if not project:
            logger.info(f"No project configured for {project_key}/{repo_slug}")
            return {"status": "no_project"}

        # Branch policy filter
        from backend.services.branch_policy import match_branch_policy
        policy_check = db.query(ScanPolicy).filter_by(project_id=project.id).first()
        if policy_check and not match_branch_policy(target_branch, policy_check):
            logger.info(f"Branch {target_branch} filtered by policy for project {project.name}")
            return {"status": "skipped", "reason": "branch filtered"}

        # Dedup: skip if same PR + commit already pending/running
        existing = (
            db.query(ScanTask)
            .filter_by(project_id=project.id, pr_id=pr_id, commit_sha=commit_sha)
            .filter(ScanTask.status.in_(["pending", "running"]))
            .first()
        )
        if existing:
            logger.info(f"Duplicate scan skipped for PR#{pr_id} commit={commit_sha[:8]}")
            return {"status": "duplicate", "task_id": existing.id}

        policy = db.query(ScanPolicy).filter_by(project_id=project.id).first()
        pr_identity = normalize_bitbucket_pr_identity(body)
        changed_files = _extract_changed_files_for_policy(body)
        changed_files_complete = True
        changed_files_status = "payload"
        if changed_files is None:
            fetch_result = _provider_changed_files_result(
                await _fetch_provider_changed_files(
                    provider="bitbucket",
                    repo_owner=project_key,
                    repo_slug=repo_slug,
                    project_id=None,
                    pr_id=pr_id,
                )
            )
            changed_files_complete = fetch_result.complete
            changed_files_status = fetch_result.status
            changed_files = fetch_result.files if fetch_result.complete else []
        notify = {
            "bitbucket_pr": {
                "pr_id": pr_id,
                "project_key": project_key,
                "repo_slug": repo_slug,
            }
        }
        base_scan_request = _build_webhook_base_scan_request(
            project_name=project.name,
            policy=policy,
            changed_files=changed_files,
            changed_files_complete=changed_files_complete,
            changed_files_status=changed_files_status,
            pr_identity=pr_identity,
            notify=notify,
            branch=source_branch,
            base_branch=target_branch,
            commit_sha=commit_sha,
        )
        request_by_kind = _build_lane_scan_requests(base_scan_request)
        lane_decisions = _lane_decisions_from_requests(
            base_scan_request,
            request_by_kind,
        )
        if not request_by_kind:
            return {
                "status": "skipped",
                "reason": "no scan modules enabled",
                "lane_decisions": lane_decisions,
                "sca_auto_deferred": base_scan_request["sca_auto_deferred"],
                "container_iac_auto_deferred": base_scan_request[
                    "container_iac_auto_deferred"
                ],
                "scan_kind_markers": [],
            }
        display_name = f"#{pr_id} | {repo_slug} | {source_branch} | {commit_sha[:10]}"
        throttle_state = None
        if not changed_files_complete and event_key != "pr:opened":
            throttle_state = _prepare_incomplete_changed_files_bypass(
                db=db,
                provider="bitbucket",
                repo_key=repo_key_for_pr("bitbucket", project_key, repo_slug),
                event_kind=event_kind,
                project=project,
                source_branch=source_branch,
                target_branch=target_branch,
                commit_sha=commit_sha,
                pr_identity=pr_identity,
                notify=notify,
                base_scan_request=base_scan_request,
                display_name=display_name,
            )
            throttle_result = None
        else:
            throttle_result = _maybe_throttle_pr_update(
                db=db,
                provider="bitbucket",
                repo_key=repo_key_for_pr("bitbucket", project_key, repo_slug),
                event_kind=event_kind,
                project=project,
                source_branch=source_branch,
                target_branch=target_branch,
                commit_sha=commit_sha,
                changed_files=changed_files,
                pr_identity=pr_identity,
                notify=notify,
                base_scan_request=base_scan_request,
                display_name=display_name,
                background_tasks=background_tasks,
            )
        if throttle_result and throttle_result.get("status") in {
            "throttled",
            "duplicate",
        }:
            throttle_result.update(
                {
                    "lane_decisions": lane_decisions,
                    "scan_kind_markers": [],
                }
            )
            return throttle_result
        throttle_payload = (
            throttle_result.get("throttle") if throttle_result else None
        )
        if throttle_state is None and throttle_payload:
            throttle_state = db.get(
                PRWebhookThrottleState,
                throttle_payload.get("state_id"),
            )
        group, early_response = _persist_webhook_lane_group(
            db=db,
            project=project,
            base_scan_request=base_scan_request,
            request_by_kind=request_by_kind,
            provider="bitbucket",
            trigger_type="pr_webhook",
            triggered_by="bitbucket-webhook",
            display_name=display_name,
            branch=source_branch,
            base_branch=target_branch,
            commit_sha=commit_sha,
            pr_id=pr_id,
            pr_url=pr_identity.get("pr_url"),
            target_files=changed_files,
            throttle_state=throttle_state,
        )
        if early_response:
            return early_response
        task_ids = group.task_ids
        primary_kind = getattr(group, "primary_kind", next(iter(task_ids)))
        primary_task_id = task_ids[primary_kind]
        scan_kind_markers = group.scan_kind_markers
        project_name = project.name
    finally:
        db.close()

    _dispatch_webhook_lane_group(group, project_name, background_tasks)

    audit_logger.log(action="webhook.bitbucket", resource_type="scan", resource_id=str(primary_task_id), details={"pr_id": pr_id, "project": f"{project_key}/{repo_slug}", "branch": source_branch, "task_ids": task_ids}, request=request)

    response_payload = {
        "status": "scan_triggered",
        "task_id": primary_task_id,
        "task_ids": task_ids,
        "lane_decisions": lane_decisions,
        "sca_auto_deferred": base_scan_request["sca_auto_deferred"],
        "container_iac_auto_deferred": base_scan_request[
            "container_iac_auto_deferred"
        ],
        "scan_kind_markers": scan_kind_markers,
    }
    if throttle_payload:
        response_payload["throttle"] = throttle_payload
    if getattr(group, "sast_resolution", None) is not None:
        response_payload["sast_resolution"] = group.sast_resolution
    return response_payload


@router.post("/webhook/gitlab")
async def webhook_gitlab(request: Request, background_tasks: BackgroundTasks):
    """Handle GitLab Merge Request webhooks."""
    # Token verification
    gitlab_token = request.headers.get("X-Gitlab-Token")
    if not _verify_gitlab_token(gitlab_token):
        raise HTTPException(status_code=403, detail="Invalid webhook token")

    body = await request.json()
    event_type = body.get("object_kind", "")

    if event_type != "merge_request":
        return {"status": "ignored", "event": event_type}

    mr = body.get("object_attributes", {})
    action = mr.get("action", "")
    event_kind = _gitlab_mr_event_kind(action)

    # Only trigger on open/update (new commits pushed)
    if event_kind is None:
        return {"status": "ignored", "action": action}

    mr_iid = str(mr.get("iid", ""))
    source_branch = mr.get("source_branch", "")
    target_branch = mr.get("target_branch", "")
    last_commit = mr.get("last_commit", {})
    commit_sha = last_commit.get("id", "")

    project_info = body.get("project", {})
    gitlab_project_id = project_info.get("id")
    gitlab_path = project_info.get("path_with_namespace", "")

    logger.info(f"GitLab webhook: MR!{mr_iid} {gitlab_path} {source_branch} -> {target_branch} ({action})")

    db = SessionLocal()
    try:
        # Find project by gitlab_project_id or case-insensitive gitlab_path.
        project = _find_gitlab_project(db, gitlab_project_id, gitlab_path)
        if not project:
            logger.info(f"No project configured for GitLab {gitlab_path} (id={gitlab_project_id})")
            return {"status": "no_project"}

        # Branch policy filter
        from backend.services.branch_policy import match_branch_policy
        policy_check = db.query(ScanPolicy).filter_by(project_id=project.id).first()
        if policy_check and not match_branch_policy(target_branch, policy_check):
            logger.info(f"Branch {target_branch} filtered by policy for project {project.name}")
            return {"status": "skipped", "reason": "branch filtered"}

        # Dedup
        existing = (
            db.query(ScanTask)
            .filter_by(project_id=project.id, pr_id=mr_iid, commit_sha=commit_sha)
            .filter(ScanTask.status.in_(["pending", "running"]))
            .first()
        )
        if existing:
            logger.info(f"Duplicate scan skipped for MR!{mr_iid} commit={commit_sha[:8]}")
            return {"status": "duplicate", "task_id": existing.id}

        policy = db.query(ScanPolicy).filter_by(project_id=project.id).first()
        pr_identity = normalize_gitlab_pr_identity(body)
        changed_files = _extract_changed_files_for_policy(body)
        changed_files_complete = True
        changed_files_status = "payload"
        if changed_files is None:
            repo_parts = gitlab_path.rsplit("/", 1)
            fetch_owner = repo_parts[0] if len(repo_parts) == 2 else gitlab_path
            fetch_slug = repo_parts[1] if len(repo_parts) == 2 else ""
            fetch_result = _provider_changed_files_result(
                await _fetch_provider_changed_files(
                    provider="gitlab",
                    repo_owner=fetch_owner,
                    repo_slug=fetch_slug,
                    project_id=gitlab_project_id,
                    pr_id=mr_iid,
                )
            )
            changed_files_complete = fetch_result.complete
            changed_files_status = fetch_result.status
            changed_files = fetch_result.files if fetch_result.complete else []
        notify = {"gitlab_mr": {"project_id": gitlab_project_id, "mr_iid": mr_iid}}
        base_scan_request = _build_webhook_base_scan_request(
            project_name=project.name,
            policy=policy,
            changed_files=changed_files,
            changed_files_complete=changed_files_complete,
            changed_files_status=changed_files_status,
            pr_identity=pr_identity,
            notify=notify,
            branch=source_branch,
            base_branch=target_branch,
            commit_sha=commit_sha,
        )
        request_by_kind = _build_lane_scan_requests(base_scan_request)
        lane_decisions = _lane_decisions_from_requests(
            base_scan_request,
            request_by_kind,
        )
        if not request_by_kind:
            return {
                "status": "skipped",
                "reason": "no scan modules enabled",
                "lane_decisions": lane_decisions,
                "sca_auto_deferred": base_scan_request["sca_auto_deferred"],
                "container_iac_auto_deferred": base_scan_request[
                    "container_iac_auto_deferred"
                ],
                "scan_kind_markers": [],
            }
        display_name = f"!{mr_iid} | {gitlab_path} | {source_branch} | {commit_sha[:10]}"
        repo_parts = gitlab_path.rsplit("/", 1)
        repo_owner = repo_parts[0] if len(repo_parts) == 2 else gitlab_path
        repo_slug = repo_parts[1] if len(repo_parts) == 2 else ""
        throttle_state = None
        if not changed_files_complete and action not in {"open", "reopen"}:
            throttle_state = _prepare_incomplete_changed_files_bypass(
                db=db,
                provider="gitlab",
                repo_key=repo_key_for_pr("gitlab", repo_owner, repo_slug),
                event_kind=event_kind,
                project=project,
                source_branch=source_branch,
                target_branch=target_branch,
                commit_sha=commit_sha,
                pr_identity=pr_identity,
                notify=notify,
                base_scan_request=base_scan_request,
                display_name=display_name,
            )
            throttle_result = None
        else:
            throttle_result = _maybe_throttle_pr_update(
                db=db,
                provider="gitlab",
                repo_key=repo_key_for_pr("gitlab", repo_owner, repo_slug),
                event_kind=event_kind,
                project=project,
                source_branch=source_branch,
                target_branch=target_branch,
                commit_sha=commit_sha,
                changed_files=changed_files,
                pr_identity=pr_identity,
                notify=notify,
                base_scan_request=base_scan_request,
                display_name=display_name,
                background_tasks=background_tasks,
            )
        if throttle_result and throttle_result.get("status") in {
            "throttled",
            "duplicate",
        }:
            throttle_result.update(
                {
                    "lane_decisions": lane_decisions,
                    "scan_kind_markers": [],
                }
            )
            return throttle_result
        throttle_payload = (
            throttle_result.get("throttle") if throttle_result else None
        )
        if throttle_state is None and throttle_payload:
            throttle_state = db.get(
                PRWebhookThrottleState,
                throttle_payload.get("state_id"),
            )
        group, early_response = _persist_webhook_lane_group(
            db=db,
            project=project,
            base_scan_request=base_scan_request,
            request_by_kind=request_by_kind,
            provider="gitlab",
            trigger_type="pr_webhook",
            triggered_by="gitlab-webhook",
            display_name=display_name,
            branch=source_branch,
            base_branch=target_branch,
            commit_sha=commit_sha,
            pr_id=mr_iid,
            pr_url=pr_identity.get("pr_url"),
            target_files=changed_files,
            throttle_state=throttle_state,
        )
        if early_response:
            return early_response
        task_ids = group.task_ids
        primary_kind = getattr(group, "primary_kind", next(iter(task_ids)))
        primary_task_id = task_ids[primary_kind]
        scan_kind_markers = group.scan_kind_markers
        project_name = project.name
    finally:
        db.close()

    _dispatch_webhook_lane_group(group, project_name, background_tasks)

    audit_logger.log(action="webhook.gitlab", resource_type="scan", resource_id=str(primary_task_id), details={"mr_iid": mr_iid, "project": gitlab_path, "branch": source_branch, "task_ids": task_ids}, request=request)

    response_payload = {
        "status": "scan_triggered",
        "task_id": primary_task_id,
        "task_ids": task_ids,
        "lane_decisions": lane_decisions,
        "sca_auto_deferred": base_scan_request["sca_auto_deferred"],
        "container_iac_auto_deferred": base_scan_request[
            "container_iac_auto_deferred"
        ],
        "scan_kind_markers": scan_kind_markers,
    }
    if throttle_payload:
        response_payload["throttle"] = throttle_payload
    if getattr(group, "sast_resolution", None) is not None:
        response_payload["sast_resolution"] = group.sast_resolution
    return response_payload


@router.post("/webhook/github")
async def webhook_github(request: Request, background_tasks: BackgroundTasks):
    """Handle GitHub Pull Request webhooks."""
    raw_body = await request.body()

    # HMAC signature verification
    signature = request.headers.get("X-Hub-Signature-256")
    if not _verify_github_signature(raw_body, signature):
        raise HTTPException(status_code=403, detail="Invalid webhook signature")

    body = json.loads(raw_body)

    # Event filter: only pull_request events
    event_type = request.headers.get("X-GitHub-Event", "")
    if event_type != "pull_request":
        return {"status": "ignored", "event": event_type}

    action = body.get("action", "")
    event_kind = _github_pr_event_kind(action)
    if event_kind is None:
        return {"status": "ignored", "action": action}

    pr = body.get("pull_request", {})
    pr_number = str(pr.get("number", ""))
    source_branch = pr.get("head", {}).get("ref", "")
    target_branch = pr.get("base", {}).get("ref", "")
    commit_sha = pr.get("head", {}).get("sha", "")

    repo_info = body.get("repository", {})
    github_owner = repo_info.get("owner", {}).get("login", "")
    github_repo = repo_info.get("name", "")

    logger.info(f"GitHub webhook: PR#{pr_number} {github_owner}/{github_repo} {source_branch} -> {target_branch} ({action})")

    db = SessionLocal()
    try:
        # Find project regardless of GitHub owner/repo casing.
        project = _find_github_project(db, github_owner, github_repo)
        if not project:
            logger.info(f"No project configured for GitHub {github_owner}/{github_repo}")
            return {"status": "no_project"}

        # Branch policy filter
        from backend.services.branch_policy import match_branch_policy
        policy = db.query(ScanPolicy).filter_by(project_id=project.id).first()
        if policy and not match_branch_policy(target_branch, policy):
            logger.info(f"Branch {target_branch} filtered by policy for project {project.name}")
            return {"status": "skipped", "reason": "branch filtered"}

        # Dedup
        existing = (
            db.query(ScanTask)
            .filter_by(project_id=project.id, pr_id=pr_number, commit_sha=commit_sha)
            .filter(ScanTask.status.in_(["pending", "running"]))
            .first()
        )
        if existing:
            logger.info(f"Duplicate scan skipped for PR#{pr_number} commit={commit_sha[:8]}")
            return {"status": "duplicate", "task_id": existing.id}

        pr_identity = normalize_github_pr_identity(body)
        changed_files = _extract_changed_files_for_policy(body)
        changed_files_complete = True
        changed_files_status = "payload"
        if changed_files is None:
            fetch_result = _provider_changed_files_result(
                await _fetch_provider_changed_files(
                    provider="github",
                    repo_owner=github_owner,
                    repo_slug=github_repo,
                    project_id=None,
                    pr_id=pr_number,
                )
            )
            changed_files_complete = fetch_result.complete
            changed_files_status = fetch_result.status
            changed_files = fetch_result.files if fetch_result.complete else []
        notify = {
            "github_pr": {
                "owner": github_owner,
                "repo": github_repo,
                "pr_number": pr_number,
            }
        }
        base_scan_request = _build_webhook_base_scan_request(
            project_name=project.name,
            policy=policy,
            changed_files=changed_files,
            changed_files_complete=changed_files_complete,
            changed_files_status=changed_files_status,
            pr_identity=pr_identity,
            notify=notify,
            branch=source_branch,
            base_branch=target_branch,
            commit_sha=commit_sha,
        )
        request_by_kind = _build_lane_scan_requests(base_scan_request)
        lane_decisions = _lane_decisions_from_requests(
            base_scan_request,
            request_by_kind,
        )
        if not request_by_kind:
            return {
                "status": "skipped",
                "reason": "no scan modules enabled",
                "lane_decisions": lane_decisions,
                "sca_auto_deferred": base_scan_request["sca_auto_deferred"],
                "container_iac_auto_deferred": base_scan_request[
                    "container_iac_auto_deferred"
                ],
                "scan_kind_markers": [],
            }
        display_name = f"#{pr_number} | {github_repo} | {source_branch} | {commit_sha[:10]}"
        throttle_state = None
        if not changed_files_complete and action not in {"opened", "reopened"}:
            throttle_state = _prepare_incomplete_changed_files_bypass(
                db=db,
                provider="github",
                repo_key=repo_key_for_pr("github", github_owner, github_repo),
                event_kind=event_kind,
                project=project,
                source_branch=source_branch,
                target_branch=target_branch,
                commit_sha=commit_sha,
                pr_identity=pr_identity,
                notify=notify,
                base_scan_request=base_scan_request,
                display_name=display_name,
            )
            throttle_result = None
        else:
            throttle_result = _maybe_throttle_pr_update(
                db=db,
                provider="github",
                repo_key=repo_key_for_pr("github", github_owner, github_repo),
                event_kind=event_kind,
                project=project,
                source_branch=source_branch,
                target_branch=target_branch,
                commit_sha=commit_sha,
                changed_files=changed_files,
                pr_identity=pr_identity,
                notify=notify,
                base_scan_request=base_scan_request,
                display_name=display_name,
                background_tasks=background_tasks,
            )
        if throttle_result and throttle_result.get("status") in {
            "throttled",
            "duplicate",
        }:
            throttle_result.update(
                {
                    "lane_decisions": lane_decisions,
                    "scan_kind_markers": [],
                }
            )
            return throttle_result
        throttle_payload = (
            throttle_result.get("throttle") if throttle_result else None
        )
        if throttle_state is None and throttle_payload:
            throttle_state = db.get(
                PRWebhookThrottleState,
                throttle_payload.get("state_id"),
            )
        group, early_response = _persist_webhook_lane_group(
            db=db,
            project=project,
            base_scan_request=base_scan_request,
            request_by_kind=request_by_kind,
            provider="github",
            trigger_type="pr_webhook",
            triggered_by="github-webhook",
            display_name=display_name,
            branch=source_branch,
            base_branch=target_branch,
            commit_sha=commit_sha,
            pr_id=pr_number,
            pr_url=pr_identity.get("pr_url"),
            target_files=changed_files,
            throttle_state=throttle_state,
        )
        if early_response:
            return early_response
        task_ids = group.task_ids
        primary_kind = getattr(group, "primary_kind", next(iter(task_ids)))
        primary_task_id = task_ids[primary_kind]
        scan_kind_markers = group.scan_kind_markers
        project_name = project.name
    finally:
        db.close()

    _dispatch_webhook_lane_group(group, project_name, background_tasks)

    audit_logger.log(action="webhook.github", resource_type="scan", resource_id=str(primary_task_id), details={"pr_number": pr_number, "project": f"{github_owner}/{github_repo}", "branch": source_branch, "task_ids": task_ids}, request=request)

    response_payload = {
        "status": "scan_triggered",
        "task_id": primary_task_id,
        "task_ids": task_ids,
        "lane_decisions": lane_decisions,
        "sca_auto_deferred": base_scan_request["sca_auto_deferred"],
        "container_iac_auto_deferred": base_scan_request[
            "container_iac_auto_deferred"
        ],
        "scan_kind_markers": scan_kind_markers,
    }
    if throttle_payload:
        response_payload["throttle"] = throttle_payload
    if getattr(group, "sast_resolution", None) is not None:
        response_payload["sast_resolution"] = group.sast_resolution
    return response_payload


@router.post("/webhook/jenkins")
async def webhook_jenkins(request: Request, background_tasks: BackgroundTasks):
    """Handle Jenkins build completion callback (requires API key or JENKINS_API_KEY)."""
    from backend.core.auth import verify_api_key
    api_key = request.headers.get("X-API-Key", "")
    if not _allow_unsigned_webhooks():
        if not api_key or not verify_api_key(api_key):
            raise HTTPException(status_code=401, detail="Invalid or missing Jenkins API key")
    body = await request.json()
    logger.info(f"Jenkins webhook: {json.dumps(body)[:500]}")
    # Jenkins integration uses POST /api/scans directly with ci_context
    return {"status": "ok"}


@router.post("/webhook/lark")
async def webhook_lark(request: Request):
    """Handle Lark bot messages (validates LARK_VERIFICATION_TOKEN)."""
    body = await request.json()
    expected_token = get_setting("lark_verification_token", getattr(config, "LARK_VERIFICATION_TOKEN", ""))
    provided_token = body.get("token") or (body.get("header") or {}).get("token") or ""
    if not _allow_unsigned_webhooks():
        if not expected_token or not hmac.compare_digest(str(provided_token), str(expected_token)):
            raise HTTPException(status_code=403, detail="Invalid Lark verification token")

    # URL verification
    if body.get("type") == "url_verification":
        return {"challenge": body.get("challenge", "")}

    return {"code": 0}
