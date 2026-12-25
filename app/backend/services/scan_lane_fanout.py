"""Generic scan lane fanout helpers."""

from __future__ import annotations

import json
import posixpath
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy.orm import Session

from backend.db.models import Project, ScanTask


SCAN_LANES = ("sast", "sca", "container_iac")

CONTAINER_IAC_REQUEST_FIELDS = (
    "container_iac_target",
    "container_iac_disabled_tools",
    "container_iac_policy_mode",
    "container_iac_auto_deferred",
    "container_iac_skill_mode",
    "container_iac_skill_overrides",
    "container_iac_disabled_default_skills",
)
SCA_REQUEST_FIELDS = (
    "sca_policy_mode",
    "sca_auto_deferred",
    "sca_changed_manifest_files",
)
GIT_RUNTIME_REQUEST_FIELDS = ("git_clone_branch", "git_fetch_refs")


def normalize_container_iac_names(values):
    """Normalize and validate Container/IaC tool and skill identifiers."""
    if values is None:
        return None
    normalized = []
    for value in values:
        name = str(value or "").strip()
        if (
            not name
            or len(name) > 200
            or not re.fullmatch(r"[A-Za-z0-9_.@+-]+", name)
        ):
            raise ValueError("invalid Container/IaC tool or skill name")
        if name not in normalized:
            normalized.append(name)
    return normalized


def normalize_container_iac_target(value):
    """Normalize and validate one repository-relative Container/IaC target."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("container_iac_target must be an object")
    allowed = {"target_type", "kind", "path"}
    if set(value) - allowed:
        raise ValueError("container_iac_target contains unsupported fields")
    target_type = str(value.get("target_type") or value.get("kind") or "repo")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", target_type):
        raise ValueError("invalid container_iac_target type")
    path = value.get("path")
    if path is not None:
        text = str(path).strip().replace("\\", "/")
        normalized = posixpath.normpath(text).strip("/")
        if (
            not text
            or text.startswith("/")
            or normalized in {"", ".", ".."}
            or normalized.startswith("../")
            or ":" in normalized
        ):
            raise ValueError("invalid container_iac_target path")
        value = dict(value)
        value["path"] = normalized
    return value


def unified_scan_type_label(task: ScanTask) -> str:
    """Return the stable public lane label for a persisted unified task."""
    if task.scan_type == "container_iac":
        return "container_iac"
    if task.scan_mode == "sca_denoise":
        return "sca-denoise"
    if task.scan_mode in {"sbom", "sca"}:
        return task.scan_mode
    return "sast"


@dataclass
class LaneTaskGroup:
    group_id: str | None
    tasks_by_kind: dict[str, ScanTask]
    task_ids: dict[str, int]
    request_by_kind: dict[str, dict]
    primary_kind: str
    split_multi: bool
    scan_kind_markers: list[str]
    execution_by_kind: dict[str, "LaneExecution"]


@dataclass(frozen=True)
class LaneExecution:
    scan_mode: Literal["pr", "retest"]
    retest_vuln_ids: tuple[int, ...] | None = None
    scan_config: dict[str, object] | None = None


def _normalize_lane_execution(
    request_by_kind: Mapping[str, dict],
    lane_execution: Mapping[str, LaneExecution] | None,
) -> dict[str, LaneExecution]:
    """Validate and copy lane overrides before any task is persisted."""
    if lane_execution is None:
        return {}
    if not isinstance(lane_execution, Mapping):
        raise ValueError("lane_execution must be a mapping")

    unknown_lanes = set(lane_execution) - set(request_by_kind)
    if unknown_lanes:
        raise ValueError("lane_execution contains unknown or disabled lanes")

    normalized: dict[str, LaneExecution] = {}
    for kind, execution in lane_execution.items():
        if not isinstance(execution, LaneExecution):
            raise ValueError(f"lane_execution[{kind!r}] must be LaneExecution")
        if execution.scan_mode not in {"pr", "retest"}:
            raise ValueError(f"unsupported scan mode for {kind}: {execution.scan_mode}")
        if execution.scan_config is not None and not isinstance(
            execution.scan_config, dict
        ):
            raise ValueError(f"scan_config for {kind} must be a dict")
        if execution.scan_config is not None:
            if any(
                not isinstance(key, str) for key in execution.scan_config
            ):
                raise ValueError(f"scan_config keys for {kind} must be strings")
            try:
                json.dumps(execution.scan_config, ensure_ascii=False)
            except (TypeError, ValueError, OverflowError, RecursionError) as error:
                raise ValueError(
                    f"scan_config for {kind} must be JSON serializable"
                ) from error

        ids = execution.retest_vuln_ids
        if execution.scan_mode == "pr":
            if ids is not None:
                raise ValueError(f"PR execution for {kind} cannot include retest IDs")
        else:
            if kind != "sast":
                raise ValueError(f"retest execution is unsupported for {kind}")
            if not isinstance(ids, tuple):
                raise ValueError("SAST retest requires an explicit tuple of IDs")
            if any(
                isinstance(vuln_id, bool)
                or not isinstance(vuln_id, int)
                or vuln_id <= 0
                for vuln_id in ids
            ):
                raise ValueError("SAST retest IDs must be positive integers")
            if len(ids) != len(set(ids)):
                raise ValueError("SAST retest IDs must be unique")

        normalized[kind] = LaneExecution(
            scan_mode=execution.scan_mode,
            retest_vuln_ids=ids,
            scan_config=(
                dict(execution.scan_config)
                if execution.scan_config is not None
                else None
            ),
        )
    return normalized


def _build_lane_scan_requests(scan_request: dict) -> dict[str, dict]:
    """Build isolated per-lane scan request dictionaries."""
    requests: dict[str, dict] = {}

    if scan_request.get("enable_sast"):
        sast_request = dict(scan_request)
        skip_supplementary = (
            bool(scan_request.get("enable_container_iac"))
            or scan_request.get("container_iac_policy_mode") is not None
        )
        for field in CONTAINER_IAC_REQUEST_FIELDS:
            sast_request.pop(field, None)
        sast_request.update(
            {
                "enable_sast": True,
                "enable_sca": False,
                "enable_sca_denoise": False,
                "enable_container_iac": False,
                "enable_container_iac_ai": False,
                "scan_type": "sast",
            }
        )
        if skip_supplementary:
            sast_request["skip_supplementary"] = True
        requests["sast"] = sast_request

    if scan_request.get("enable_sca"):
        sca_request = dict(scan_request)
        for field in CONTAINER_IAC_REQUEST_FIELDS:
            sca_request.pop(field, None)
        sca_request.update(
            {
                "enable_sast": False,
                "enable_sca": True,
                "enable_container_iac": False,
                "enable_container_iac_ai": False,
                "scan_type": "sca",
                "tool_types": ["sca"],
                "skill_override": None,
            }
        )
        requests["sca"] = sca_request

    if scan_request.get("enable_container_iac"):
        container_iac_request = dict(scan_request)
        container_iac_request.update(
            {
                "enable_sast": False,
                "enable_sca": False,
                "enable_sca_denoise": False,
                "enable_container_iac": True,
                "scan_type": "container_iac",
                "tool_types": ["container_iac"],
                "skill_override": None,
            }
        )
        requests["container_iac"] = container_iac_request

    return requests


def _scan_type_for_flags(
    enable_sast: bool,
    enable_sca: bool,
    enable_container_iac: bool = False,
) -> str:
    enabled = [
        kind
        for kind, is_enabled in (
            ("sast", enable_sast),
            ("sca", enable_sca),
            ("container_iac", enable_container_iac),
        )
        if is_enabled
    ]
    if len(enabled) > 1:
        return "multi"
    return enabled[0] if enabled else "sast"


def _target_files_json(target_files: Any) -> str | None:
    if not target_files:
        return None
    if isinstance(target_files, str):
        return target_files
    return json.dumps(target_files, ensure_ascii=False)


def _ci_value(ci_context: Any, key: str):
    if ci_context is None:
        return None
    if isinstance(ci_context, dict):
        return ci_context.get(key)
    return getattr(ci_context, key, None)


def _lane_scan_config(
    kind: str,
    task_request: dict,
    *,
    split_multi: bool,
    group_id: str | None,
    created_by: int | None,
    trigger_type: str,
    target_files: Any = None,
) -> dict:
    labels = [f"scan-kind:{kind}"]
    if group_id:
        labels.append(f"scan-group:{group_id}")
    config = {
        "enable_sast": task_request.get("enable_sast", False),
        "enable_sca": task_request.get("enable_sca", False),
        "enable_sca_denoise": task_request.get(
            "enable_sca_denoise",
            kind == "sca",
        ),
        "enable_container_iac": task_request.get("enable_container_iac", False),
        "enable_container_iac_ai": task_request.get("enable_container_iac_ai", True),
        "skill_override": task_request.get("skill_override"),
        "tool_types": task_request.get("tool_types"),
        "split_from_multi": split_multi,
        "split_kind": kind,
        "scan_kind_marker": f"scan-kind:{kind}",
        "metadata_labels": labels,
        "trigger_type": trigger_type,
    }
    if created_by is not None:
        config["created_by"] = created_by
    if target_files is not None:
        config["target_files"] = target_files
    for field in CONTAINER_IAC_REQUEST_FIELDS:
        if task_request.get(field) is not None:
            config[field] = task_request.get(field)
    for field in SCA_REQUEST_FIELDS:
        if task_request.get(field) is not None:
            config[field] = task_request.get(field)
    for field in GIT_RUNTIME_REQUEST_FIELDS:
        if task_request.get(field) is not None:
            config[field] = task_request.get(field)
    for field in ("git_credential_profile_id", "git_credential_owner_user_id"):
        if task_request.get(field) is not None:
            config[field] = task_request.get(field)
    if task_request.get("pr_throttle") is not None:
        config["pr_throttle"] = dict(task_request["pr_throttle"])
    if task_request.get("pr_identity") is not None:
        config["pr_identity"] = task_request["pr_identity"]
    if task_request.get("notify") is not None:
        config["notify"] = dict(task_request["notify"])
    if task_request.get("skip_supplementary") is not None:
        config["skip_supplementary"] = bool(task_request.get("skip_supplementary"))
    return config


def create_lane_scan_tasks(
    *,
    db: Session,
    base_scan_request: dict,
    project: Project,
    trigger_type: str,
    triggered_by: str | None = None,
    display_name: str | None = None,
    scan_mode: str | None = None,
    branch: str | None = None,
    base_branch: str | None = None,
    commit_sha: str | None = None,
    base_commit_sha: str | None = None,
    pr_id: str | None = None,
    pr_url: str | None = None,
    pr_source: str | None = None,
    target_files=None,
    retest_vuln_ids: str | None = None,
    callback_url: str | None = None,
    ci_context=None,
    notify_primary_only: bool = False,
    created_by: int | None = None,
    lane_execution: Mapping[str, LaneExecution] | None = None,
) -> LaneTaskGroup:
    """Persist one pending ScanTask row per enabled lane."""
    request_by_kind = _build_lane_scan_requests(dict(base_scan_request))
    if not request_by_kind:
        raise ValueError("At least one scan lane must be enabled")
    execution_by_kind = _normalize_lane_execution(request_by_kind, lane_execution)

    split_multi = len(request_by_kind) > 1
    group_id = str(uuid.uuid4()) if split_multi else None
    tasks_by_kind: dict[str, ScanTask] = {}
    primary_kind = "sast" if "sast" in request_by_kind else next(iter(request_by_kind))
    scan_kind_markers = [f"scan-kind:{kind}" for kind in request_by_kind]

    if notify_primary_only and split_multi:
        for kind, task_request in request_by_kind.items():
            if kind != primary_kind:
                task_request.pop("notify", None)

    for kind, task_request in request_by_kind.items():
        task_request = dict(task_request)
        execution = execution_by_kind.get(kind)
        persisted_retest_ids = retest_vuln_ids
        if execution is not None:
            task_request["scan_mode"] = execution.scan_mode
            if execution.retest_vuln_ids is not None:
                ids = list(execution.retest_vuln_ids)
                task_request["vuln_ids"] = ids
                persisted_retest_ids = json.dumps(ids)
            else:
                task_request.pop("vuln_ids", None)
                persisted_retest_ids = None
            request_by_kind[kind] = task_request

        task_scan_mode = (
            execution.scan_mode
            if execution is not None
            else scan_mode or task_request.get("scan_mode", "full")
        )
        task_branch = branch if branch is not None else task_request.get("branch")
        task_base_branch = (
            base_branch if base_branch is not None else task_request.get("base_branch")
        )
        task_commit_sha = (
            commit_sha if commit_sha is not None else task_request.get("commit_sha")
        )
        task_base_commit_sha = (
            base_commit_sha
            if base_commit_sha is not None
            else task_request.get("base_commit_sha")
        )
        task_target_files = (
            target_files if target_files is not None else task_request.get("target_files")
        )
        task_ci_context = (
            ci_context if ci_context is not None else task_request.get("ci_context")
        )
        task_config = _lane_scan_config(
            kind,
            task_request,
            split_multi=split_multi,
            group_id=group_id,
            created_by=created_by,
            trigger_type=trigger_type,
            target_files=task_target_files,
        )
        if execution is not None and execution.scan_config is not None:
            task_config.update(execution.scan_config)

        task = ScanTask(
            project_id=project.id,
            status="pending",
            trigger_type=trigger_type,
            scan_type=task_request.get("scan_type")
            or _scan_type_for_flags(
                bool(task_request.get("enable_sast")),
                bool(task_request.get("enable_sca")),
                bool(task_request.get("enable_container_iac")),
            ),
            scan_mode=task_scan_mode,
            branch=task_branch,
            base_branch=task_base_branch,
            commit_sha=task_commit_sha,
            base_commit_sha=task_base_commit_sha,
            pr_id=pr_id if pr_id is not None else task_request.get("pr_id"),
            pr_url=pr_url if pr_url is not None else task_request.get("pr_url"),
            pr_source=pr_source if pr_source is not None else task_request.get("pr_source"),
            target_files=_target_files_json(task_target_files),
            scan_config=json.dumps(task_config, ensure_ascii=False),
            retest_vuln_ids=persisted_retest_ids,
            callback_url=callback_url
            if callback_url is not None
            else task_request.get("callback_url"),
            triggered_by=triggered_by,
            display_name=display_name,
            group_id=group_id,
        )
        if task_ci_context:
            task.ci_build_number = _ci_value(task_ci_context, "build_number")
            task.ci_job_name = _ci_value(task_ci_context, "job_name")
            task.ci_service_name = _ci_value(task_ci_context, "service_name")
            task.ci_repository_name = _ci_value(task_ci_context, "repository_name")

        db.add(task)
        db.flush()
        tasks_by_kind[kind] = task

    return LaneTaskGroup(
        group_id=group_id,
        tasks_by_kind=tasks_by_kind,
        task_ids={kind: task.id for kind, task in tasks_by_kind.items()},
        request_by_kind=request_by_kind,
        primary_kind=primary_kind,
        split_multi=split_multi,
        scan_kind_markers=scan_kind_markers,
        execution_by_kind=execution_by_kind,
    )
