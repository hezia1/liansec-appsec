from __future__ import annotations

import asyncio
import inspect
import json
import posixpath
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from backend.core.config import get_setting
from backend.core.redact import redact_text
from backend.services.container_iac.ai_risk import annotate_container_iac_findings
from backend.services.container_iac.denoise import (
    DENOISE_SKILL_NAME,
    denoise_container_iac_findings,
)
from backend.services.container_iac.discovery import discover_container_iac_targets
from backend.services.container_iac.models import (
    ContainerIacScanResult,
    SOURCE_CLASS,
)
from backend.services.trivy_db_service import TrivyDbDiagnosticError
from backend.tools.base import ToolPlugin


_RESERVED_TARGET_TYPES = {"image", "sbom"}
_RUNTIME_EVENT_STRING_LIMIT = 500
_RUNTIME_EVENT_LIST_LIMIT = 20
_RUNTIME_EVENT_MAP_LIMIT = _RUNTIME_EVENT_LIST_LIMIT
_RUNTIME_EVENT_FAILURE_FIELDS = {
    "error",
    "errors",
    "failure_reason",
    "reason",
    "schema_errors",
}


def run_container_iac_scan(
    workspace_dir: str,
    *,
    db=None,
    target: dict | None = None,
    target_paths: Iterable[str] | None = None,
    timeout: int | None = None,
    disabled_tools: Iterable[str] | None = None,
    plugins: Iterable[ToolPlugin] | None = None,
    enable_ai: bool = False,
    skill_policy: dict | None = None,
    container_iac_skill_mode: str | None = None,
    container_iac_skill_overrides: Iterable[str] | None = None,
    container_iac_disabled_default_skills: Iterable[str] | None = None,
    project_context: dict | None = None,
    ai_reviewer=None,
    runtime_event_recorder=None,
) -> ContainerIacScanResult:
    """Run the Container/IaC lane and return normalized findings plus summary."""
    target_type = _target_type(target)
    if target_type in _RESERVED_TARGET_TYPES:
        reason = f"unsupported_target:{target_type}"
        return ContainerIacScanResult(
            status="skipped",
            findings=[],
            summary={
                "container_iac": True,
                "status": "skipped",
                "unsupported_target": target_type,
                "target_count": 0,
                "tool_status": {},
                "partial_reasons": [reason],
            },
        )

    inventory = discover_container_iac_targets(workspace_dir)
    selected_targets = _select_targets(inventory.targets, target)
    requested_target_paths = _target_filter_paths(target)
    if not requested_target_paths and target_paths is not None:
        requested_target_paths = _normalize_requested_target_paths(target_paths)
        selected_targets = _filter_targets_to_requested_paths(
            selected_targets,
            requested_target_paths,
        )
        if requested_target_paths and not selected_targets:
            inventory.partial_reasons.append("requested_target_not_found")
    disabled = _normalize_disabled_tools(disabled_tools)
    hinted_tools = _hinted_tools(selected_targets)
    required_tools = [tool for tool in hinted_tools if tool not in disabled]
    tool_status: dict[str, dict[str, Any]] = {}
    partial_reasons = list(inventory.partial_reasons)

    summary = {
        "container_iac": True,
        "status": "running",
        "target_count": len(selected_targets),
        "targets": {
            target.kind: sorted(
                item.path for item in selected_targets if item.kind == target.kind
            )
            for target in selected_targets
        },
        "disabled_tools": sorted(disabled),
        "tool_status": tool_status,
        "partial_reasons": partial_reasons,
    }
    if target:
        summary["requested_target"] = target
    summary["requested_target_paths"] = requested_target_paths

    if not selected_targets:
        summary["status"] = "skipped"
        return ContainerIacScanResult(status="skipped", findings=[], summary=summary)

    plugin_map = _load_plugins(plugins)
    findings: list[dict] = []
    target_paths = [item.path for item in selected_targets]
    filter_paths = requested_target_paths
    scan_config = {
        "timeout": timeout,
        "target": target,
        "target_paths": target_paths,
        "targets": [
            {
                "kind": item.kind,
                "path": item.path,
                "tool_hints": list(item.tool_hints),
            }
            for item in selected_targets
        ],
    }

    for tool_name in hinted_tools:
        _record_runtime_event(
            runtime_event_recorder,
            "container_iac_tool_selected",
            _tool_event_payload(tool_name, scan_config, status="selected"),
        )

    for tool_name in hinted_tools:
        if tool_name in disabled:
            _mark_tool(
                tool_status,
                partial_reasons,
                tool_name,
                "disabled",
                "tool_disabled",
            )
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_tool_skipped",
                _tool_event_payload(
                    tool_name,
                    scan_config,
                    status="disabled",
                    failure_reason="tool_disabled",
                ),
            )

    for tool_name in required_tools:
        plugin = plugin_map.get(tool_name)
        if plugin is None:
            _mark_tool(
                tool_status,
                partial_reasons,
                tool_name,
                "unavailable",
                "tool_unavailable",
            )
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_tool_skipped",
                _tool_event_payload(
                    tool_name,
                    scan_config,
                    status="unavailable",
                    failure_reason="tool_unavailable",
                ),
            )
            continue
        try:
            available = plugin.is_available()
        except Exception as exc:
            error = _safe_failure_reason(str(exc))
            _mark_tool(
                tool_status,
                partial_reasons,
                tool_name,
                "failed",
                "tool_availability_failed",
                error=error,
            )
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_tool_failed",
                _tool_event_payload(
                    tool_name,
                    scan_config,
                    status="failed",
                    failure_reason="tool_availability_failed",
                    error=error,
                ),
            )
            continue
        if not available:
            _mark_tool(
                tool_status,
                partial_reasons,
                tool_name,
                "unavailable",
                "tool_unavailable",
            )
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_tool_skipped",
                _tool_event_payload(
                    tool_name,
                    scan_config,
                    status="unavailable",
                    failure_reason="tool_unavailable",
                ),
            )
            continue

        version = _plugin_version(plugin)
        _record_runtime_event(
            runtime_event_recorder,
            "container_iac_tool_started",
            _tool_event_payload(
                tool_name,
                scan_config,
                status="running",
                version=version,
            ),
        )
        started_at = time.monotonic()
        try:
            tool_findings = _run_coroutine_sync(
                plugin.scan(workspace_dir, scan_config)
            )
        except TrivyDbDiagnosticError as exc:
            diagnostic_code = _safe_failure_reason(
                exc.diagnostic_code or "TRIVY_DB_UNAVAILABLE"
            )
            failure_reason = diagnostic_code.lower()
            error = _safe_failure_reason(str(exc))
            trivy_db_status = _safe_trivy_db_status(exc.status)
            _mark_tool(
                tool_status,
                partial_reasons,
                tool_name,
                "failed",
                failure_reason,
                error=error,
            )
            tool_status[tool_name]["diagnostic_code"] = diagnostic_code
            if trivy_db_status:
                tool_status[tool_name]["trivy_db_status"] = trivy_db_status
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_tool_failed",
                _tool_event_payload(
                    tool_name,
                    scan_config,
                    status="failed",
                    failure_reason=failure_reason,
                    diagnostic_code=diagnostic_code,
                    error=error,
                    trivy_db_status=trivy_db_status,
                    duration_ms=_duration_ms(started_at),
                    version=version,
                ),
            )
            continue
        except Exception as exc:
            error = _safe_failure_reason(str(exc))
            _mark_tool(
                tool_status,
                partial_reasons,
                tool_name,
                "failed",
                "tool_failed",
                error=error,
            )
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_tool_failed",
                _tool_event_payload(
                    tool_name,
                    scan_config,
                    status="failed",
                    failure_reason="tool_failed",
                    error=error,
                    duration_ms=_duration_ms(started_at),
                    version=version,
                ),
            )
            continue

        normalized = [
            _normalize_finding(finding, tool_name)
            for finding in (tool_findings or [])
            if isinstance(finding, dict)
        ]
        normalized = _filter_findings_to_targets(normalized, workspace_dir, filter_paths)
        findings.extend(normalized)
        duration_ms = _duration_ms(started_at)
        tool_status[tool_name] = {
            "status": "completed",
            "findings": len(normalized),
            "finding_count": len(normalized),
            "duration_ms": duration_ms,
        }
        if version:
            tool_status[tool_name]["version"] = version
        _record_runtime_event(
            runtime_event_recorder,
            "container_iac_tool_completed",
            _tool_event_payload(
                tool_name,
                scan_config,
                status="completed",
                finding_count=len(normalized),
                duration_ms=duration_ms,
                version=version,
            ),
        )

    findings = annotate_container_iac_findings(
        findings,
        enable_ai=bool(enable_ai),
        context={"targets_by_kind": _targets_by_kind(selected_targets)},
    )
    summary["ai_review"] = _base_ai_review_summary()
    if enable_ai and findings:
        _record_runtime_event(
            runtime_event_recorder,
            "container_iac_ai_denoise_started",
            _ai_denoise_event_payload(
                scan_config,
                status="running",
                input_finding_count=len(findings),
            ),
        )
        denoise_started_at = time.monotonic()
        try:
            denoise_result = denoise_container_iac_findings(
                findings=findings,
                targets=scan_config["targets"],
                project_context=project_context or {},
                runtime_event_recorder=runtime_event_recorder,
            )
        except Exception as exc:
            reason = f"ai_denoise_failed:{_safe_failure_reason(str(exc))}"
            partial_reasons.append(reason)
            summary["ai_review"] = _merge_ai_review_summary(
                summary["ai_review"],
                {
                    "status": "failed",
                    "failure_reason": reason,
                    "confirmed": 0,
                    "suppressed": 0,
                    "needs_review": 0,
                    "recommended_block": False,
                },
                namespace="denoise",
            )
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_ai_denoise_failed",
                _ai_denoise_event_payload(
                    scan_config,
                    status="failed",
                    input_finding_count=len(findings),
                    duration_ms=_duration_ms(denoise_started_at),
                    ai_review=summary["ai_review"].get("denoise"),
                    failure_reason=reason,
                ),
            )
        else:
            findings = denoise_result.findings
            summary["ai_review"] = _merge_ai_review_summary(
                summary["ai_review"],
                denoise_result.ai_review,
                namespace="denoise",
            )
            denoise_partial_reasons = list(denoise_result.partial_reasons or [])
            partial_reasons.extend(denoise_partial_reasons)
            denoise_status = str(
                denoise_result.ai_review.get("status") or "completed"
            )
            event_name = (
                "container_iac_ai_denoise_completed"
                if denoise_status == "completed"
                else "container_iac_ai_denoise_failed"
            )
            _record_runtime_event(
                runtime_event_recorder,
                event_name,
                _ai_denoise_event_payload(
                    scan_config,
                    status=denoise_status,
                    input_finding_count=len(findings),
                    duration_ms=_duration_ms(denoise_started_at),
                    reviewed_findings=denoise_result.ai_review.get(
                        "reviewed_findings"
                    ),
                    ai_review=denoise_result.ai_review,
                    failure_reason=denoise_result.ai_review.get("failure_reason"),
                ),
            )
    selected_skills = []
    if enable_ai and isinstance(skill_policy, dict):
        selected_skills = list(skill_policy.get("selected_skills") or [])
    elif enable_ai and db is not None:
        from backend.services.container_iac.skill_selection import (
            select_container_iac_skills,
        )

        skill_selection = select_container_iac_skills(
            db,
            detected_domains=_detected_domains(selected_targets),
            mode=container_iac_skill_mode,
            overrides=_normalize_skill_name_list(container_iac_skill_overrides),
            disabled_default_skills=_normalize_skill_name_list(
                container_iac_disabled_default_skills
            ),
        )
        selected_skills = skill_selection.selected_skills
        partial_reasons.extend(skill_selection.partial_reasons)
    summary["selected_skills"] = selected_skills
    summary["skill_status"] = {}

    review_skills = selected_skills
    skipped_skill_status: dict[str, dict] = {}
    if enable_ai and selected_skills:
        review_skills, skipped_skill_status = _filter_denoise_skill_from_review(
            selected_skills
        )
        summary["skill_status"] = skipped_skill_status

    if enable_ai and review_skills:
        from backend.services.container_iac.skill_review import (
            ContainerIacReviewResult,
            run_container_iac_skill_review,
        )

        reviewer = ai_reviewer or run_container_iac_skill_review
        review_kwargs = {
            "findings": findings,
            "selected_skills": review_skills,
            "targets": _review_targets_with_source_excerpts(
                workspace_dir,
                selected_targets,
            ),
            "project_context": project_context or {},
            "runtime_event_recorder": runtime_event_recorder,
        }
        try:
            review_result = _call_skill_reviewer(reviewer, review_kwargs)
        except Exception as exc:
            review_result = ContainerIacReviewResult(
                findings=findings,
                semantic_findings=[],
                selected_skills=review_skills,
                skill_status=_fallback_skill_status(review_skills, str(exc)),
                ai_review=_fallback_skill_review_ai_review(str(exc)),
                partial_reasons=[
                    f"ai_review_call_failed:{_selected_skill_name(skill)}"
                    for skill in review_skills
                ],
            )

        findings = _merge_ai_review_findings(findings, review_result)
        summary["selected_skills"] = _merge_selected_skill_summaries(
            selected_skills,
            review_result.selected_skills,
        )
        summary["skill_status"] = {
            **skipped_skill_status,
            **review_result.skill_status,
        }
        summary["ai_review"] = _merge_ai_review_summary(
            summary["ai_review"],
            review_result.ai_review,
            namespace="skill_review",
        )
        review_partial_reasons = list(review_result.partial_reasons or [])
        partial_reasons.extend(review_partial_reasons)
        _record_ai_review_partial_events(
            runtime_event_recorder,
            review_partial_reasons,
            summary["selected_skills"],
            summary["skill_status"],
        )

    findings = _filter_findings_to_targets(
        findings,
        workspace_dir,
        filter_paths,
    )
    summary["status"] = "completed"
    summary["finding_count"] = len(findings)
    priority_counts = _priority_counts(findings)
    if priority_counts:
        summary["priority_counts"] = priority_counts
        summary["container_iac_priority_counts"] = priority_counts
    return ContainerIacScanResult(
        status="completed",
        findings=findings,
        summary=summary,
    )


def _target_type(target: dict | None) -> str:
    if not isinstance(target, dict):
        return "repo"
    return str(target.get("target_type") or target.get("kind") or "repo").lower()


def _select_targets(targets, target: dict | None):
    if not isinstance(target, dict):
        return list(targets)
    target_path = target.get("path")
    if not target_path:
        return list(targets)
    target_path = str(target_path).strip().strip("/")
    if not target_path or target_path == ".":
        return list(targets)
    return [
        item
        for item in targets
        if item.path == target_path
        or item.path.startswith(f"{target_path}/")
        or target_path.startswith(f"{item.path}/")
    ]


def _detected_domains(selected_targets) -> list[str]:
    return sorted(
        {
            str(item.kind).strip().lower()
            for item in selected_targets
            if getattr(item, "kind", None)
        }
    )


def _normalize_skill_name_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        if stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
            except (TypeError, ValueError):
                return [stripped]
            if isinstance(parsed, list):
                return [item for item in parsed if isinstance(item, str)]
        return [stripped]
    return [item for item in value if isinstance(item, str)]


def _filter_denoise_skill_from_review(
    selected_skills: list[dict],
) -> tuple[list[dict], dict[str, dict]]:
    review_skills = [
        skill
        for skill in selected_skills
        if _selected_skill_name(skill) != DENOISE_SKILL_NAME
    ]
    skipped_status = {}
    if len(review_skills) == len(selected_skills):
        return review_skills, skipped_status
    skipped_status[DENOISE_SKILL_NAME] = {
        "status": "skipped",
        "skip_reason": "dedicated_denoise_already_applied",
    }
    return review_skills, skipped_status


def _review_targets_with_source_excerpts(
    workspace_dir: str,
    selected_targets,
) -> list[dict]:
    root = Path(workspace_dir).resolve()
    max_files = max(
        1,
        int(get_setting("container_iac_ai_source_excerpt_max_files", "12")),
    )
    max_bytes = max(
        256,
        int(get_setting("container_iac_ai_source_excerpt_max_bytes", "16000")),
    )
    review_targets: list[dict] = []
    for target in list(selected_targets or [])[:max_files]:
        item = {
            "kind": str(getattr(target, "kind", "") or ""),
            "path": str(getattr(target, "path", "") or ""),
            "tool_hints": list(getattr(target, "tool_hints", ()) or ()),
        }
        excerpt = _read_target_excerpt(root, item["path"], max_bytes)
        if excerpt is not None:
            item.update(excerpt)
        review_targets.append(item)
    return review_targets


def _read_target_excerpt(root: Path, rel_path: str, max_bytes: int) -> dict | None:
    if not rel_path:
        return None
    try:
        target_path = (root / rel_path).resolve()
        target_path.relative_to(root)
    except (OSError, ValueError):
        return {"excerpt_error": "target_path_outside_workspace"}
    if not target_path.is_file():
        return {"excerpt_error": "target_file_missing"}
    try:
        with target_path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        return {"excerpt_error": _safe_failure_reason(str(exc))}
    truncated = len(data) > max_bytes
    if truncated:
        data = data[:max_bytes]
    text = data.decode("utf-8", errors="replace")
    return {
        "source_excerpt": text,
        "source_excerpt_truncated": truncated,
        "source_excerpt_bytes": len(data),
    }


def _call_skill_reviewer(reviewer, review_kwargs: dict):
    support = _reviewer_runtime_recorder_support(reviewer)
    if support is True:
        return reviewer(**review_kwargs)
    if support is False:
        legacy_kwargs = dict(review_kwargs)
        legacy_kwargs.pop("runtime_event_recorder", None)
        return reviewer(**legacy_kwargs)

    try:
        return reviewer(**review_kwargs)
    except TypeError as exc:
        if _type_error_is_unexpected_runtime_recorder(exc):
            legacy_kwargs = dict(review_kwargs)
            legacy_kwargs.pop("runtime_event_recorder", None)
            return reviewer(**legacy_kwargs)
        raise


def _reviewer_runtime_recorder_support(reviewer) -> bool | None:
    try:
        signature = inspect.signature(reviewer)
    except (TypeError, ValueError):
        return None
    for parameter in signature.parameters.values():
        if parameter.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if parameter.name == "runtime_event_recorder":
            return True
    return False


def _type_error_is_unexpected_runtime_recorder(exc: TypeError) -> bool:
    message = str(exc)
    return (
        "unexpected keyword argument 'runtime_event_recorder'" in message
        or 'unexpected keyword argument "runtime_event_recorder"' in message
    )


def _merge_selected_skill_summaries(
    selected_skills: list[dict],
    reviewed_skills: list[dict],
) -> list[dict]:
    reviewed_by_name = {
        _selected_skill_name(skill): skill
        for skill in reviewed_skills
        if _selected_skill_name(skill)
    }
    merged = []
    for skill in selected_skills:
        name = _selected_skill_name(skill)
        if name in reviewed_by_name:
            merged.append(reviewed_by_name[name])
        else:
            merged.append(skill)
    return merged


def _has_target_path(target: dict | None) -> bool:
    return bool(_target_filter_paths(target))


def _target_filter_paths(target: dict | None) -> list[str]:
    if not isinstance(target, dict):
        return []
    target_path = _normalize_requested_target_path(target.get("path"))
    return [target_path] if target_path else []


def _normalize_requested_target_path(value) -> str | None:
    if value is None or isinstance(value, (dict, list, tuple, set)):
        return None
    text = str(value).strip().replace("\\", "/")
    if not text or text.startswith("/"):
        return None
    normalized = posixpath.normpath(text).strip("/")
    if normalized in {"", ".", ".."} or normalized.startswith("../"):
        return None
    if ":" in normalized:
        return None
    return normalized


def _normalize_requested_target_paths(values: Iterable[str] | str) -> list[str]:
    if isinstance(values, str):
        iterable = [values]
    elif isinstance(values, Iterable) and not isinstance(values, (dict, bytes)):
        iterable = values
    else:
        return []
    normalized: list[str] = []
    for value in iterable:
        path = _normalize_requested_target_path(value)
        if path and path not in normalized:
            normalized.append(path)
    return normalized


def _path_matches_requested(path: str, requested_paths: Iterable[str]) -> bool:
    normalized = _normalize_requested_target_path(path)
    if not normalized:
        return False
    return any(
        normalized == requested
        or normalized.startswith(f"{requested}/")
        or requested.startswith(f"{normalized}/")
        for requested in requested_paths
    )


def _filter_targets_to_requested_paths(targets, requested_paths: list[str]):
    if not requested_paths:
        return list(targets)
    return [
        target
        for target in targets
        if _path_matches_requested(target.path, requested_paths)
    ]


def _normalize_disabled_tools(disabled_tools: Iterable[str] | None) -> set[str]:
    disabled: set[str] = set()
    for item in disabled_tools or []:
        name = str(item or "").strip().lower()
        if name:
            disabled.add(name)
    return disabled


def _filter_findings_to_targets(
    findings: list[dict],
    workspace_dir: str,
    target_paths: list[str],
) -> list[dict]:
    if not target_paths:
        return findings
    targets = {_normalize_rel_path(path, workspace_dir) for path in target_paths}
    filtered = []
    for finding in findings:
        finding_path = _normalize_rel_path(finding.get("file_path"), workspace_dir)
        if any(
            finding_path == target_path or finding_path.startswith(f"{target_path}/")
            for target_path in targets
        ):
            filtered.append(finding)
    return filtered


def _normalize_rel_path(path: str | None, workspace_dir: str) -> str:
    value = str(path or "").strip().replace("\\", "/")
    if not value:
        return ""
    workspace = posixpath.normpath(
        str(workspace_dir or "").strip().replace("\\", "/")
    ).rstrip("/")
    if value.startswith("/"):
        normalized_absolute = posixpath.normpath(value)
        if not workspace or not normalized_absolute.startswith(f"{workspace}/"):
            return ""
        value = normalized_absolute[len(workspace) + 1:]
    return _normalize_requested_target_path(value) or ""


def _hinted_tools(targets) -> list[str]:
    hinted: list[str] = []
    seen: set[str] = set()
    for target in targets:
        for tool in target.tool_hints:
            tool_name = str(tool or "").strip().lower()
            if (
                tool_name
                and tool_name != "ai"
                and tool_name not in seen
            ):
                hinted.append(tool_name)
                seen.add(tool_name)
    return hinted


def _targets_by_kind(targets) -> dict[str, list[str]]:
    by_kind: dict[str, list[str]] = {}
    for target in targets:
        by_kind.setdefault(target.kind, []).append(target.path)
    return {kind: sorted(paths) for kind, paths in by_kind.items()}


def _load_plugins(plugins: Iterable[ToolPlugin] | None) -> dict[str, ToolPlugin]:
    if plugins is None:
        from backend.tools import register_default_plugins, tool_registry

        register_default_plugins()
        plugins = tool_registry.get_by_type(SOURCE_CLASS)
    return {plugin.name: plugin for plugin in plugins}


def _record_runtime_event(runtime_event_recorder, event_name: str, payload: dict) -> None:
    if runtime_event_recorder is None:
        return
    try:
        runtime_event_recorder(event_name, payload)
    except Exception:
        return


def _tool_event_payload(
    tool_name: str,
    scan_config: dict,
    *,
    status: str | None = None,
    failure_reason: str | None = None,
    diagnostic_code: str | None = None,
    error: str | None = None,
    trivy_db_status: dict | None = None,
    finding_count: int | None = None,
    duration_ms: int | None = None,
    version: str | None = None,
) -> dict:
    payload = {
        "tool": tool_name,
        "target_paths": list(scan_config.get("target_paths") or []),
        "target_count": len(scan_config.get("target_paths") or []),
        "targets": list(scan_config.get("targets") or []),
    }
    if status:
        payload["status"] = status
    if failure_reason:
        payload["failure_reason"] = _safe_failure_reason(failure_reason)
    if diagnostic_code:
        payload["diagnostic_code"] = _safe_failure_reason(diagnostic_code)
    if error:
        payload["error"] = _safe_failure_reason(error)
    if trivy_db_status:
        payload["trivy_db_status"] = _safe_trivy_db_status(trivy_db_status)
    if finding_count is not None:
        payload["finding_count"] = finding_count
    if duration_ms is not None:
        payload["duration_ms"] = duration_ms
    if version:
        payload["version"] = version
    return payload


def _ai_denoise_event_payload(
    scan_config: dict,
    *,
    status: str,
    input_finding_count: int,
    duration_ms: int | None = None,
    reviewed_findings: int | None = None,
    ai_review: dict | None = None,
    failure_reason: str | None = None,
) -> dict:
    review = ai_review or {}
    payload = {
        "status": status,
        "finding_count": input_finding_count,
        "input_finding_count": input_finding_count,
        "confirmed_count": int(review.get("confirmed") or 0),
        "suppressed_count": int(review.get("suppressed") or 0),
        "needs_review_count": int(review.get("needs_review") or 0),
        "target_paths": list(scan_config.get("target_paths") or []),
        "target_count": len(scan_config.get("target_paths") or []),
        "targets": list(scan_config.get("targets") or []),
    }
    if review.get("confidence_threshold") is not None:
        payload["confidence_threshold"] = review.get("confidence_threshold")
    if review.get("source"):
        payload["parse_source"] = review.get("source")
    if review.get("skill_name"):
        payload["skill_name"] = review.get("skill_name")
    if review.get("model"):
        payload["model"] = review.get("model")
    if duration_ms is not None:
        payload["duration_ms"] = duration_ms
    if reviewed_findings is not None:
        payload["reviewed_findings"] = reviewed_findings
    if failure_reason:
        payload["failure_reason"] = _safe_failure_reason(failure_reason)
    return payload


def _base_ai_review_summary() -> dict:
    return {
        "confirmed": 0,
        "suppressed": 0,
        "needs_review": 0,
        "recommended_block": False,
    }


def _merge_ai_review_summary(
    current: dict | None,
    update: dict | None,
    *,
    namespace: str,
) -> dict:
    merged = dict(current or _base_ai_review_summary())
    incoming = dict(update or {})
    merged[namespace] = incoming
    for key in ("confirmed", "suppressed", "needs_review"):
        if key in incoming:
            try:
                merged[key] = int(merged.get(key, 0) or 0) + int(incoming[key] or 0)
            except (TypeError, ValueError):
                merged[key] = merged.get(key, 0) or 0
    if incoming.get("recommended_block") is True:
        merged["recommended_block"] = True
    else:
        merged.setdefault("recommended_block", False)
    semantic_summary = incoming.get("semantic_summary")
    if not isinstance(semantic_summary, dict):
        semantic_count = _semantic_count(incoming.get("semantic_findings"))
        if semantic_count is not None:
            semantic_summary = {
                "status": "completed",
                "semantic_finding_count": semantic_count,
                "semantic_findings": semantic_count,
            }
    if isinstance(semantic_summary, dict):
        semantic_count = semantic_summary.get(
            "semantic_finding_count",
            semantic_summary.get("semantic_findings"),
        )
        if semantic_count is not None:
            incoming.setdefault("semantic_finding_count", semantic_count)
            incoming.setdefault(
                "status",
                semantic_summary.get("status") or "completed",
            )
        current_semantic = merged.get("semantic_summary")
        if isinstance(current_semantic, dict):
            merged["semantic_summary"] = {
                **current_semantic,
                **semantic_summary,
            }
        else:
            merged["semantic_summary"] = dict(semantic_summary)
    return merged


def _semantic_count(value: Any) -> int | None:
    if isinstance(value, list):
        return len(value)
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _plugin_version(plugin: ToolPlugin) -> str | None:
    get_version = getattr(plugin, "get_version", None)
    if not callable(get_version):
        return None
    try:
        version = get_version()
    except Exception:
        return None
    value = str(version or "").strip()
    return value or None


def _duration_ms(started_at: float) -> int:
    return max(0, int((time.monotonic() - started_at) * 1000))


def _mark_tool(
    tool_status: dict[str, dict[str, Any]],
    partial_reasons: list[str],
    tool_name: str,
    status: str,
    reason: str,
    *,
    error: str | None = None,
    partial_reason: str | None = None,
) -> None:
    item = {"status": status, "failure_reason": reason}
    if error:
        item["error"] = _safe_failure_reason(error)
    tool_status[tool_name] = item
    partial_reasons.append(f"{partial_reason or reason}:{tool_name}")


def _safe_trivy_db_status(status: dict | None) -> dict:
    if not isinstance(status, dict):
        return {}
    safe: dict[str, Any] = {}
    for key in (
        "cache_dir",
        "db_present",
        "stale",
        "last_updated_at",
        "age_hours",
        "available",
    ):
        if key not in status:
            continue
        value = status.get(key)
        if isinstance(value, (bool, int, float)) or value is None:
            safe[key] = value
        else:
            safe[key] = _safe_failure_reason(str(value))
    return safe


def _record_ai_review_partial_events(
    runtime_event_recorder,
    partial_reasons: list[str],
    selected_skills: list[dict],
    skill_status: dict[str, dict],
) -> None:
    if runtime_event_recorder is None:
        return
    for reason in partial_reasons:
        event_name = (
            "container_iac_ai_review_repair_failed"
            if "repair" in reason
            else "container_iac_ai_review_fallback"
        )
        payload = _safe_runtime_event_payload(
            {
                "reason": _safe_failure_reason(reason),
                "selected_skills": selected_skills,
                "skill_status": skill_status,
            }
        )
        try:
            runtime_event_recorder(event_name, payload)
        except Exception:
            continue


def _safe_runtime_event_payload(payload: dict) -> dict:
    bounded = _bound_runtime_event_value(payload or {})
    return json.loads(json.dumps(bounded, sort_keys=True, default=str))


def _bound_runtime_event_value(
    value: Any,
    *,
    field_name: str | None = None,
) -> Any:
    if isinstance(value, dict):
        items = sorted(
            (
                (
                    str(key)[:_RUNTIME_EVENT_STRING_LIMIT],
                    str(key),
                    item,
                )
                for key, item in value.items()
            ),
            key=lambda item: (item[0], item[1]),
        )
        if len(items) > _RUNTIME_EVENT_MAP_LIMIT:
            selected_items = items[: max(0, _RUNTIME_EVENT_MAP_LIMIT - 1)]
        else:
            selected_items = items
        bounded = {}
        for bounded_key, item_field_name, item in selected_items:
            unique_key = bounded_key
            suffix_index = 2
            while unique_key in bounded:
                suffix = f"~{suffix_index}"
                prefix_limit = _RUNTIME_EVENT_STRING_LIMIT - len(suffix)
                unique_key = f"{bounded_key[:prefix_limit]}{suffix}"
                suffix_index += 1
            bounded[unique_key] = _bound_runtime_event_value(
                item,
                field_name=item_field_name,
            )
        omitted_entries = len(items) - len(selected_items)
        if omitted_entries > 0:
            marker_key = "__truncated_entries__"
            while marker_key in bounded:
                marker_key = f"_{marker_key}"
            bounded[marker_key] = {"omitted_entries": omitted_entries}
        return bounded
    if isinstance(value, list):
        return [
            _bound_runtime_event_value(item, field_name=field_name)
            for item in value[:_RUNTIME_EVENT_LIST_LIMIT]
        ]
    if isinstance(value, tuple):
        return [
            _bound_runtime_event_value(item, field_name=field_name)
            for item in value[:_RUNTIME_EVENT_LIST_LIMIT]
        ]
    if isinstance(value, str):
        if field_name in _RUNTIME_EVENT_FAILURE_FIELDS:
            return _safe_failure_reason(value)
        return redact_text(value)[:_RUNTIME_EVENT_STRING_LIMIT]
    return value


def _merge_ai_review_findings(
    baseline_findings: list[dict],
    review_result,
) -> list[dict]:
    baseline = list(baseline_findings or [])
    reviewed = [
        finding
        for finding in (getattr(review_result, "findings", None) or [])
        if isinstance(finding, dict)
    ]
    semantic = [
        finding
        for finding in (getattr(review_result, "semantic_findings", None) or [])
        if isinstance(finding, dict)
    ]
    baseline_by_key = {
        key: finding
        for finding in baseline
        for key in _finding_identity_keys(finding)
    }
    merged = list(baseline)
    baseline_index_by_key = {
        key: index
        for index, finding in enumerate(baseline)
        for key in _finding_identity_keys(finding)
    }
    for reviewed_finding in reviewed:
        match_index = None
        for key in _finding_identity_keys(reviewed_finding):
            if key in baseline_by_key:
                match_index = baseline_index_by_key[key]
                break
        if match_index is not None:
            merged[match_index] = reviewed_finding
    return merged + semantic


def _finding_identity_keys(finding: dict) -> set[tuple[str, str, str, str]]:
    if not isinstance(finding, dict):
        return set()
    raw = _raw_json_dict(finding.get("raw_json"))
    parsed_hint_keys = {
        key
        for value in (
            finding.get("fingerprint_hint"),
            raw.get("fingerprint_hint"),
        )
        if (key := _fingerprint_hint_key(value)) is not None
    }
    source = str(finding.get("source") or raw.get("source") or "").strip()
    file_path = str(finding.get("file_path") or raw.get("file_path") or "").strip()
    rule_values = {
        str(value).strip()
        for value in (
            finding.get("rule_id"),
            finding.get("cwe_id"),
            raw.get("rule_id"),
            raw.get("RuleID"),
            raw.get("ruleId"),
            raw.get("fingerprint_hint"),
        )
        if str(value or "").strip()
    }
    resource_values = {
        str(value).strip()
        for value in (
            finding.get("resource"),
            raw.get("resource"),
            raw.get("Resource"),
            raw.get("fingerprint_hint"),
            _cause_metadata_resource(raw),
        )
        if str(value or "").strip()
    } or {""}
    if not source or not file_path or not rule_values:
        return parsed_hint_keys
    return parsed_hint_keys | {
        (source, rule_id, file_path, resource)
        for rule_id in rule_values
        for resource in resource_values
    }


def _fingerprint_hint_key(value: Any) -> tuple[str, str, str, str] | None:
    parts = [part.strip() for part in str(value or "").split("|")]
    if len(parts) < 3 or not all(parts[:3]):
        return None
    resource = parts[3] if len(parts) > 3 else ""
    return parts[0], parts[1], parts[2], resource


def _raw_json_dict(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, json.JSONDecodeError):
            return {}
        if isinstance(parsed, dict):
            return parsed
    return {}


def _cause_metadata_resource(raw: dict) -> str:
    cause_metadata = raw.get("CauseMetadata")
    if isinstance(cause_metadata, dict):
        return str(cause_metadata.get("Resource") or "")
    return ""


def _fallback_skill_status(
    selected_skills: list[dict],
    failure_reason: str,
) -> dict[str, dict]:
    safe_reason = _safe_failure_reason(failure_reason)
    return {
        _selected_skill_name(skill): {
            "status": "fallback",
            "fallback": True,
            "failure_reason": safe_reason,
        }
        for skill in selected_skills
    }


def _fallback_skill_review_ai_review(failure_reason: str) -> dict:
    return {
        "status": "fallback",
        "failure_reason": _safe_failure_reason(failure_reason),
        "confirmed": 0,
        "suppressed": 0,
        "needs_review": 0,
        "recommended_block": False,
    }


def _safe_failure_reason(value: str) -> str:
    return redact_text(str(value or ""))[:500]


def _selected_skill_name(skill: dict) -> str:
    if not isinstance(skill, dict):
        return ""
    return str(skill.get("skill_name") or skill.get("name") or "").strip()


def _run_coroutine_sync(coro):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    box: dict[str, Any] = {}

    def runner() -> None:
        try:
            box["result"] = asyncio.run(coro)
        except BaseException as exc:
            box["error"] = exc

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join()
    if "error" in box:
        raise box["error"]
    return box.get("result")


def _normalize_finding(finding: dict, tool_name: str) -> dict:
    normalized = dict(finding)
    normalized.setdefault("source", tool_name)
    normalized.setdefault("title", "")
    normalized.setdefault("severity", "MEDIUM")
    normalized.setdefault("file_path", "")
    normalized.setdefault("description", "")
    normalized.setdefault("recommendation", "")
    return normalized


def _priority_counts(findings: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        priority = finding.get("priority")
        if not priority:
            continue
        counts[str(priority)] = counts.get(str(priority), 0) + 1
    return counts
