"""FastAPI router for agent scan endpoints."""

import copy
import json
import logging
import os
import hashlib
import re
from datetime import datetime
from types import SimpleNamespace
from typing import Annotated, Any, Literal, Optional
from urllib.parse import urlparse

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
)
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, require_project_role
from backend.core.audit import audit_logger
from backend.core.config import get_setting
from backend.core.database import get_db
from backend.core.license_entitlements import (
    LicenseBlocked,
    consume_quota,
    preflight_quota,
)
from backend.core.license_errors import as_http_exception
from backend.core.module_permissions import (
    get_user_project_ids_for_module, has_module_access, has_module_admin,
    has_module_write_access, require_module_http_access, require_module_write_access,
)
from backend.core.redact import redact_json_leaves, redact_text
from backend.agent_scan.checklist import build_checklist, compute_trust_score
from backend.agent_scan.coverage import (
    coverage_summary,
    enrich_coverage_matrix_taxonomy,
    finding_coverage_item_ids,
)
from backend.agent_scan.models import (
    AgentScanFalsePositiveMemory,
    AgentScanFinding,
    AgentScanTarget,
    AgentScanTask,
    AgentScanTaskRun,
    AgentScanReportShare,
)
from backend.agent_scan.fp_memory import (
    deactivate_source_finding_memories,
    is_target_fp_memory_suppressed,
    redacted_suppression_metadata,
    reportable_agent_scan_findings,
    resolve_fp_memory_skill_key,
    upsert_target_fp_memory,
)
from backend.agent_scan.run_history import (
    create_task_run,
    mirror_run_to_task,
    resolve_execution_plan,
)
from backend.agent_scan.public_report import (
    build_public_agent_scan_report,
    build_public_report_url,
    find_valid_report_share,
    get_or_create_report_share,
    mark_share_accessed,
    _decrypt_report_token,
)
from backend.agent_scan.path_scope import (
    DEFAULT_AGENT_SCAN_PATH_EXCLUDES,
    normalize_path_exclude_patterns,
)
from backend.agent_scan.risk_profile import (
    effective_severity_for_score,
    normalize_risk_profile,
    severity_counts_from_findings,
)
from backend.agent_scan.retest import is_active_agent_scan_finding
from backend.agent_scan.schemas import (
    ArchiveInspectRequest,
    CreateTargetRequest,
    CreateTaskRequest,
    HubNotificationRequest,
    McpConfigImportRequest,
    RerunTaskRequest,
    SandboxStartRequest,
    TargetPatchRequest,
)
from backend.agent_scan.source_labels import build_effective_source_label
from backend.agent_scan.source_scope import (
    normalize_source_subdir,
    validate_source_subdir_allowed_for_source_type,
)
from backend.agent_scan.target_metadata import (
    normalize_target_metadata,
    target_snapshot,
    target_view_from_snapshot,
)
from backend.agent_scan.timezone import format_beijing_datetime
from backend.agent_scan.rules import get_global_registry
from backend.agent_scan.status_summary import (
    derive_ai_stage_summary,
    derive_runtime_coverage_summary,
)
from backend.agent_scan.target_types import (
    TARGET_TYPE_LABELS,
    validate_source_type,
    validate_target_source_pair,
    validate_target_type,
)
from backend.db.models import CredentialProfile, Project, ScanDiagnosticEvent, SkillMapping
from backend.services.skill_registry import (
    get_json_list,
    normalize_agent_skill_id,
    resolve_agent_scan_skill,
    skill_matches,
)
from backend.services.credential_resolver import (
    CredentialResolutionError,
    ensure_remote_host_safe,
    ensure_remote_http_url_safe,
    host_allowed,
)
from backend.services.agent_scan_vault import AgentScanVaultError
from backend.services.scan_diagnostics import (
    _event_to_dict as raw_diagnostic_event_to_dict,
    record_scan_diagnostic,
)
from backend.agent_scan.sandbox.platform_policy import (
    SandboxPlatformError,
    normalize_platform,
    resolve_sandbox_platform,
)
from backend.agent_scan.sandbox.analyzer import (
    SandboxAnalyzer,
    ai_mcp_pentest_detection_assertions,
)
from backend.agent_scan.sandbox.runtime_profile import (
    SandboxRuntimeProfileError,
    resolve_runtime_profile,
)

# Use /app/data (shared volume) so worker container can access uploads.
# Falls back to /tmp for local dev without Docker.
_DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
UPLOAD_DIR = os.path.join(_DATA_DIR, "agent_scan_uploads")
ALLOWED_EXTENSIONS = {".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2"}
MAX_UPLOAD_SIZE = 50 * 1024 * 1024  # 50MB
VALID_SOURCE_TYPES = {
    "url",
    "archive",
    "source_code",
    "mcp_address",
    "mcp_config",
}
AGENT_SCAN_MODULE = "agent_scan"
AI_AGENT_SANDBOX_DISABLED_MESSAGE = (
    "Sandbox dynamic verification is not enabled for AI Agent Static targets"
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/agent-scan", tags=["agent-scan"])
_PATH_EXCLUDE_KEYS = {
    "path_excludes_enabled",
    "path_exclude_patterns",
    "path_exclude_source",
}
_RISK_PROFILE_KEYS = (
    "risk_profile",
    "risk_profile_enabled",
    "risk_profile_mode",
    "risk_profile_prompt",
)


def _target_supports_path_excludes(target: AgentScanTarget) -> bool:
    return target.source_type == "url"


def _target_type_label(target_type: str) -> str:
    return TARGET_TYPE_LABELS.get(target_type, target_type)


def _target_source_response_fields(target: AgentScanTarget) -> dict[str, Any]:
    metadata = target.metadata_json if isinstance(target.metadata_json, dict) else {}
    source_binding = metadata.get("source_binding") or {}
    source_subdir = source_binding.get("source_subdir")
    effective_source_label = source_binding.get("effective_source_label")
    if not effective_source_label:
        effective_source_label = build_effective_source_label(
            source_type=target.source_type,
            source_value=target.source_value,
            git_ref=source_binding.get("git_ref"),
            source_subdir=source_subdir,
        )
    return {
        "target_type_label": _target_type_label(target.target_type),
        "source_subdir": source_subdir,
        "effective_source_label": effective_source_label,
    }


def _reject_ai_agent_sandbox_enabled(
    *,
    target_type: str,
    scan_config: dict[str, Any] | None,
) -> None:
    snapshot = (
        (scan_config or {}).get("target_snapshot")
        if isinstance(scan_config, dict)
        else None
    )
    snapshot_target_type = (
        snapshot.get("target_type") if isinstance(snapshot, dict) else None
    )
    is_ai_agent = (
        target_type == "ai_agent" or snapshot_target_type == "ai_agent"
    )
    if is_ai_agent and (scan_config or {}).get("sandbox_enabled"):
        raise HTTPException(400, AI_AGENT_SANDBOX_DISABLED_MESSAGE)


def _host_has_label(host: str, label: str) -> bool:
    return label in [part for part in host.lower().rstrip(".").split(".") if part]


def _git_source_host(source_value: str) -> str:
    value = (source_value or "").strip()
    if not value:
        return ""
    parsed = urlparse(value)
    if parsed.hostname:
        return parsed.hostname.lower().rstrip(".")
    match = re.match(r"^[^@\s]+@([^:\s]+):.+", value)
    return match.group(1).lower().rstrip(".") if match else ""


def _is_git_source_url(source_value: str) -> bool:
    value = (source_value or "").strip()
    if not value:
        return False
    parsed = urlparse(value)
    host = (parsed.hostname or "").lower()
    if parsed.scheme in {"git", "ssh"}:
        return True
    if re.match(r"^[^@\s]+@[^:\s]+:.+", value):
        return True
    if parsed.scheme in {"http", "https"}:
        return (
            value.endswith(".git")
            or _host_has_label(host, "github")
            or _host_has_label(host, "gitlab")
            or "bitbucket" in host
        )
    return False


def _is_obvious_download_url(source_value: str) -> bool:
    path = (urlparse((source_value or "").strip()).path or "").lower()
    return path.endswith(
        (".zip", ".tar", ".tar.gz", ".tgz", ".gz", ".bz2", ".xz", ".7z")
    )


def _normalize_git_ref(value: str | None) -> str | None:
    ref = (value or "").strip()
    if not ref:
        return None
    if (
        ref.startswith("-")
        or ref.endswith("/")
        or ref.endswith(".")
        or ".." in ref
        or "@{" in ref
        or "\\" in ref
        or any(ord(ch) < 32 or ch.isspace() for ch in ref)
        or any(ch in ref for ch in "~^:?*[")
    ):
        raise HTTPException(400, "Invalid git_ref")
    return ref


def _request_field_was_set(model, field_name: str) -> bool:
    fields_set = getattr(model, "model_fields_set", None)
    if fields_set is None:
        fields_set = getattr(model, "__fields_set__", set())
    return field_name in fields_set


def _strict_bool_value(field_name: str, value: object) -> bool:
    if isinstance(value, bool):
        return value
    raise HTTPException(400, f"{field_name} must be a boolean")


def _request_path_excludes_enabled_value(
    req: CreateTaskRequest | RerunTaskRequest,
) -> tuple[bool, bool | None]:
    if not _request_field_was_set(req, "path_excludes_enabled"):
        return False, None
    raw_value = getattr(req, "path_excludes_enabled_raw", None)
    return True, _strict_bool_value("path_excludes_enabled", raw_value)


def _request_path_exclude_config(
    req: CreateTaskRequest | RerunTaskRequest,
    request_scan_config: dict,
) -> tuple[bool, bool | None, object | None]:
    enabled_present = "path_excludes_enabled" in request_scan_config
    patterns_present = "path_exclude_patterns" in request_scan_config
    enabled = None
    patterns = request_scan_config.get("path_exclude_patterns")
    if enabled_present:
        enabled = _strict_bool_value(
            "path_excludes_enabled",
            request_scan_config.get("path_excludes_enabled"),
        )
    request_enabled_present, request_enabled = _request_path_excludes_enabled_value(
        req
    )
    if request_enabled_present:
        enabled_present = True
        enabled = request_enabled
    if req.path_exclude_patterns is not None:
        patterns_present = True
        patterns = req.path_exclude_patterns
    return enabled_present or patterns_present, enabled, patterns


def _normalize_agent_path_exclude_scan_config(
    *,
    target: AgentScanTarget,
    req: CreateTaskRequest | RerunTaskRequest,
    scan_config: dict,
    request_scan_config: dict | None = None,
    previous_scan_config: dict | None = None,
    is_new_task: bool,
) -> dict:
    normalized = dict(scan_config or {})
    explicit, enabled_value, patterns_value = _request_path_exclude_config(
        req,
        dict(request_scan_config or {}),
    )
    for key in _PATH_EXCLUDE_KEYS:
        normalized.pop(key, None)

    if (
        not explicit
        and not is_new_task
        and previous_scan_config
        and _target_supports_path_excludes(target)
    ):
        previous_path_exclude_config = {
            key: previous_scan_config[key]
            for key in _PATH_EXCLUDE_KEYS
            if key in previous_scan_config
        }
        if previous_path_exclude_config:
            normalized.update(previous_path_exclude_config)
            return normalized

    if not _target_supports_path_excludes(target):
        if explicit:
            raise HTTPException(
                400,
                "path_excludes are only supported for URL/Git Agent Scan targets",
            )
        return normalized

    if explicit:
        enabled = bool(enabled_value) if enabled_value is not None else True
        source = "custom"
    else:
        enabled = _target_supports_path_excludes(target)
        source = "default"

    if not enabled:
        normalized["path_excludes_enabled"] = False
        normalized["path_exclude_patterns"] = []
        normalized["path_exclude_source"] = "disabled"
        return normalized

    try:
        patterns = normalize_path_exclude_patterns(
            patterns_value
            if patterns_value is not None
            else list(DEFAULT_AGENT_SCAN_PATH_EXCLUDES)
        )
    except ValueError as exc:
        raise HTTPException(400, f"path_exclude_patterns invalid: {exc}") from exc

    normalized["path_excludes_enabled"] = True
    normalized["path_exclude_patterns"] = patterns
    normalized["path_exclude_source"] = source
    return normalized


def _risk_profile_payload_from_request(
    req: CreateTaskRequest | RerunTaskRequest,
    request_scan_config: dict,
) -> tuple[bool, dict | None]:
    payload = _extract_risk_profile_snapshot(request_scan_config)
    explicit = _risk_profile_fields_present(request_scan_config)
    for attr, key in (
        ("risk_profile_enabled", "enabled"),
        ("risk_profile_mode", "mode"),
        ("risk_profile_prompt", "prompt"),
    ):
        if _request_field_was_set(req, attr):
            explicit = True
            payload[key] = getattr(req, attr)
    return explicit, payload if explicit else None


def _risk_profile_fields_present(scan_config: dict | None) -> bool:
    if not isinstance(scan_config, dict):
        return False
    if isinstance(scan_config.get("risk_profile"), dict):
        return True
    return any(key in scan_config for key in _RISK_PROFILE_KEYS[1:])


def _non_empty_string(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value
    return None


def _extract_risk_profile_snapshot(scan_config: dict | None) -> dict[str, Any]:
    config = scan_config if isinstance(scan_config, dict) else {}
    nested = config.get("risk_profile")
    nested_profile = nested if isinstance(nested, dict) else {}
    snapshot: dict[str, Any] = {}

    enabled = nested_profile.get("enabled")
    if not isinstance(enabled, bool):
        enabled = config.get("risk_profile_enabled")
    if isinstance(enabled, bool):
        snapshot["enabled"] = enabled

    mode = _non_empty_string(nested_profile.get("mode")) or _non_empty_string(
        config.get("risk_profile_mode")
    )
    if mode is not None:
        snapshot["mode"] = mode

    prompt = nested_profile.get("prompt")
    if not isinstance(prompt, str):
        prompt = config.get("risk_profile_prompt")
    if isinstance(prompt, str):
        snapshot["prompt"] = prompt

    return snapshot


def _normalize_risk_profile_scan_config(
    *,
    req: CreateTaskRequest | RerunTaskRequest,
    scan_config: dict,
    request_scan_config: dict | None = None,
    previous_scan_config: dict | None = None,
    is_new_task: bool,
) -> dict:
    normalized = dict(scan_config or {})
    request_config = dict(request_scan_config or {})
    explicit, request_payload = _risk_profile_payload_from_request(req, request_config)
    for key in _RISK_PROFILE_KEYS:
        normalized.pop(key, None)

    previous_profile = (
        previous_scan_config.get("risk_profile")
        if isinstance(previous_scan_config, dict)
        else None
    )
    if not isinstance(previous_profile, dict):
        previous_profile = None

    previous_snapshot = _extract_risk_profile_snapshot(previous_scan_config)
    current_snapshot = _extract_risk_profile_snapshot(scan_config)
    combined_snapshot = dict(previous_snapshot)
    combined_snapshot.update(current_snapshot)
    if request_payload:
        combined_snapshot.update(request_payload)

    try:
        if explicit:
            normalized["risk_profile"] = normalize_risk_profile(
                combined_snapshot,
                previous=previous_profile,
            )
            return normalized

        if combined_snapshot:
            if previous_profile is not None and combined_snapshot == previous_snapshot:
                normalized["risk_profile"] = normalize_risk_profile(
                    None,
                    previous=previous_profile,
                )
            else:
                normalized["risk_profile"] = normalize_risk_profile(
                    combined_snapshot,
                    previous=previous_profile,
                )
            return normalized

        if is_new_task:
            normalized["risk_profile"] = normalize_risk_profile({})
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    return normalized


def _find_git_https_profile_for_source(
    db: Session,
    user,
    source_value: str,
) -> CredentialProfile | None:
    """Find a user-owned git_https profile whose host allowlist covers source."""

    parsed = urlparse((source_value or "").strip())
    if _is_obvious_download_url(source_value):
        return None
    if parsed.scheme not in {"http", "https"} and not _is_git_source_url(source_value):
        return None
    host = _git_source_host(source_value)
    if not host:
        return None

    query = db.query(CredentialProfile).filter(
        CredentialProfile.kind == "git_https",
    )
    # Keep automatic reuse owner-scoped. Admins can still manually choose any
    # visible profile, but implicit matching should not silently cross tenants.
    user_id = getattr(user, "id", None)
    if user_id is None:
        return None
    query = query.filter(CredentialProfile.created_by == user_id)
    profiles = query.order_by(CredentialProfile.id.desc()).all()
    for profile in profiles:
        if host_allowed(host, profile.allowed_hosts or []):
            return profile
    return None


class AgentScanVerdictUpdateRequest(BaseModel):
    reason: str | None = Field(None, max_length=2000)


_AgentScanFpMemoryCondition = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=500),
]


class AgentScanFpMemoryPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["active", "inactive"] | None = None
    reason: str | None = Field(None, min_length=1, max_length=2000)
    applies_when: list[_AgentScanFpMemoryCondition] | None = Field(
        None,
        max_length=20,
    )
    still_report_when: list[_AgentScanFpMemoryCondition] | None = Field(
        None,
        max_length=20,
    )


def _is_renderable_checklist(checklist: object) -> bool:
    return isinstance(checklist, dict) and isinstance(checklist.get("categories"), list)


def _fallback_checklist_for_task(task: AgentScanTask) -> dict:
    categories = get_global_registry().get_categories(task.target_type)
    return build_checklist(
        categories,
        findings=[],
        skipped_categories=[cat.name for cat in categories],
    )


def _task_target_view(task: AgentScanTask):
    if not task.target:
        return None
    return target_view_from_snapshot(task, task.target)


def _response_scan_config(task: AgentScanTask) -> dict | None:
    if not isinstance(task.scan_config, dict):
        return task.scan_config
    scan_config = copy.deepcopy(task.scan_config)
    snapshot = scan_config.get("target_snapshot")
    if isinstance(snapshot, dict):
        snapshot.pop("source_value", None)
        snapshot.pop("metadata_json", None)
    return scan_config


def _response_checklist(task: AgentScanTask) -> dict | None:
    target_view = _task_target_view(task)
    if _is_renderable_checklist(task.checklist):
        checklist = copy.deepcopy(task.checklist)
        if isinstance(checklist, dict) and target_view:
            checklist["coverage_matrix"] = enrich_coverage_matrix_taxonomy(
                checklist.get("coverage_matrix"),
                target_view.target_type or task.target_type,
            )
        return checklist
    if (
        task.status == "completed"
        and target_view
        and target_view.source_type in ("mcp_address", "mcp_config")
    ):
        return _fallback_checklist_for_task(task)
    return task.checklist


def _finding_severity_response(finding: AgentScanFinding) -> dict[str, Any]:
    original = finding.original_severity or finding.severity
    effective = finding.effective_severity or effective_severity_for_score(finding)
    return {
        "severity": finding.severity,
        "original_severity": original,
        "effective_severity": effective,
        "severity_adjustment": finding.severity_adjustment,
    }


def _response_sandbox_result(task: AgentScanTask) -> dict | None:
    if not isinstance(task.sandbox_result, dict):
        return task.sandbox_result
    result = copy.deepcopy(task.sandbox_result)
    if task.target_type != "mcp" or not isinstance(result.get("checklist"), dict):
        return result
    runtime_coverage = result.get("runtime_coverage")
    ledger = (
        runtime_coverage.get("invocation_ledger")
        if isinstance(runtime_coverage, dict)
        else {}
    )
    assertions = ledger.get("detection_assertions") if isinstance(ledger, dict) else []
    if not isinstance(assertions, list):
        assertions = []
    assertions = [item for item in assertions if isinstance(item, dict)]
    assertions.extend(
        ai_mcp_pentest_detection_assertions(result.get("experimental_ai_mcp_pentest"))
    )
    if not assertions:
        return result
    regenerated = SandboxAnalyzer().generate_checklist(
        {"behaviors": [], "total_events": 0},
        target_type="mcp",
        detection_assertions=assertions,
    )
    regenerated_by_id = {
        item.get("id"): item
        for item in regenerated.get("items", [])
        if isinstance(item, dict) and str(item.get("id") or "").startswith("mcp_impl_")
    }
    checklist = dict(result["checklist"])
    items = [
        regenerated_by_id.get(item.get("id"), item) if isinstance(item, dict) else item
        for item in checklist.get("items", [])
    ]
    if items:
        checklist["items"] = items
        checklist["failed"] = sum(
            1
            for item in items
            if isinstance(item, dict) and item.get("status") == "detected"
        )
        checklist["total_checks"] = len(items)
        checklist["passed"] = checklist["total_checks"] - checklist["failed"]
    result["checklist"] = checklist
    return result


def _response_trust_score(task: AgentScanTask, checklist: dict | None) -> float | None:
    if task.trust_score is not None:
        return task.trust_score
    target_view = _task_target_view(task)
    if (
        task.status == "completed"
        and target_view
        and target_view.source_type in ("mcp_address", "mcp_config")
    ):
        coverage_pct = (
            checklist.get("coverage_pct", 0) if isinstance(checklist, dict) else 0
        )
        return compute_trust_score([], coverage_pct)
    return None


def _response_coverage_summary(
    task: AgentScanTask,
    checklist: dict | None,
) -> dict | None:
    if not isinstance(checklist, dict):
        return None
    return coverage_summary(checklist.get("coverage_matrix"))


def _response_status_summaries(
    task: AgentScanTask,
    checklist: dict | None,
    diagnostic_events: list[ScanDiagnosticEvent] | None = None,
) -> dict:
    runtime_summary = derive_runtime_coverage_summary(
        task,
        checklist,
        diagnostic_events=diagnostic_events or [],
    )
    ai_summary = derive_ai_stage_summary(task, diagnostic_events or [])
    return {
        "coverage_summary": _response_coverage_summary(task, checklist),
        "runtime_coverage_status": runtime_summary.get(
            "runtime_coverage_status"
        ),
        "runtime_coverage_reason": runtime_summary.get(
            "runtime_coverage_reason"
        ),
        "runtime_coverage_explanation": runtime_summary.get(
            "runtime_coverage_explanation"
        ),
        "runtime_coverage_evidence": runtime_summary.get(
            "runtime_coverage_evidence"
        ),
        "runtime_coverage_summary": runtime_summary.get(
            "runtime_coverage_summary"
        ),
        "sandbox_lifecycle_status": runtime_summary.get(
            "sandbox_lifecycle_status"
        ),
        "ai_stage_status": ai_summary.get("ai_stage_status"),
        "ai_stage_reason": ai_summary.get("ai_stage_reason"),
        "ai_stage_warnings": ai_summary.get("ai_stage_warnings"),
    }


_RUN_MIRRORED_FIELDS = (
    "status",
    "scan_mode",
    "scan_config",
    "celery_task_id",
    "progress",
    "started_at",
    "completed_at",
    "duration_ms",
    "error_message",
    "log_text",
    "summary",
    "trust_score",
    "checklist",
    "sandbox_enabled",
    "sandbox_agent",
    "sandbox_status",
    "sandbox_result",
    "sandbox_started_at",
    "sandbox_completed_at",
    "sandbox_container_id",
)


_TERMINAL_TASK_STATUSES = {"completed", "failed", "cancelled"}
_ACTIVE_RUN_STATUSES = {"pending", "running"}


def _run_is_stale_for_terminal_task(
    task: AgentScanTask,
    run: AgentScanTaskRun | None,
) -> bool:
    return bool(
        run
        and task.status in _TERMINAL_TASK_STATUSES
        and run.status in _ACTIVE_RUN_STATUSES
    )


def _task_view_for_run(
    task: AgentScanTask,
    run: AgentScanTaskRun | None,
):
    """Return a task-shaped read view resolved to an execution run."""
    view = SimpleNamespace(
        id=task.id,
        target_id=task.target_id,
        current_run_id=task.current_run_id,
        target_type=task.target_type,
        created_by=task.created_by,
        created_at=task.created_at,
        target=task.target,
    )
    source = run or task
    for field in _RUN_MIRRORED_FIELDS:
        setattr(view, field, getattr(source, field, None))
    if run is not None:
        scan_config = (
            copy.deepcopy(run.scan_config)
            if isinstance(run.scan_config, dict)
            else copy.deepcopy(task.scan_config)
            if isinstance(task.scan_config, dict)
            else run.scan_config
        )
        if isinstance(scan_config, dict) and isinstance(run.target_snapshot, dict):
            scan_config["target_snapshot"] = copy.deepcopy(run.target_snapshot)
        view.scan_config = scan_config
        view.run_id = run.id
        view.run_number = run.run_number
        view.requested_execution_mode = run.requested_execution_mode
        view.execution_mode = run.execution_mode
        view.baseline_run_id = run.baseline_run_id
        view.run_created_at = run.created_at
    else:
        view.run_id = None
        view.run_number = None
        view.requested_execution_mode = None
        view.execution_mode = None
        view.baseline_run_id = None
        view.run_created_at = None
    return view


def _current_run_or_404(db: Session, task: AgentScanTask) -> AgentScanTaskRun:
    if not task.current_run_id:
        raise HTTPException(404, "Current run not found")
    run = db.query(AgentScanTaskRun).filter_by(id=task.current_run_id).first()
    if not run or run.task_id != task.id:
        raise HTTPException(404, "Current run not found")
    return run


def _current_run_or_none(db: Session, task: AgentScanTask) -> AgentScanTaskRun | None:
    if not task.current_run_id:
        return None
    run = db.query(AgentScanTaskRun).filter_by(id=task.current_run_id).first()
    if _run_is_stale_for_terminal_task(task, run):
        return None
    return run if run and run.task_id == task.id else None


def _run_for_task_or_404(
    db: Session,
    task: AgentScanTask,
    run_id: int,
) -> AgentScanTaskRun:
    run = (
        db.query(AgentScanTaskRun)
        .filter(
            AgentScanTaskRun.id == run_id,
            AgentScanTaskRun.task_id == task.id,
        )
        .first()
    )
    if not run:
        raise HTTPException(404, "Run not found")
    return run


def _findings_for_run(db: Session, run: AgentScanTaskRun) -> list[AgentScanFinding]:
    return (
        db.query(AgentScanFinding)
        .filter(AgentScanFinding.scan_run_id == run.id)
        .order_by(AgentScanFinding.id.asc())
        .all()
    )


def _findings_for_task_current(
    db: Session,
    task: AgentScanTask,
    run: AgentScanTaskRun | None,
) -> list[AgentScanFinding]:
    if run is not None:
        return _findings_for_run(db, run)
    return (
        db.query(AgentScanFinding)
        .filter(AgentScanFinding.scan_task_id == task.id)
        .order_by(AgentScanFinding.id.asc())
        .all()
    )


def _diagnostic_event_run_id(event: ScanDiagnosticEvent) -> int | None:
    if not event.data_json:
        return None
    try:
        data = json.loads(event.data_json)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    try:
        return int(data.get("run_id")) if data.get("run_id") is not None else None
    except (TypeError, ValueError):
        return None


def _diagnostic_event_matches_run_scope(
    event: ScanDiagnosticEvent,
    task: AgentScanTask,
    run: AgentScanTaskRun,
) -> bool:
    event_run_id = _diagnostic_event_run_id(event)
    if event_run_id is not None:
        return event_run_id == run.id
    # Legacy Agent Scan diagnostics were task-scoped only. Keep unscoped
    # evidence visible on the current task/run view, but do not attribute it to
    # non-current historical runs.
    return run.id == task.current_run_id


def _diagnostic_event_rows_for_run(
    db: Session,
    task: AgentScanTask,
    run: AgentScanTaskRun | None,
) -> list[ScanDiagnosticEvent]:
    rows = (
        db.query(ScanDiagnosticEvent)
        .filter(
            ScanDiagnosticEvent.task_type == "agent_scan",
            ScanDiagnosticEvent.task_id == task.id,
        )
        .order_by(
            ScanDiagnosticEvent.created_at.asc(),
            ScanDiagnosticEvent.id.asc(),
        )
        .all()
    )
    if run is None:
        return rows
    return [
        event
        for event in rows
        if _diagnostic_event_matches_run_scope(event, task, run)
    ]


def _diagnostic_payload_for_run(
    db: Session,
    task: AgentScanTask,
    run: AgentScanTaskRun | None,
    limit: int,
) -> dict[str, Any]:
    query = db.query(ScanDiagnosticEvent).filter(
        ScanDiagnosticEvent.task_type == "agent_scan",
        ScanDiagnosticEvent.task_id == task.id,
    )
    owner_user_id = _agent_scan_owner_user_id(task)
    if owner_user_id is not None:
        query = query.filter(ScanDiagnosticEvent.owner_user_id == owner_user_id)
    rows = (
        query
        .order_by(
            ScanDiagnosticEvent.created_at.asc(),
            ScanDiagnosticEvent.id.asc(),
        )
        .all()
    )
    if run is not None:
        rows = [
            event
            for event in rows
            if _diagnostic_event_matches_run_scope(event, task, run)
        ]
    return {
        "events": [
            _agent_scan_diagnostic_event_to_dict(event)
            for event in rows[:limit]
        ],
        "truncated": len(rows) > limit,
    }


def _agent_scan_diagnostic_event_to_dict(event: ScanDiagnosticEvent) -> dict[str, Any]:
    payload = raw_diagnostic_event_to_dict(event)
    payload["created_at"] = format_beijing_datetime(event.created_at)
    return payload


def _finding_api_response(
    finding: AgentScanFinding,
    findings: list[AgentScanFinding],
    ai_mcp_results: list[dict],
) -> dict:
    corroboration = _finding_ai_mcp_pentest_corroboration(
        finding,
        findings,
        ai_mcp_results,
    )
    sandbox_evidence = corroboration or _finding_sandbox_evidence_with_ai_result(
        finding,
        ai_mcp_results,
    )
    sandbox_verified = bool(finding.sandbox_verified or corroboration)
    return {
        "id": finding.id,
        "source": finding.source,
        "category": finding.category,
        "rule_id": finding.rule_id,
        "title": finding.title,
        **_finding_severity_response(finding),
        "risk_tag": finding.risk_tag,
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "matched_text": finding.matched_text,
        "context": finding.context,
        "description": finding.description,
        "recommendation": finding.recommendation,
        "ai_verdict": finding.ai_verdict,
        "ai_confidence": finding.ai_confidence,
        "ai_reason": finding.ai_reason,
        "suppression_type": finding.suppression_type,
        "suppressed_by_fp_memory_id": finding.suppressed_by_fp_memory_id,
        "suppression_metadata": redacted_suppression_metadata(
            finding.suppression_metadata
        ),
        "sandbox_verified": sandbox_verified,
        "sandbox_evidence": sandbox_evidence,
        "coverage_item_ids": _finding_coverage_ids(finding),
        "vulnerable_code": _finding_raw_value(finding, "vulnerable_code"),
        "code_evidence": _finding_raw_value(finding, "code_evidence"),
        "fix_summary": _finding_raw_value(finding, "fix_summary"),
        "dynamic_probe_hint": _finding_dynamic_probe_hint(finding),
        "status": finding.status,
        "scan_run_id": finding.scan_run_id,
        "baseline_finding_id": finding.baseline_finding_id,
        "lifecycle_status": finding.lifecycle_status,
        "fingerprint": finding.fingerprint,
    }


def _finding_coverage_ids(finding: AgentScanFinding) -> list[str]:
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    data = dict(raw)
    for key, value in {
        "rule_id": finding.rule_id,
        "category": finding.category,
        "risk_tag": finding.risk_tag,
        "source": finding.source,
    }.items():
        if value is not None:
            data[key] = value
    return finding_coverage_item_ids(data)


def _finding_raw_value(finding: AgentScanFinding, key: str):
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    return raw.get(key)


_COMMAND_TOOL_STOPWORDS = {
    "mcp",
    "accepts",
    "allows",
    "exposes",
    "uses",
    "reads",
    "writes",
    "returns",
    "passes",
    "pass",
    "provides",
    "performs",
}


def _finding_text_blob(finding: AgentScanFinding) -> str:
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    values = [
        finding.title,
        finding.description,
        finding.recommendation,
        finding.file_path,
        raw.get("component_name"),
        raw.get("target_tool"),
        raw.get("target_component"),
        raw.get("vulnerable_code"),
        raw.get("code_evidence"),
        raw.get("fix_summary"),
    ]
    hint = raw.get("dynamic_probe_hint")
    if isinstance(hint, dict):
        values.extend([hint.get("tool_name"), hint.get("input_field")])
    payload = raw.get("payload_summary")
    if isinstance(payload, dict):
        values.extend([payload.get("tool"), payload.get("component")])
    elif payload is not None:
        values.append(payload)
    return " ".join(str(value or "") for value in values)


def _command_like_tool_name(name: str) -> bool:
    lowered = name.lower()
    return any(
        marker in lowered for marker in ("command", "cmd", "exec", "execute", "shell")
    )


def _finding_tool_names(finding: AgentScanFinding) -> set[str]:
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    candidates: list[str] = []
    for value in (
        raw.get("target_tool"),
        raw.get("component_name"),
    ):
        if value:
            candidates.append(str(value))
    hint = raw.get("dynamic_probe_hint")
    if isinstance(hint, dict) and hint.get("tool_name"):
        candidates.append(str(hint.get("tool_name")))
    payload = raw.get("payload_summary")
    if isinstance(payload, dict) and payload.get("tool"):
        candidates.append(str(payload.get("tool")))

    text = _finding_text_blob(finding)
    for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", text):
        candidates.append(match.group(1))
    for match in re.finditer(r"\btool\s+([A-Za-z0-9_-]+)\b", text, re.I):
        candidates.append(match.group(1))
    for match in re.finditer(r"\b([A-Za-z0-9_-]+)\s+tool\b", text, re.I):
        candidates.append(match.group(1))

    result = set()
    for candidate in candidates:
        normalized = re.sub(r"[^A-Za-z0-9_-]+", "", candidate).strip("_-")
        lowered = normalized.lower()
        if not normalized or lowered in _COMMAND_TOOL_STOPWORDS:
            continue
        if _command_like_tool_name(normalized):
            result.add(lowered)
    return result


def _finding_runtime_families(finding: AgentScanFinding) -> set[str]:
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    values = set(_finding_coverage_ids(finding))
    for value in (finding.risk_tag, raw.get("risk_tag")):
        if value:
            values.add(str(value))
    families = set()
    lowered = {value.lower() for value in values}
    if (
        "mcp_impl_command_injection" in lowered
        or "mcp_tool_input_to_shell_exec" in lowered
    ):
        families.add("mcp_command_execution")
    if "mcp_impl_authz_bypass" in lowered:
        families.add("mcp_authz_bypass")
    if "mcp_impl_ssrf" in lowered or "mcp_private_host_fetch" in lowered:
        families.add("mcp_ssrf")
    if "mcp_impl_permission_overreach" in lowered:
        families.add("mcp_permission_overreach")
    return families


def _finding_sandbox_evidence_response(finding: AgentScanFinding) -> dict | None:
    evidence = (
        dict(finding.sandbox_evidence)
        if isinstance(finding.sandbox_evidence, dict)
        else {}
    )
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    for key in (
        "observed_signal",
        "payload_summary",
        "proof_summary",
        "verdict",
        "confidence",
        "target_tool",
        "target_component",
    ):
        if key not in evidence and raw.get(key) is not None:
            evidence[key] = raw.get(key)
    payload_summary = evidence.get("payload_summary")
    observed_signal = evidence.get("observed_signal")
    if (
        "proof_summary" not in evidence
        and isinstance(payload_summary, dict)
        and payload_summary.get("input")
        and isinstance(observed_signal, str)
        and observed_signal
    ):
        evidence["proof_summary"] = (
            f"Sent safe probe `{payload_summary['input']}` and observed "
            f"`{observed_signal}` in tool output."
        )
    return evidence or None


def _ai_mcp_pentest_result_rows(task: AgentScanTask) -> list[dict]:
    sandbox_result = (
        task.sandbox_result if isinstance(task.sandbox_result, dict) else {}
    )
    ai_mcp = sandbox_result.get("experimental_ai_mcp_pentest")
    if not isinstance(ai_mcp, dict):
        return []
    rows = ai_mcp.get("results")
    return (
        [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []
    )


def _ai_mcp_pentest_result_for_finding(
    finding: AgentScanFinding,
    result_rows: list[dict],
) -> dict | None:
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    finding_id = raw.get("id") or finding.rule_id
    for row in result_rows:
        row_id = row.get("id")
        if finding_id and row_id == finding_id:
            return row
    title = finding.title or raw.get("title")
    target_tool = raw.get("target_tool")
    for row in result_rows:
        candidate = row.get("finding_candidate")
        candidate_title = (
            candidate.get("title") if isinstance(candidate, dict) else row.get("title")
        )
        if title and candidate_title == title:
            if not target_tool or row.get("target_tool") == target_tool:
                return row
    return None


def _finding_sandbox_evidence_with_ai_result(
    finding: AgentScanFinding,
    ai_mcp_results: list[dict],
) -> dict | None:
    evidence = _finding_sandbox_evidence_response(finding)
    result = (
        _ai_mcp_pentest_result_for_finding(finding, ai_mcp_results)
        if finding.source == "ai_mcp_pentest"
        else None
    )
    if not result:
        return evidence
    evidence = dict(evidence or {})
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    payload = result.get("payload_summary")
    payload_summary = evidence.get("payload_summary")
    if isinstance(payload, str):
        if isinstance(payload_summary, dict):
            payload_summary = dict(payload_summary)
            payload_summary.setdefault("input", payload)
        else:
            payload_summary = {
                "tool": result.get("target_tool") or raw.get("target_tool") or "",
                "component": (
                    result.get("target_component") or raw.get("target_component") or ""
                ),
                "title": finding.title,
                "input": payload,
            }
        evidence["payload_summary"] = payload_summary
    for key in ("verdict", "confidence", "target_tool", "target_component"):
        if key not in evidence and result.get(key) is not None:
            evidence[key] = result.get(key)
    observed = evidence.get("observed_signal") or result.get("observed_signal")
    if observed and "observed_signal" not in evidence:
        evidence["observed_signal"] = observed
    payload_summary = evidence.get("payload_summary")
    if (
        "proof_summary" not in evidence
        and isinstance(payload_summary, dict)
        and payload_summary.get("input")
        and isinstance(observed, str)
        and observed
    ):
        evidence["proof_summary"] = (
            f"Sent safe probe `{payload_summary['input']}` and observed "
            f"`{observed}` in tool output."
        )
    return evidence or None


def _finding_ai_mcp_pentest_corroboration(
    finding: AgentScanFinding,
    findings: list[AgentScanFinding],
    ai_mcp_results: list[dict] | None = None,
) -> dict | None:
    if finding.source == "ai_mcp_pentest" or finding.sandbox_verified:
        return None
    families = _finding_runtime_families(finding)
    if not families:
        return None
    tools = _finding_tool_names(finding)
    for candidate in findings:
        if candidate.source != "ai_mcp_pentest" or not candidate.sandbox_verified:
            continue
        raw = candidate.raw_json if isinstance(candidate.raw_json, dict) else {}
        if raw.get("verdict") not in {None, "verified"}:
            continue
        if not (families & _finding_runtime_families(candidate)):
            continue
        candidate_tools = _finding_tool_names(candidate)
        if tools and candidate_tools and not (tools & candidate_tools):
            continue
        candidate_evidence = (
            _finding_sandbox_evidence_with_ai_result(
                candidate,
                ai_mcp_results or [],
            )
            or {}
        )
        return {
            **candidate_evidence,
            "runtime_chain": {
                "component_id": (
                    f"mcp_tool:{raw.get('target_component')}:{raw.get('target_tool')}"
                    if raw.get("target_component") and raw.get("target_tool")
                    else None
                ),
                "verified_finding_id": candidate.id,
                "confidence": raw.get("confidence") or "high",
                "failure_class": "ai_mcp_pentest_verified",
                "evidence_refs": candidate_evidence.get("evidence_refs") or [],
            },
        }
    return None


def _finding_dynamic_probe_hint(finding: AgentScanFinding) -> dict | None:
    if finding.source == "ai_mcp_pentest":
        return None
    raw = finding.raw_json if isinstance(finding.raw_json, dict) else {}
    hint = raw.get("dynamic_probe_hint")
    if isinstance(hint, dict):
        tool_name = str(hint.get("tool_name") or "")
        if tool_name.lower() in _COMMAND_TOOL_STOPWORDS or (
            tool_name and not _command_like_tool_name(tool_name)
        ):
            inferred_tools = _finding_tool_names(finding)
            if inferred_tools:
                hint = dict(hint)
                hint["tool_name"] = sorted(inferred_tools)[0]
        return hint
    coverage_ids = set(_finding_coverage_ids(finding))
    risk_tag = finding.risk_tag or raw.get("risk_tag")
    if (
        finding.target_types
        and "mcp" not in finding.target_types
        and raw.get("risk_family") != "mcp_implementation_vulnerability"
    ):
        return None
    if (
        risk_tag == "mcp_tool_input_to_shell_exec"
        or "MCP_IMPL_COMMAND_INJECTION" in coverage_ids
    ):
        component_name = str(raw.get("component_name") or "")
        if not component_name:
            source_text = " ".join(
                str(value or "")
                for value in (
                    finding.title,
                    finding.description,
                    raw.get("code_evidence"),
                )
            )
            for pattern in (
                r"\bMCP\s+tool\s+([A-Za-z0-9_-]+)\s+at\s+line\b",
                r"\btool\s+([A-Za-z0-9_-]+)\s+at\s+line\b",
                r"\bMCP\s+tool\s+([A-Za-z0-9_-]+)\b",
                r"\bMCP\s+([A-Za-z0-9_-]+)\s+tool\b",
                r"\b([A-Za-z0-9_-]+)\s+tool\b",
                r"\btool\s+([A-Za-z0-9_-]+)\b",
            ):
                match = next(
                    (
                        item
                        for item in re.finditer(pattern, source_text)
                        if item.group(1).lower() not in _COMMAND_TOOL_STOPWORDS
                    ),
                    None,
                )
                if match:
                    component_name = match.group(1)
                    break
        text = " ".join(
            str(value or "")
            for value in (
                component_name,
                raw.get("input_field"),
                finding.title,
                finding.description,
            )
        ).lower()
        return {
            "probe_type": "command_marker",
            "tool_name": component_name[:160],
            "input_field": str(
                raw.get("input_field") or ("command" if "command" in text else "cmd")
            ),
            "expected_signal": "command_marker_observed",
            "safety": "non_destructive",
            "coverage_item_ids": ["MCP_IMPL_COMMAND_INJECTION"],
        }
    return None


def _report_filename(task_id: int, target_name: str | None) -> str:
    safe_target = re.sub(r"[^A-Za-z0-9_-]+", "_", target_name or "").strip("_")
    safe_target = re.sub(r"_+", "_", safe_target)[:80].strip("_")
    if not safe_target:
        safe_target = f"task_{task_id}"
    return f"agent_scan_{task_id}_{safe_target}.md"


def _is_admin(user) -> bool:
    return getattr(user, "role", None) == "admin"


def _is_agent_scan_admin(db: Session, user) -> bool:
    return _is_admin(user) or has_module_admin(db, user, AGENT_SCAN_MODULE)


def _require_agent_scan_access(db: Session, user) -> None:
    if not has_module_access(db, user, AGENT_SCAN_MODULE):
        raise HTTPException(403, "No access to Agent Scan module")


def _check_target_owner(target: AgentScanTarget, user, db: Session) -> None:
    _require_agent_scan_access(db, user)
    if _is_agent_scan_admin(db, user):
        return
    if target.created_by != user.id:
        raise HTTPException(403, "Agent scan target access denied")


def _check_task_owner(task: AgentScanTask, user, db: Session) -> None:
    _require_agent_scan_access(db, user)
    if task.project_id is not None:
        _require_associated_project(db, user, task.project_id)
    if _is_agent_scan_admin(db, user):
        return
    if task.target:
        _check_target_owner(task.target, user, db)
        return
    if task.created_by != user.id:
        raise HTTPException(403, "Agent scan task access denied")


def _require_associated_project(db, user, project_id: int, *, editor: bool = False) -> None:
    if not db.query(Project.id).filter_by(id=project_id, is_active=True).first():
        raise HTTPException(404, "Project not found")
    if editor:
        require_module_write_access(db, user, AGENT_SCAN_MODULE)
        require_project_role(db, user, project_id, min_role="editor")
    elif project_id not in get_user_project_ids_for_module(db, user, AGENT_SCAN_MODULE):
        raise HTTPException(403, "No access to this project")


def _agent_scan_owner_user_id(task: AgentScanTask) -> int | None:
    return task.created_by or (task.target.created_by if task.target else None)


def _redact_diagnostic_export_value(value):
    redacted = redact_json_leaves(value)
    if isinstance(redacted, dict):
        return {
            key: _redact_diagnostic_export_value(item) for key, item in redacted.items()
        }
    if isinstance(redacted, list):
        return [_redact_diagnostic_export_value(item) for item in redacted]
    if isinstance(redacted, str):
        return redact_text(redacted)
    return redacted


def _agent_scan_diagnostic_package(
    db: Session,
    task: AgentScanTask,
    run: AgentScanTaskRun | None = None,
) -> dict:
    response_task = _task_view_for_run(task, run)
    diagnostic_events = _diagnostic_payload_for_run(
        db,
        task,
        run,
        limit=1000,
    )
    return {
        "type": "agent_scan_diagnostic_export",
        "id": task.id,
        "task_meta": {
            "id": task.id,
            "target_id": task.target_id,
            "current_run_id": task.current_run_id,
            "run_id": run.id if run else None,
            "run_number": run.run_number if run else None,
            "requested_execution_mode": (
                run.requested_execution_mode if run else None
            ),
            "execution_mode": run.execution_mode if run else None,
            "baseline_run_id": run.baseline_run_id if run else None,
            "status": response_task.status,
            "scan_mode": response_task.scan_mode,
            "target_type": response_task.target_type,
            "progress": response_task.progress,
            "created_at": format_beijing_datetime(task.created_at),
            "started_at": format_beijing_datetime(response_task.started_at),
            "completed_at": format_beijing_datetime(response_task.completed_at),
            "duration_ms": response_task.duration_ms,
        },
        "task_log": redact_text(response_task.log_text or ""),
        "error_message": redact_text(response_task.error_message or ""),
        "diagnostic_events": diagnostic_events["events"],
        "diagnostic_events_truncated": diagnostic_events["truncated"],
        "summary": _redact_diagnostic_export_value(response_task.summary or {}),
        "sandbox_status": {
            "status": response_task.sandbox_status,
            "agent": response_task.sandbox_agent,
            "container_id": response_task.sandbox_container_id,
            "started_at": format_beijing_datetime(
                response_task.sandbox_started_at
            ),
            "completed_at": format_beijing_datetime(
                response_task.sandbox_completed_at
            ),
            "result": _redact_diagnostic_export_value(
                response_task.sandbox_result or {}
            ),
        },
    }


def _owner_scope(user) -> str:
    if getattr(user, "username", None):
        return f"user:{user.username}"
    return f"user:{getattr(user, 'id', 'unknown')}"


def _user_upload_dir(user) -> str:
    return os.path.join(
        UPLOAD_DIR,
        "users",
        str(getattr(user, "id", "unknown")),
    )


def _resolve_uploaded_archive_path(path: str, user, db: Session) -> str:
    upload_root = os.path.realpath(UPLOAD_DIR)
    archive_path = os.path.realpath(path)
    if os.path.commonpath([upload_root, archive_path]) != upload_root:
        raise HTTPException(400, "Archive path is not allowed")
    if not _is_agent_scan_admin(db, user):
        user_upload_root = os.path.realpath(_user_upload_dir(user))
        if os.path.commonpath([user_upload_root, archive_path]) != user_upload_root:
            raise HTTPException(403, "Archive path access denied")
    return archive_path


def _requires_sandbox(target: AgentScanTarget) -> bool:
    metadata = target.metadata_json or {}
    runtime = metadata.get("runtime") or {}
    return target.source_type in {"mcp_address", "mcp_config"} or bool(
        runtime.get("attached_mcp_config")
    )


def _requires_sandbox_for_scan(target: AgentScanTarget, scan_config: dict) -> bool:
    requires_sandbox = _requires_sandbox(target)
    if scan_config.get("static_only") is True and (
        requires_sandbox or scan_config.get("sandbox_enabled")
    ):
        raise HTTPException(
            400, "此对象关联运行配置，无法提交静态审计。请使用源码或独立校验 MCP 配置。"
        )
    return requires_sandbox


def _iter_metadata_paths(value) -> list[str]:
    paths: list[str] = []
    if isinstance(value, str):
        paths.append(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key in {"path", "file", "file_path", "relative_path"}:
                paths.extend(_iter_metadata_paths(item))
            elif key in {
                "files",
                "file_paths",
                "paths",
                "entries",
                "manifest_files",
                "source_files",
            }:
                paths.extend(_iter_metadata_paths(item))
            elif isinstance(item, (dict, list)):
                paths.extend(_iter_metadata_paths(item))
    elif isinstance(value, list):
        for item in value:
            paths.extend(_iter_metadata_paths(item))
    return paths


def _detect_plugin_runtime_platform_from_target_metadata(
    scan_config: dict,
) -> str | None:
    """Detect plugin runtime platform from target snapshot metadata."""
    if not isinstance(scan_config, dict):
        return None

    snapshot = scan_config.get("target_snapshot")
    metadata = {}
    if isinstance(snapshot, dict):
        metadata = snapshot.get("metadata_json") or {}
    search_roots = [scan_config]
    if isinstance(snapshot, dict):
        search_roots.append(snapshot)
    if isinstance(metadata, dict):
        search_roots.append(metadata)

    normalized_paths = {
        path.strip().replace("\\", "/").strip("/")
        for root in search_roots
        for path in _iter_metadata_paths(root)
        if isinstance(path, str) and path.strip()
    }
    basenames = {os.path.basename(path) for path in normalized_paths}

    if ".claude-plugin/plugin.json" in normalized_paths:
        return "claude-code"
    if "gemini-extension.json" in basenames or any(
        path == ".gemini/extensions" or path.startswith(".gemini/extensions/")
        for path in normalized_paths
    ):
        return "gemini"
    if "plugin.yaml" in basenames:
        return "hermes"
    if "openclaw.plugin.json" in basenames or any(
        path == ".cursor-plugin" or path.startswith(".cursor-plugin/")
        for path in normalized_paths
    ):
        return "openclaw"
    return None


def _sandbox_platform_source(
    target_type: str,
    requested_platform: str | None,
    configured_platform: str | None,
    detected_manifest_platform: str | None,
) -> str:
    normalized_target_type = (target_type or "").strip().lower()
    if normalize_platform(requested_platform):
        return "requested"
    if normalize_platform(configured_platform):
        return "configured"
    if normalized_target_type == "plugin" and normalize_platform(
        detected_manifest_platform
    ):
        return "detected"
    return "default"


def _normalize_sandbox_scan_config(
    db: Session,
    target_type: str,
    scan_config: dict,
    requested_platform: str | None = None,
    requested_profile_id: str | None = None,
) -> dict:
    """Persist resolved sandbox platform and runtime profile choices."""
    del db
    normalized = dict(scan_config or {})
    existing_platform_source = normalized.get(
        "plugin_runtime_platform_source"
    ) or normalized.get("sandbox_platform_source")
    configured_platform = (
        normalized.get("plugin_runtime_platform")
        or normalized.get("sandbox_agent")
        or normalized.get("platform")
    )
    if existing_platform_source == "default":
        configured_platform = None
    detected_platform = _detect_plugin_runtime_platform_from_target_metadata(normalized)
    platform_source = _sandbox_platform_source(
        target_type,
        requested_platform,
        configured_platform,
        detected_platform,
    )
    try:
        platform = resolve_sandbox_platform(
            target_type,
            requested_platform,
            configured_platform,
            detected_platform,
        )
    except SandboxPlatformError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    profiles_value = get_setting("sandbox_runtime_profiles", "[]") or []
    requested_id = requested_profile_id or normalized.get("sandbox_runtime_profile_id")
    try:
        profile = resolve_runtime_profile(
            profiles_value,
            target_type,
            platform,
            requested_id,
        )
    except SandboxRuntimeProfileError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    normalized["plugin_runtime_platform"] = platform
    normalized["sandbox_agent"] = platform
    normalized["plugin_runtime_platform_source"] = platform_source
    normalized["sandbox_platform_source"] = platform_source
    normalized["sandbox_runtime_profile_id"] = profile.id
    return normalized


def _attachment_mode(
    mode: str | None,
    manual_config: dict | None,
) -> str:
    resolved = mode or ("manual" if manual_config else "detected")
    if resolved not in {"detected", "manual", "disabled"}:
        raise HTTPException(400, "Invalid attached_config_mode")
    return resolved


def _refresh_target_metadata(target: AgentScanTarget, user) -> None:
    metadata = dict(target.metadata_json or {})
    source_binding = dict(metadata.get("source_binding") or {})
    source_subdir = source_binding.get("source_subdir")
    effective_source_label = build_effective_source_label(
        source_type=target.source_type,
        source_value=target.source_value,
        git_ref=source_binding.get("git_ref"),
        source_subdir=source_subdir,
    )
    template = metadata.get("mcp_config_template")
    if target.source_type == "mcp_config":
        try:
            template = json.loads(target.source_value)
        except (TypeError, json.JSONDecodeError):
            template = None

    refreshed = normalize_target_metadata(
        name=target.name,
        owner_scope=_owner_scope(user),
        target_type=target.target_type,
        source_type=target.source_type,
        source_value=target.source_value,
        source_subdir=source_subdir,
        effective_source_label=effective_source_label,
        start_cmd=target.start_cmd,
        credential_profile_id=metadata.get("credential_profile_id"),
        secret_bindings=metadata.get("secret_bindings"),
        mcp_config_template=template,
        mcp_config_redacted=metadata.get("mcp_config_redacted"),
        existing=metadata,
    )
    if metadata.get("allowed_hosts") is not None:
        refreshed["allowed_hosts"] = metadata.get("allowed_hosts")
    if metadata.get("runtime", {}).get("env_keys") is not None:
        refreshed.setdefault("runtime", {})["env_keys"] = metadata["runtime"][
            "env_keys"
        ]
    if metadata.get("runtime", {}).get("attached_mcp_config") is not None:
        refreshed.setdefault("runtime", {})["attached_mcp_config"] = metadata[
            "runtime"
        ]["attached_mcp_config"]
    if source_binding.get("mcp_config_redacted") is not None:
        refreshed.setdefault("source_binding", {})["mcp_config_redacted"] = (
            source_binding["mcp_config_redacted"]
        )
    if target.source_hash:
        refreshed.setdefault("source_binding", {})["source_hash"] = target.source_hash
    target.metadata_json = refreshed


def _import_mcp_config_target(
    db: Session,
    config_json: str,
    user,
    provided_bindings: dict[str, str] | None = None,
) -> dict:
    from backend.agent_scan.mcp_import import import_mcp_config
    from backend.api.credentials import _validate_secret_refs

    _validate_secret_refs(provided_bindings or {}, user, db=db)
    try:
        imported = import_mcp_config(
            db,
            config_json,
            user,
            provided_bindings=provided_bindings or {},
            commit=False,
            allow_private_http=_agent_sandbox_private_mcp_http_enabled(),
        )
    except (AgentScanVaultError, ValueError) as exc:
        raise HTTPException(400, str(exc)) from exc
    missing = imported.get("missing_bindings") or []
    if missing:
        raise HTTPException(
            400,
            "Missing MCP secret bindings: " + ", ".join(sorted(missing)),
        )
    return imported


def _apply_imported_mcp_config(target: AgentScanTarget, imported: dict) -> None:
    target.source_type = "mcp_config"
    target.source_value = json.dumps(imported["template"])
    target.source_hash = hashlib.sha256(target.source_value.encode()).hexdigest()
    metadata = dict(target.metadata_json or {})
    metadata["credential_profile_id"] = imported["credential_profile_id"]
    metadata["secret_bindings"] = imported["secret_bindings"]
    metadata["mcp_config_template"] = imported["template"]
    metadata["mcp_config_redacted"] = imported["redacted_config"]
    metadata["allowed_hosts"] = imported["allowed_hosts"]
    target.metadata_json = metadata


def _mcp_config_requires_import(config_json: str) -> bool:
    from backend.agent_scan.mcp_import import import_mcp_config_preview

    try:
        config = json.loads(config_json)
        preview = import_mcp_config_preview(
            config,
            allow_private_http=_agent_sandbox_private_mcp_http_enabled(),
        )
    except (TypeError, ValueError, json.JSONDecodeError):
        return False
    return preview.get("template") != config


def _agent_sandbox_private_mcp_http_enabled() -> bool:
    value = (
        str(get_setting("agent_sandbox_allow_private_mcp_http", "false") or "false")
        .strip()
        .lower()
    )
    return value in {"1", "true", "yes", "on"}


def _validate_remote_mcp_address_for_request(address: str) -> str:
    parsed = urlparse(address or "")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise CredentialResolutionError("MCP address must be an HTTP/S URL")
    ensure_remote_http_url_safe(
        address,
        allowed_hosts=[host],
        allow_private_http=_agent_sandbox_private_mcp_http_enabled(),
    )
    return address


def _validate_target_source_for_create(
    req: CreateTargetRequest,
    db: Session,
    user,
) -> None:
    """Validate create-target source fields before persisting."""
    if req.source_type == "url":
        try:
            ensure_remote_host_safe(req.source_value)
        except CredentialResolutionError as exc:
            raise HTTPException(400, str(exc)) from exc
        return

    if req.source_type == "mcp_address":
        try:
            _validate_remote_mcp_address_for_request(req.source_value)
        except CredentialResolutionError as exc:
            raise HTTPException(400, str(exc)) from exc
        return


def _validate_target_source_for_patch(
    target: AgentScanTarget,
    db: Session,
    user,
) -> None:
    """Reuse create-target source validation after a patch mutates fields."""
    if target.source_type == "url":
        try:
            ensure_remote_host_safe(target.source_value)
        except CredentialResolutionError as exc:
            raise HTTPException(400, str(exc)) from exc
        return

    if target.source_type == "mcp_address":
        try:
            _validate_remote_mcp_address_for_request(target.source_value)
        except CredentialResolutionError as exc:
            raise HTTPException(400, str(exc)) from exc
        return

    if target.source_type != "mcp_config":
        return

    from backend.agent_scan.mcp_config import (
        extract_placeholders,
        validate_mcp_config_hosts,
        validate_mcp_config_remote_hosts,
        validate_mcp_config_template,
    )
    from backend.api.credentials import (
        _check_credential_owner,
        _validate_secret_refs,
    )
    from backend.db.models import CredentialProfile

    metadata = dict(target.metadata_json or {})
    try:
        template = json.loads(target.source_value)
    except (TypeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "Invalid MCP config JSON") from exc

    profile = None
    profile_id = metadata.get("credential_profile_id")
    if profile_id:
        profile = db.query(CredentialProfile).filter_by(id=profile_id).first()
        if not profile:
            raise HTTPException(400, "Credential profile not found")
        _check_credential_owner(profile, user)
        _validate_secret_refs(profile.secret_refs or {}, user, db=db)

    profile_secret_refs = (profile.secret_refs if profile else {}) or {}
    metadata_secret_bindings = metadata.get("secret_bindings") or {}
    effective_secret_bindings = {
        **profile_secret_refs,
        **metadata_secret_bindings,
    }
    has_unresolved_secrets = extract_placeholders(template) or metadata_secret_bindings
    if has_unresolved_secrets and not profile:
        raise HTTPException(
            400,
            "credential_profile_id is required for MCP config secrets",
        )

    try:
        redacted = validate_mcp_config_template(
            template,
            effective_secret_bindings,
        )
        validate_mcp_config_remote_hosts(
            template,
            allowed_hosts=profile.allowed_hosts if profile else None,
            allow_private_http=_agent_sandbox_private_mcp_http_enabled(),
        )
        if profile:
            validate_mcp_config_hosts(template, profile.allowed_hosts or [])
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    metadata["mcp_config_template"] = template
    metadata["mcp_config_redacted"] = redacted
    target.metadata_json = metadata


def _apply_target_patch(
    target: AgentScanTarget,
    patch: TargetPatchRequest,
    db: Session,
    user,
) -> None:
    effective_source_type = patch.source_type or target.source_type
    if patch.mcp_config_json is not None:
        effective_source_type = "mcp_config"
    elif patch.uploaded_archive_path:
        effective_source_type = "archive"
    git_ref_provided = _request_field_was_set(patch, "git_ref")
    git_ref = _normalize_git_ref(patch.git_ref) if git_ref_provided else None
    handled_attached_config = False
    handled_mcp_config_import = False

    if patch.metadata_json is not None:
        raise HTTPException(
            400,
            "metadata_json patching is not supported; use dedicated fields",
        )
    if patch.source_type is not None and patch.source_type not in VALID_SOURCE_TYPES:
        raise HTTPException(400, "Invalid source_type")
    source_patch_requested = any(
        _request_field_was_set(patch, field_name)
        for field_name in (
            "source_type",
            "source_value",
            "mcp_config_json",
            "uploaded_archive_path",
        )
    )
    if source_patch_requested:
        try:
            validate_target_source_pair(target.target_type, effective_source_type)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    if (
        effective_source_type == "archive"
        and not patch.uploaded_archive_path
        and patch.mcp_config_json is None
        and (patch.source_value is not None or target.source_type != "archive")
    ):
        raise HTTPException(
            400,
            "Archive patches must use uploaded_archive_path",
        )

    if patch.name is not None:
        target.name = patch.name
    if patch.source_type is not None:
        target.source_type = patch.source_type

    if patch.mcp_config_json is not None:
        imported = _import_mcp_config_target(
            db,
            json.dumps(patch.mcp_config_json),
            user,
            provided_bindings=patch.secret_bindings,
        )
        _apply_imported_mcp_config(target, imported)
        handled_mcp_config_import = True
    elif patch.uploaded_archive_path:
        archive_path = _resolve_uploaded_archive_path(
            patch.uploaded_archive_path,
            user,
            db,
        )
        if not os.path.exists(archive_path):
            raise HTTPException(404, "Archive not found")

        from backend.agent_scan.archive_inspector import inspect_archive
        from backend.agent_scan.archive_runtime import (
            build_attached_mcp_runtime,
            put_attached_mcp_runtime,
        )

        try:
            inspected = inspect_archive(archive_path)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        target.source_type = "archive"
        target.source_value = archive_path
        target.source_hash = inspected.source_hash
        metadata = dict(target.metadata_json or {})
        runtime = dict(metadata.get("runtime") or {})
        runtime["start_cmd_candidates"] = inspected.start_cmd_candidates
        runtime["env_keys"] = inspected.env_keys
        metadata["runtime"] = runtime
        source_binding = dict(metadata.get("source_binding") or {})
        source_binding["source_hash"] = inspected.source_hash
        source_binding["origin_name"] = inspected.origin_name
        source_binding["type_evidence"] = inspected.type_evidence
        source_binding["mcp_config_redacted"] = inspected.mcp_config_redacted
        metadata["source_binding"] = source_binding
        mode = _attachment_mode(
            patch.attached_config_mode,
            patch.attached_mcp_config_json,
        )
        attached_config = None
        if mode != "disabled":
            attached_config = (
                patch.attached_mcp_config_json or inspected.mcp_config_template
            )
        if target.target_type == "mcp" and attached_config:
            from backend.api.credentials import _validate_secret_refs

            _validate_secret_refs(
                patch.attached_secret_bindings or {},
                user,
                db=db,
            )
            try:
                runtime = build_attached_mcp_runtime(
                    db,
                    attached_config,
                    user,
                    mode=("manual" if patch.attached_mcp_config_json else "detected"),
                    provided_bindings=patch.attached_secret_bindings or {},
                    allow_private_http=(_agent_sandbox_private_mcp_http_enabled()),
                )
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
            metadata = put_attached_mcp_runtime(metadata, runtime)
            handled_attached_config = True
        elif mode == "disabled":
            metadata = put_attached_mcp_runtime(metadata, None)
            handled_attached_config = True
        target.metadata_json = metadata
    elif (
        effective_source_type == "mcp_config"
        and patch.source_value is not None
        and patch.credential_profile_id is None
        and (
            not (target.metadata_json or {}).get("credential_profile_id")
            or _mcp_config_requires_import(patch.source_value)
        )
    ):
        imported = _import_mcp_config_target(
            db,
            patch.source_value,
            user,
            provided_bindings=patch.secret_bindings,
        )
        _apply_imported_mcp_config(target, imported)
        handled_mcp_config_import = True
    elif patch.source_value is not None:
        target.source_value = patch.source_value
        target.source_hash = hashlib.sha256(target.source_value.encode()).hexdigest()

    if git_ref_provided:
        metadata = dict(target.metadata_json or {})
        source_binding = dict(metadata.get("source_binding") or {})
        if git_ref:
            source_binding["git_ref"] = git_ref
            source_binding["version_label"] = git_ref
        else:
            source_binding.pop("git_ref", None)
            source_binding.pop("version_label", None)
        metadata["source_binding"] = source_binding
        target.metadata_json = metadata

    source_subdir_provided = _request_field_was_set(patch, "source_subdir")
    metadata = dict(target.metadata_json or {})
    source_binding = dict(metadata.get("source_binding") or {})
    try:
        source_subdir = normalize_source_subdir(
            patch.source_subdir
            if source_subdir_provided
            else source_binding.get("source_subdir")
        )
        validate_source_subdir_allowed_for_source_type(
            target.source_type,
            source_subdir,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    source_binding["source_subdir"] = source_subdir
    source_binding["effective_source_label"] = build_effective_source_label(
        source_type=target.source_type,
        source_value=target.source_value,
        git_ref=source_binding.get("git_ref"),
        source_subdir=source_subdir,
    )
    metadata["source_binding"] = source_binding
    target.metadata_json = metadata

    if (
        not handled_attached_config
        and patch.attached_config_mode == "disabled"
        and patch.attached_mcp_config_json is None
    ):
        from backend.agent_scan.archive_runtime import put_attached_mcp_runtime

        target.metadata_json = put_attached_mcp_runtime(
            target.metadata_json or {},
            None,
        )

    if not handled_attached_config and patch.attached_mcp_config_json is not None:
        from backend.agent_scan.archive_runtime import (
            build_attached_mcp_runtime,
            put_attached_mcp_runtime,
        )
        from backend.api.credentials import _validate_secret_refs

        _validate_secret_refs(
            patch.attached_secret_bindings or {},
            user,
            db=db,
        )
        try:
            runtime = build_attached_mcp_runtime(
                db,
                patch.attached_mcp_config_json,
                user,
                mode=patch.attached_config_mode or "manual",
                provided_bindings=patch.attached_secret_bindings or {},
                allow_private_http=(_agent_sandbox_private_mcp_http_enabled()),
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        target.metadata_json = put_attached_mcp_runtime(
            target.metadata_json or {},
            runtime,
        )

    if patch.start_cmd is not None:
        target.start_cmd = None if patch.start_cmd == "" else patch.start_cmd

    if patch.credential_profile_id is not None:
        from backend.api.credentials import (
            _check_credential_owner,
            _validate_secret_refs,
        )
        from backend.db.models import CredentialProfile

        profile = (
            db.query(CredentialProfile)
            .filter_by(id=patch.credential_profile_id)
            .first()
        )
        if not profile:
            raise HTTPException(400, "Credential profile not found")
        _check_credential_owner(profile, user)
        _validate_secret_refs(profile.secret_refs or {}, user, db=db)
        metadata = dict(target.metadata_json or {})
        metadata["credential_profile_id"] = patch.credential_profile_id
        target.metadata_json = metadata

    if patch.secret_bindings is not None and not handled_mcp_config_import:
        from backend.api.credentials import _validate_secret_refs

        _validate_secret_refs(patch.secret_bindings, user, db=db)
        metadata = dict(target.metadata_json or {})
        metadata["secret_bindings"] = patch.secret_bindings
        target.metadata_json = metadata

    if target.source_type != "archive" and target.source_value:
        target.source_hash = hashlib.sha256(target.source_value.encode()).hexdigest()
    _validate_target_source_for_patch(target, db, user)
    _refresh_target_metadata(target, user)


@router.post("/targets", dependencies=[Depends(require_module_http_access("agent_scan"))])
def create_target(
    req: CreateTargetRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Create a scan target."""
    _require_agent_scan_access(db, user)
    try:
        req.target_type = validate_target_type(req.target_type)
        req.source_type = validate_source_type(req.source_type)
        validate_target_source_pair(req.target_type, req.source_type)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    metadata: dict[str, object] = {}
    credential_profile = None
    credential_profile_id = req.credential_profile_id
    inspected_archive = None
    source_value = req.source_value
    source_hash_value = hashlib.sha256(req.source_value.encode()).hexdigest()
    git_ref = _normalize_git_ref(req.git_ref)
    try:
        source_subdir = normalize_source_subdir(req.source_subdir)
        validate_source_subdir_allowed_for_source_type(
            req.source_type,
            source_subdir,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    _validate_target_source_for_create(req, db, user)
    if credential_profile_id is None and req.source_type == "url":
        matched_profile = _find_git_https_profile_for_source(
            db,
            user,
            req.source_value,
        )
        if matched_profile:
            credential_profile_id = matched_profile.id
            credential_profile = matched_profile
            metadata["credential_profile_id"] = matched_profile.id
            metadata["credential_profile_auto_matched"] = True

    if credential_profile_id and credential_profile is None:
        from backend.api.credentials import (
            _check_credential_owner,
            _validate_secret_refs,
        )

        profile = (
            db.query(CredentialProfile).filter_by(id=credential_profile_id).first()
        )
        if not profile:
            raise HTTPException(400, "Credential profile not found")
        _check_credential_owner(profile, user)
        _validate_secret_refs(profile.secret_refs or {}, user, db=db)
        credential_profile = profile
        metadata["credential_profile_id"] = credential_profile_id
        _validate_secret_refs(req.secret_bindings or {}, user, db=db)
    elif credential_profile and credential_profile_id:
        from backend.api.credentials import _validate_secret_refs

        _validate_secret_refs(
            credential_profile.secret_refs or {},
            user,
            db=db,
        )
        _validate_secret_refs(req.secret_bindings or {}, user, db=db)
    elif req.secret_bindings:
        from backend.api.credentials import _validate_secret_refs

        _validate_secret_refs(req.secret_bindings, user, db=db)

    if req.secret_bindings:
        metadata["secret_bindings"] = req.secret_bindings

    if req.source_type == "mcp_config":
        from backend.agent_scan.mcp_config import (
            extract_placeholders,
            validate_mcp_config_hosts,
            validate_mcp_config_remote_hosts,
            validate_mcp_config_template,
        )

        try:
            template = json.loads(req.source_value)
        except json.JSONDecodeError as exc:
            raise HTTPException(400, "Invalid MCP config JSON") from exc

        if credential_profile is None:
            imported = _import_mcp_config_target(
                db,
                req.source_value,
                user,
                provided_bindings=req.secret_bindings,
            )
            source_value = json.dumps(imported["template"])
            source_hash_value = hashlib.sha256(source_value.encode()).hexdigest()
            metadata["credential_profile_id"] = imported["credential_profile_id"]
            metadata["secret_bindings"] = imported["secret_bindings"]
            metadata["mcp_config_template"] = imported["template"]
            metadata["mcp_config_redacted"] = imported["redacted_config"]
            metadata["allowed_hosts"] = imported["allowed_hosts"]
        else:
            profile_secret_refs = (
                credential_profile.secret_refs if credential_profile else {}
            ) or {}
            effective_secret_bindings = {
                **profile_secret_refs,
                **(req.secret_bindings or {}),
            }
            placeholders = extract_placeholders(template)
            if (placeholders or req.secret_bindings) and not credential_profile:
                raise HTTPException(
                    400,
                    "credential_profile_id is required for MCP config secrets",
                )
            try:
                redacted = validate_mcp_config_template(
                    template,
                    effective_secret_bindings,
                )
                validate_mcp_config_remote_hosts(
                    template,
                    allowed_hosts=(
                        credential_profile.allowed_hosts if credential_profile else None
                    ),
                    allow_private_http=(_agent_sandbox_private_mcp_http_enabled()),
                )
                if credential_profile:
                    validate_mcp_config_hosts(
                        template,
                        credential_profile.allowed_hosts or [],
                    )
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc

            metadata["mcp_config_template"] = template
            metadata["mcp_config_redacted"] = redacted
            metadata["secret_bindings"] = req.secret_bindings or {}

    if req.source_type == "archive":
        from backend.agent_scan.archive_inspector import inspect_archive
        from backend.agent_scan.archive_runtime import (
            build_attached_mcp_runtime,
            put_attached_mcp_runtime,
        )

        archive_path = _resolve_uploaded_archive_path(req.source_value, user, db)
        if not os.path.exists(archive_path):
            raise HTTPException(404, "Archive not found")
        try:
            inspected_archive = inspect_archive(archive_path)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

        source_value = archive_path
        source_hash_value = inspected_archive.source_hash
        source_binding = dict(metadata.get("source_binding") or {})
        source_binding.update(
            {
                "type_evidence": inspected_archive.type_evidence,
                "source_hash": inspected_archive.source_hash,
                "origin_name": inspected_archive.origin_name,
                "mcp_config_redacted": inspected_archive.mcp_config_redacted,
            }
        )
        metadata["source_binding"] = source_binding
        runtime_meta = dict(metadata.get("runtime") or {})
        runtime_meta["start_cmd_candidates"] = inspected_archive.start_cmd_candidates
        runtime_meta["env_keys"] = inspected_archive.env_keys
        metadata["runtime"] = runtime_meta

        mode = _attachment_mode(
            req.attached_config_mode,
            req.attached_mcp_config_json,
        )
        attached_config = None
        if mode != "disabled":
            attached_config = (
                req.attached_mcp_config_json or inspected_archive.mcp_config_template
            )
        if req.target_type == "mcp" and attached_config:
            from backend.api.credentials import _validate_secret_refs

            _validate_secret_refs(
                req.attached_secret_bindings or {},
                user,
                db=db,
            )
            try:
                runtime = build_attached_mcp_runtime(
                    db,
                    attached_config,
                    user,
                    mode=("manual" if req.attached_mcp_config_json else "detected"),
                    provided_bindings=req.attached_secret_bindings or {},
                    allow_private_http=(_agent_sandbox_private_mcp_http_enabled()),
                )
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
            metadata = put_attached_mcp_runtime(metadata, runtime)

    effective_source_label = build_effective_source_label(
        source_type=req.source_type,
        source_value=source_value,
        git_ref=git_ref,
        source_subdir=source_subdir,
    )
    metadata = normalize_target_metadata(
        name=req.name,
        owner_scope=(
            f"user:{getattr(user, 'username', None)}"
            if getattr(user, "username", None)
            else f"user:{getattr(user, 'id', 'unknown')}"
        ),
        target_type=req.target_type,
        source_type=req.source_type,
        source_value=source_value,
        git_ref=git_ref,
        source_subdir=source_subdir,
        effective_source_label=effective_source_label,
        start_cmd=req.start_cmd,
        credential_profile_id=credential_profile_id,
        secret_bindings=metadata.get("secret_bindings"),
        mcp_config_template=metadata.get("mcp_config_template"),
        mcp_config_redacted=metadata.get("mcp_config_redacted"),
        existing=metadata,
    )
    if inspected_archive:
        metadata.setdefault("source_binding", {}).update(
            {
                "source_hash": inspected_archive.source_hash,
                "origin_name": inspected_archive.origin_name,
                "mcp_config_redacted": inspected_archive.mcp_config_redacted,
            }
        )
        runtime_meta = metadata.setdefault("runtime", {})
        runtime_meta["start_cmd_candidates"] = inspected_archive.start_cmd_candidates
        runtime_meta["env_keys"] = inspected_archive.env_keys

    target = AgentScanTarget(
        name=req.name,
        target_type=req.target_type,
        source_type=req.source_type,
        source_value=source_value,
        source_hash=source_hash_value,
        start_cmd=req.start_cmd,
        metadata_json=metadata or None,
        created_by=user.id,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    audit_logger.log(
        action="agent_scan_target_create",
        user=user,
        resource_type="agent_scan_target",
        resource_id=str(target.id),
        details={"name": req.name},
    )
    return {"id": target.id, "name": target.name}


@router.post("/mcp-config/validate", dependencies=[Depends(require_module_http_access("agent_scan"))])
def validate_mcp_config(
    req: dict,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Validate an unresolved MCP config template without resolving secrets."""
    _require_agent_scan_access(db, user)

    from backend.agent_scan.mcp_config import (
        extract_placeholders,
        validate_mcp_config_hosts,
        validate_mcp_config_remote_hosts,
        validate_mcp_config_template,
    )

    config = req.get("config") or {}
    secret_bindings = req.get("secret_bindings") or {}
    profile_id = req.get("credential_profile_id")
    credential_profile = None

    if profile_id:
        from backend.api.credentials import _check_credential_owner
        from backend.db.models import CredentialProfile

        credential_profile = (
            db.query(CredentialProfile).filter_by(id=profile_id).first()
        )
        if not credential_profile:
            raise HTTPException(400, "Credential profile not found")
        _check_credential_owner(credential_profile, user)
        secret_bindings = {
            **((credential_profile.secret_refs or {})),
            **secret_bindings,
        }

    if secret_bindings:
        from backend.api.credentials import _validate_secret_refs

        _validate_secret_refs(secret_bindings, user, db=db)

    try:
        if not credential_profile:
            from backend.agent_scan.mcp_import import import_mcp_config_preview

            preview = import_mcp_config_preview(
                config,
                allow_private_http=_agent_sandbox_private_mcp_http_enabled(),
            )
            missing = [
                name
                for name in preview.get("missing_bindings", [])
                if name not in secret_bindings
            ]
            if missing:
                raise ValueError(
                    "Missing secret binding for " + ", ".join(sorted(missing))
                )
            return {
                "ok": True,
                "redacted": preview["redacted_config"],
                "template": preview["template"],
                "missing_bindings": [],
            }
        placeholders = extract_placeholders(config)
        if (placeholders or secret_bindings) and not credential_profile:
            raise ValueError("credential_profile_id is required for MCP config secrets")
        redacted = validate_mcp_config_template(config, secret_bindings)
        validate_mcp_config_remote_hosts(
            config,
            allowed_hosts=(
                credential_profile.allowed_hosts if credential_profile else None
            ),
            allow_private_http=_agent_sandbox_private_mcp_http_enabled(),
        )
        if credential_profile:
            validate_mcp_config_hosts(
                config,
                credential_profile.allowed_hosts or [],
            )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"ok": True, "redacted": redacted}


@router.post("/import/mcp-config", dependencies=[Depends(require_module_http_access("agent_scan"))])
def import_mcp_config_endpoint(
    req: McpConfigImportRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Import pasted MCP config JSON into a vault-backed runtime profile."""
    _require_agent_scan_access(db, user)

    from backend.agent_scan.mcp_import import (
        McpConfigImportError,
        import_mcp_config,
    )
    from backend.services.agent_scan_vault import AgentScanVaultError

    try:
        return import_mcp_config(
            db,
            req.config_json,
            user,
            allow_private_http=_agent_sandbox_private_mcp_http_enabled(),
        )
    except AgentScanVaultError as exc:
        raise HTTPException(400, str(exc)) from exc
    except McpConfigImportError as exc:
        raise HTTPException(400, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/import/archive-inspect", dependencies=[Depends(require_module_http_access("agent_scan"))])
def archive_inspect(
    req: ArchiveInspectRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Inspect an uploaded archive without executing code."""
    from backend.agent_scan.archive_inspector import inspect_archive
    from backend.agent_scan.archive_runtime import preview_detected_mcp_config

    _require_agent_scan_access(db, user)
    archive_path = _resolve_uploaded_archive_path(req.archive_path, user, db)
    if not os.path.exists(archive_path):
        raise HTTPException(404, "Archive not found")
    try:
        result = inspect_archive(archive_path)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    detected = preview_detected_mcp_config(
        result.mcp_config_template,
        allow_private_http=_agent_sandbox_private_mcp_http_enabled(),
    )
    return {
        "ok": True,
        "source_hash": result.source_hash,
        "origin_name": result.origin_name,
        "mcp_config_redacted": result.mcp_config_redacted,
        "has_mcp_config": bool(result.mcp_config_template),
        "suggested_type": result.suggested_type,
        "type_evidence": result.type_evidence,
        "detected_mcp_config": detected,
        "start_cmd_candidates": result.start_cmd_candidates,
        "env_keys": result.env_keys,
    }


@router.get("/targets")
def list_targets(db: Session = Depends(get_db), user=Depends(get_current_user)):
    _require_agent_scan_access(db, user)
    q = db.query(AgentScanTarget)
    if not _is_agent_scan_admin(db, user):
        q = q.filter(AgentScanTarget.created_by == user.id)
    targets = q.order_by(AgentScanTarget.created_at.desc()).all()
    return [
        {
            "id": t.id,
            "name": t.name,
            "target_type": t.target_type,
            "source_type": t.source_type,
            "created_at": format_beijing_datetime(t.created_at),
            **_target_source_response_fields(t),
        }
        for t in targets
    ]


def _fp_memory_response(
    memory: AgentScanFalsePositiveMemory,
) -> dict[str, Any]:
    return {
        "id": memory.id,
        "target_id": memory.target_id,
        "target_type": memory.target_type,
        "skill_id": memory.skill_id,
        "skill_key": memory.skill_key,
        "source": memory.source,
        "rule_id": memory.rule_id,
        "category": memory.category,
        "normalized_file_path": memory.normalized_file_path,
        "finding_fingerprint": memory.finding_fingerprint,
        "matched_text_hash": memory.matched_text_hash,
        "signature_hash": memory.signature_hash,
        "signature_version": memory.signature_version,
        "title": memory.title,
        "reason": memory.reason,
        "applies_when": memory.applies_when,
        "still_report_when": memory.still_report_when,
        "source_task_id": memory.source_task_id,
        "source_run_id": memory.source_run_id,
        "source_finding_id": memory.source_finding_id,
        "created_by": memory.created_by,
        "status": memory.status,
        "deactivated_by": memory.deactivated_by,
        "deactivated_reason": memory.deactivated_reason,
        "created_at": format_beijing_datetime(memory.created_at),
        "updated_at": format_beijing_datetime(memory.updated_at),
        "deactivated_at": format_beijing_datetime(memory.deactivated_at),
        "last_matched_at": format_beijing_datetime(memory.last_matched_at),
        "match_count": memory.match_count,
    }


@router.get("/targets/{target_id}/fp-memories")
def list_target_fp_memories(
    target_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    target = db.query(AgentScanTarget).filter_by(id=target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    _check_target_owner(target, user, db)
    memories = (
        db.query(AgentScanFalsePositiveMemory)
        .filter(AgentScanFalsePositiveMemory.target_id == target.id)
        .order_by(
            AgentScanFalsePositiveMemory.updated_at.desc(),
            AgentScanFalsePositiveMemory.id.desc(),
        )
        .all()
    )
    return [_fp_memory_response(memory) for memory in memories]


@router.get("/targets/{target_id}/fp-memories/{memory_id}")
def get_target_fp_memory(
    target_id: int,
    memory_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    target = db.query(AgentScanTarget).filter_by(id=target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    _check_target_owner(target, user, db)
    memory = (
        db.query(AgentScanFalsePositiveMemory)
        .filter(
            AgentScanFalsePositiveMemory.id == memory_id,
            AgentScanFalsePositiveMemory.target_id == target.id,
        )
        .first()
    )
    if not memory:
        raise HTTPException(404, "Target false-positive memory not found")
    return _fp_memory_response(memory)


@router.patch("/targets/{target_id}/fp-memories/{memory_id}", dependencies=[Depends(require_module_http_access("agent_scan"))])
def update_target_fp_memory(
    target_id: int,
    memory_id: int,
    req: AgentScanFpMemoryPatchRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    target = db.query(AgentScanTarget).filter_by(id=target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    _check_target_owner(target, user, db)
    memory = (
        db.query(AgentScanFalsePositiveMemory)
        .filter(
            AgentScanFalsePositiveMemory.id == memory_id,
            AgentScanFalsePositiveMemory.target_id == target.id,
        )
        .first()
    )
    if not memory:
        raise HTTPException(404, "Target false-positive memory not found")

    reason = req.reason.strip() if req.reason is not None else None
    if _request_field_was_set(req, "reason") and not reason:
        raise HTTPException(
            422,
            "False-positive memory reason cannot be blank",
        )
    changed_fields: list[str] = []
    old_status = memory.status
    now = datetime.utcnow()
    try:
        if reason is not None:
            memory.reason = reason
            changed_fields.append("reason")
        if _request_field_was_set(req, "applies_when"):
            memory.applies_when = req.applies_when
            changed_fields.append("applies_when")
        if _request_field_was_set(req, "still_report_when"):
            memory.still_report_when = req.still_report_when
            changed_fields.append("still_report_when")
        if req.status == "active":
            memory.status = "active"
            memory.deactivated_by = None
            memory.deactivated_reason = None
            memory.deactivated_at = None
            changed_fields.append("status")
        elif req.status == "inactive":
            memory.status = "inactive"
            if old_status != "inactive":
                memory.deactivated_by = getattr(user, "id", None)
                memory.deactivated_reason = reason or memory.reason
                memory.deactivated_at = now
            changed_fields.append("status")
        memory.updated_at = now
        db.commit()
        db.refresh(memory)
    except Exception:
        db.rollback()
        raise

    audit_logger.log(
        action="agent_scan_fp_memory_update",
        user=user,
        resource_type="agent_scan_fp_memory",
        resource_id=str(memory.id),
        details={
            "target_id": target.id,
            "memory_id": memory.id,
            "old_status": old_status,
            "new_status": memory.status,
            "changed_fields": changed_fields,
        },
    )
    return _fp_memory_response(memory)


@router.get("/targets/{target_id}")
def get_target(
    target_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)
):
    target = db.query(AgentScanTarget).filter_by(id=target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    _check_target_owner(target, user, db)
    return {
        "id": target.id,
        "name": target.name,
        "target_type": target.target_type,
        "source_type": target.source_type,
        "source_value": target.source_value,
        "source_hash": target.source_hash,
        "start_cmd": target.start_cmd,
        "metadata_json": target.metadata_json,
        "created_at": format_beijing_datetime(target.created_at),
        **_target_source_response_fields(target),
    }


@router.patch("/targets/{target_id}", dependencies=[Depends(require_module_http_access("agent_scan"))])
@router.put("/targets/{target_id}", dependencies=[Depends(require_module_http_access("agent_scan"))])
def update_target(
    target_id: int,
    req: TargetPatchRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    target = db.query(AgentScanTarget).filter_by(id=target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    _check_target_owner(target, user, db)
    try:
        _apply_target_patch(target, req, db, user)
    except HTTPException:
        db.rollback()
        raise
    db.commit()
    db.refresh(target)
    audit_logger.log(
        action="agent_scan_target_update",
        user=user,
        resource_type="agent_scan_target",
        resource_id=str(target.id),
        details={},
    )
    return {"id": target.id, "name": target.name}


@router.post("/upload", dependencies=[Depends(require_module_http_access("agent_scan"))])
async def upload_archive(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Upload a zip/tar archive for scanning. Returns the saved file path."""
    _require_agent_scan_access(db, user)
    if not file.filename:
        raise HTTPException(400, "No filename provided")

    # Validate extension
    fname = file.filename.lower()
    valid = any(fname.endswith(ext) for ext in ALLOWED_EXTENSIONS)
    if not valid:
        raise HTTPException(
            400, f"Unsupported file type. Allowed: {', '.join(ALLOWED_EXTENSIONS)}"
        )

    # Read and check size
    content = await file.read()
    if len(content) > MAX_UPLOAD_SIZE:
        raise HTTPException(
            400, f"File too large. Max {MAX_UPLOAD_SIZE // 1024 // 1024}MB"
        )

    # Save to the caller's upload scope so archive paths remain user-owned.
    user_upload_dir = _user_upload_dir(user)
    os.makedirs(user_upload_dir, exist_ok=True)
    import hashlib

    file_hash = hashlib.sha256(content).hexdigest()[:12]
    safe_filename = os.path.basename(file.filename)
    safe_name = f"{file_hash}_{safe_filename}"
    dest = os.path.join(user_upload_dir, safe_name)
    with open(dest, "wb") as f:
        f.write(content)

    logger.info(f"Upload saved: {dest} ({len(content)} bytes)")
    return {"file_path": dest, "filename": file.filename, "size": len(content)}


@router.post("/tasks", dependencies=[Depends(require_module_http_access("agent_scan"))])
def create_task(
    req: CreateTaskRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Create and dispatch an agent scan task."""
    _require_agent_scan_access(db, user)
    target = db.query(AgentScanTarget).filter_by(id=req.target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    _check_target_owner(target, user, db)
    if req.project_id is not None:
        _require_associated_project(db, user, req.project_id, editor=True)
    scan_config = dict(req.scan_config or {})
    requires_sandbox = _requires_sandbox_for_scan(target, scan_config)
    try:
        preflight_quota(
            db,
            {"agent_scan": 1},
            context={"entry_point": "agent_scan", "target_id": target.id},
        )
    except LicenseBlocked as exc:
        raise as_http_exception(exc)

    scan_config = _normalize_agent_path_exclude_scan_config(
        target=target,
        req=req,
        scan_config=scan_config,
        request_scan_config=req.scan_config or {},
        previous_scan_config=None,
        is_new_task=True,
    )
    scan_config = _normalize_risk_profile_scan_config(
        req=req,
        scan_config=scan_config,
        request_scan_config=req.scan_config or {},
        previous_scan_config=None,
        is_new_task=True,
    )
    scan_config["target_snapshot"] = target_snapshot(target)
    if requires_sandbox:
        scan_config["sandbox_enabled"] = True
    _reject_ai_agent_sandbox_enabled(
        target_type=target.target_type,
        scan_config=scan_config,
    )
    if scan_config.get("sandbox_enabled"):
        try:
            scan_config = _normalize_sandbox_scan_config(
                db,
                target.target_type,
                scan_config,
            )
        except (SandboxPlatformError, SandboxRuntimeProfileError) as exc:
            raise HTTPException(400, str(exc)) from exc

    try:
        execution_plan = resolve_execution_plan(
            db,
            target_id=target.id,
            task_id=None,
            requested_execution_mode=req.execution_mode,
            force_rescan=req.force_rescan,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    scan_config.pop("agent_scan_baseline_run_id", None)
    if execution_plan.baseline_run_id:
        scan_config["agent_scan_baseline_run_id"] = (
            execution_plan.baseline_run_id
        )
    scan_config["agent_scan_requested_execution_mode"] = (
        execution_plan.requested_execution_mode
    )
    scan_config["agent_scan_execution_mode"] = execution_plan.execution_mode
    scan_config["agent_scan_execution_reason"] = execution_plan.reason

    task = AgentScanTask(
        target_id=target.id,
        project_id=req.project_id,
        scan_mode=req.scan_mode,
        target_type=target.target_type,
        scan_config=scan_config or None,
        created_by=user.id,
    )
    try:
        db.add(task)
        db.flush()
        baseline_run = (
            db.query(AgentScanTaskRun)
            .filter_by(id=execution_plan.baseline_run_id)
            .first()
            if execution_plan.baseline_run_id
            else None
        )
        run = create_task_run(
            db,
            task=task,
            requested_execution_mode=execution_plan.requested_execution_mode,
            execution_mode=execution_plan.execution_mode,
            baseline_run=baseline_run,
            scan_mode=req.scan_mode,
            scan_config=scan_config or None,
            created_by=user.id,
        )
        consume_quota(
            db,
            {"agent_scan": 1},
            reason="scan_create",
            task_type="agent_scan",
            task_ids={"agent_scan": [task.id]},
            request_id=f"agent_scan:{task.id}",
            created_by=user.id,
            metadata={
                "entry_point": "agent_scan",
                "target_type": target.target_type,
            },
        )
        db.commit()
        db.refresh(task)
        db.refresh(run)
    except LicenseBlocked as exc:
        db.rollback()
        raise as_http_exception(exc)
    except Exception:
        db.rollback()
        raise

    # Dispatch Celery task
    from backend.tasks.agent_scan_task import execute_agent_scan_task

    celery_result = execute_agent_scan_task.delay(run.id)
    run.celery_task_id = celery_result.id
    task.celery_task_id = celery_result.id
    db.commit()

    audit_logger.log(
        action="agent_scan_task_create",
        user=user,
        resource_type="agent_scan_task",
        resource_id=str(task.id),
        details={"target_id": target.id, "project_id": task.project_id},
    )
    return {
        "task_id": task.id,
        "run_id": run.id,
        "status": "pending",
        "execution_mode": run.execution_mode,
        "requested_execution_mode": run.requested_execution_mode,
        "baseline_run_id": run.baseline_run_id,
        "message": "Scan dispatched",
    }


@router.post("/tasks/{task_id}/rerun", dependencies=[Depends(require_module_http_access("agent_scan"))])
def rerun_task(
    task_id: int,
    req: RerunTaskRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    old_task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not old_task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(old_task, user, db)
    if old_task.status in {"pending", "running"}:
        raise HTTPException(409, "Cannot rerun an active Agent Scan task")

    target = db.query(AgentScanTarget).filter_by(id=old_task.target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    _check_target_owner(target, user, db)
    try:
        preflight_quota(
            db,
            {"agent_scan": 1},
            context={"entry_point": "agent_scan", "target_id": target.id},
        )
    except LicenseBlocked as exc:
        raise as_http_exception(exc)

    if req.target_patch:
        try:
            _apply_target_patch(target, req.target_patch, db, user)
        except HTTPException:
            db.rollback()
            raise

    scan_config = dict(
        req.scan_config
        if req.scan_config is not None
        else (old_task.scan_config or {})
    )
    scan_config = _normalize_agent_path_exclude_scan_config(
        target=target,
        req=req,
        scan_config=scan_config,
        request_scan_config=req.scan_config or {},
        previous_scan_config=(
            old_task.scan_config
            if isinstance(old_task.scan_config, dict)
            else {}
        ),
        is_new_task=False,
    )
    scan_config = _normalize_risk_profile_scan_config(
        req=req,
        scan_config=scan_config,
        request_scan_config=req.scan_config or {},
        previous_scan_config=(
            old_task.scan_config
            if isinstance(old_task.scan_config, dict)
            else {}
        ),
        is_new_task=False,
    )
    scan_config["target_snapshot"] = target_snapshot(target)
    if _requires_sandbox_for_scan(target, scan_config):
        scan_config["sandbox_enabled"] = True
    _reject_ai_agent_sandbox_enabled(
        target_type=target.target_type,
        scan_config=scan_config,
    )
    if scan_config.get("sandbox_enabled"):
        try:
            scan_config = _normalize_sandbox_scan_config(
                db,
                target.target_type,
                scan_config,
            )
        except (SandboxPlatformError, SandboxRuntimeProfileError) as exc:
            raise HTTPException(400, str(exc)) from exc

    try:
        execution_plan = resolve_execution_plan(
            db,
            target_id=target.id,
            task_id=old_task.id,
            requested_execution_mode=req.execution_mode,
            force_rescan=req.force_rescan,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    scan_config.pop("agent_scan_baseline_run_id", None)
    if execution_plan.baseline_run_id:
        scan_config["agent_scan_baseline_run_id"] = (
            execution_plan.baseline_run_id
        )
    scan_config["agent_scan_requested_execution_mode"] = (
        execution_plan.requested_execution_mode
    )
    scan_config["agent_scan_execution_mode"] = execution_plan.execution_mode
    scan_config["agent_scan_execution_reason"] = execution_plan.reason

    old_task.target_id = target.id
    old_task.status = "pending"
    old_task.scan_mode = req.scan_mode or old_task.scan_mode
    old_task.target_type = target.target_type
    old_task.scan_config = scan_config
    old_task.celery_task_id = None
    old_task.progress = 0
    old_task.started_at = None
    old_task.completed_at = None
    old_task.duration_ms = None
    old_task.error_message = None
    old_task.log_text = None
    old_task.summary = None
    old_task.trust_score = None
    old_task.checklist = None
    old_task.sandbox_enabled = bool(scan_config.get("sandbox_enabled"))
    old_task.sandbox_agent = scan_config.get("sandbox_agent")
    old_task.sandbox_status = None
    old_task.sandbox_result = None
    old_task.sandbox_started_at = None
    old_task.sandbox_completed_at = None
    old_task.sandbox_container_id = None
    try:
        db.add(old_task)
        db.flush()
        baseline_run = (
            db.query(AgentScanTaskRun)
            .filter_by(id=execution_plan.baseline_run_id)
            .first()
            if execution_plan.baseline_run_id
            else None
        )
        run = create_task_run(
            db,
            task=old_task,
            requested_execution_mode=execution_plan.requested_execution_mode,
            execution_mode=execution_plan.execution_mode,
            baseline_run=baseline_run,
            scan_mode=req.scan_mode or old_task.scan_mode,
            scan_config=scan_config,
            created_by=user.id,
        )
        consume_quota(
            db,
            {"agent_scan": 1},
            reason="scan_create",
            task_type="agent_scan",
            task_ids={"agent_scan": [old_task.id]},
            request_id=(
                f"agent_scan_rerun:{old_task.id}:"
                f"{datetime.utcnow().isoformat()}"
            ),
            created_by=user.id,
            metadata={
                "entry_point": "agent_scan",
                "target_type": target.target_type,
                "rerun": True,
            },
        )
        db.commit()
        db.refresh(old_task)
        db.refresh(run)
    except LicenseBlocked as exc:
        db.rollback()
        raise as_http_exception(exc)
    except Exception:
        db.rollback()
        raise

    from backend.tasks.agent_scan_task import execute_agent_scan_task

    celery_result = execute_agent_scan_task.delay(run.id)
    run.celery_task_id = celery_result.id
    old_task.celery_task_id = celery_result.id
    db.commit()
    audit_logger.log(
        action="agent_scan_task_rerun",
        user=user,
        resource_type="agent_scan_task",
        resource_id=str(old_task.id),
        details={"task_id": old_task.id},
    )
    return {
        "task_id": old_task.id,
        "run_id": run.id,
        "status": "pending",
        "execution_mode": run.execution_mode,
        "requested_execution_mode": run.requested_execution_mode,
        "baseline_run_id": run.baseline_run_id,
        "message": "Agent scan rerun queued",
    }


@router.get("/tasks")
def list_tasks(
    status: Optional[str] = Query(None),
    target_type: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    project_id: int | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _require_agent_scan_access(db, user)
    q = db.query(AgentScanTask)
    if project_id is not None:
        _require_associated_project(db, user, project_id)
        q = q.filter(AgentScanTask.project_id == project_id)
    else:
        visible_projects = get_user_project_ids_for_module(db, user, AGENT_SCAN_MODULE)
        q = q.filter(
            AgentScanTask.project_id.is_(None) | AgentScanTask.project_id.in_(visible_projects)
        )
    joined_target = False
    if not _is_agent_scan_admin(db, user):
        q = q.join(AgentScanTarget).filter(AgentScanTarget.created_by == user.id)
        joined_target = True
    if status:
        q = q.filter(AgentScanTask.status == status)
    if target_type:
        q = q.filter(AgentScanTask.target_type == target_type)
    if search:
        if not joined_target:
            q = q.join(AgentScanTarget)
        q = q.filter(AgentScanTarget.name.ilike(f"%{search}%"))
    q = q.order_by(AgentScanTask.created_at.desc())
    total = q.count()
    tasks = q.offset((page - 1) * page_size).limit(page_size).all()
    task_ids = [t.id for t in tasks]
    diagnostic_events_by_task_id: dict[int, list[ScanDiagnosticEvent]] = {
        task_id: [] for task_id in task_ids
    }
    if task_ids:
        diagnostic_events = (
            db.query(ScanDiagnosticEvent)
            .filter(
                ScanDiagnosticEvent.task_type == "agent_scan",
                ScanDiagnosticEvent.task_id.in_(task_ids),
            )
            .order_by(
                ScanDiagnosticEvent.task_id.asc(),
                ScanDiagnosticEvent.created_at.asc(),
                ScanDiagnosticEvent.id.asc(),
            )
            .all()
        )
        for event in diagnostic_events:
            diagnostic_events_by_task_id.setdefault(
                event.task_id, []
            ).append(event)
    items = []
    for t in tasks:
        checklist = _response_checklist(t)
        target_view = _task_target_view(t)
        status_summaries = _response_status_summaries(
            t,
            checklist,
            diagnostic_events_by_task_id.get(t.id, []),
        )
        items.append(
            {
                "id": t.id,
                "target_id": t.target_id,
                "project_id": t.project_id,
                "status": t.status,
                "scan_mode": t.scan_mode,
                "target_type": t.target_type,
                "target_type_label": _target_type_label(
                    target_view.target_type if target_view else t.target_type
                ),
                "source_subdir": (
                    getattr(target_view, "source_subdir", None)
                    if target_view
                    else None
                ),
                "effective_source_label": (
                    getattr(target_view, "effective_source_label", None)
                    if target_view
                    else None
                ),
                "progress": t.progress,
                "trust_score": _response_trust_score(t, checklist),
                "summary": t.summary,
                "created_at": format_beijing_datetime(t.created_at),
                "coverage_summary": status_summaries["coverage_summary"],
                "duration_ms": t.duration_ms,
                "sandbox_enabled": bool(t.sandbox_enabled),
                "sandbox_status": t.sandbox_status,
                "sandbox_lifecycle_status": status_summaries[
                    "sandbox_lifecycle_status"
                ],
                "runtime_coverage_status": status_summaries[
                    "runtime_coverage_status"
                ],
                "runtime_coverage_reason": status_summaries[
                    "runtime_coverage_reason"
                ],
                "runtime_coverage_explanation": status_summaries[
                    "runtime_coverage_explanation"
                ],
                "runtime_coverage_evidence": status_summaries[
                    "runtime_coverage_evidence"
                ],
                "runtime_coverage_summary": status_summaries[
                    "runtime_coverage_summary"
                ],
                "ai_stage_status": status_summaries["ai_stage_status"],
                "ai_stage_reason": status_summaries["ai_stage_reason"],
                "ai_stage_warnings": status_summaries["ai_stage_warnings"],
                "target_name": target_view.name if target_view else None,
            }
        )
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items,
    }


def _run_list_item(run: AgentScanTaskRun) -> dict[str, Any]:
    return {
        "id": run.id,
        "run_id": run.id,
        "run_number": run.run_number,
        "requested_execution_mode": run.requested_execution_mode,
        "execution_mode": run.execution_mode,
        "baseline_run_id": run.baseline_run_id,
        "status": run.status,
        "progress": run.progress,
        "started_at": format_beijing_datetime(run.started_at),
        "completed_at": format_beijing_datetime(run.completed_at),
        "duration_ms": run.duration_ms,
        "summary": run.summary,
    }


FindingView = Literal["active", "lifecycle"]


def _normalized_lifecycle_status(finding: AgentScanFinding) -> str:
    lifecycle_status = getattr(finding, "lifecycle_status", None)
    return str(lifecycle_status or "").strip().lower()


def _is_compatibility_actionable_finding(finding: AgentScanFinding) -> bool:
    is_active = is_active_agent_scan_finding(finding)
    lifecycle_status = _normalized_lifecycle_status(finding)
    return is_active and lifecycle_status != "not_reachable"


def _should_project_compatibility_risk(
    task: AgentScanTask,
    summary: dict | None,
    checklist: dict | None,
    findings: list[AgentScanFinding],
) -> bool:
    has_published_summary = isinstance(summary, dict)
    has_published_score = _response_trust_score(task, checklist) is not None
    return bool(findings) or has_published_summary or has_published_score


def _compatibility_summary(
    summary: dict | None,
    findings: list[AgentScanFinding],
    *,
    should_project: bool,
) -> dict | None:
    if not should_project:
        return None
    projected = copy.deepcopy(summary) if isinstance(summary, dict) else {}
    effective_counts = severity_counts_from_findings(findings)
    raw_counts = severity_counts_from_findings(findings, field="raw")
    projected["total"] = len(findings)
    projected.update(effective_counts)
    projected["effective_severity_counts"] = effective_counts
    projected["raw_severity_counts"] = raw_counts
    return projected


def _compatibility_trust_score(
    task: AgentScanTask,
    checklist: dict | None,
    findings: list[AgentScanFinding],
    *,
    should_project: bool,
) -> float | None:
    if not should_project:
        return None
    coverage_pct = (
        checklist.get("coverage_pct", 0) if isinstance(checklist, dict) else 0
    )
    return compute_trust_score(
        [
            {"severity": effective_severity_for_score(finding)}
            for finding in findings
        ],
        coverage_pct,
    )


def _task_run_response(
    db: Session,
    task: AgentScanTask,
    run: AgentScanTaskRun | None,
    *,
    finding_view: FindingView,
    request: Request | None = None,
    user=None,
    include_report_share: bool = False,
) -> dict[str, Any]:
    response_task = _task_view_for_run(task, run)
    current_run = _current_run_or_none(db, task)
    findings = _findings_for_task_current(db, task, run)
    reportable_findings = reportable_agent_scan_findings(findings)
    corroboration_findings = reportable_findings
    suppressed_findings = [
        finding
        for finding in findings
        if is_target_fp_memory_suppressed(finding)
    ]
    checklist = _response_checklist(response_task)
    response_summary = response_task.summary
    response_trust_score = _response_trust_score(response_task, checklist)
    response_diagnostics: dict[str, Any] | None = None
    if finding_view == "active":
        ordinary_active_findings = [
            finding
            for finding in reportable_findings
            if is_active_agent_scan_finding(finding)
        ]
        response_findings = [
            finding
            for finding in ordinary_active_findings
            if _is_compatibility_actionable_finding(finding)
        ]
        response_suppressed_findings: list[AgentScanFinding] = []
        should_project_risk = _should_project_compatibility_risk(
            response_task,
            response_task.summary,
            checklist,
            response_findings,
        )
        response_summary = _compatibility_summary(
            response_task.summary,
            response_findings,
            should_project=should_project_risk,
        )
        response_trust_score = _compatibility_trust_score(
            response_task,
            checklist,
            response_findings,
            should_project=should_project_risk,
        )
        response_diagnostics = {
            "compatibility_projection": {
                "not_reachable_filtered": sum(
                    1
                    for finding in ordinary_active_findings
                    if _normalized_lifecycle_status(finding) == "not_reachable"
                )
            }
        }
    else:
        response_findings = reportable_findings
        response_suppressed_findings = suppressed_findings
    target_view = _task_target_view(response_task)
    ai_mcp_results = _ai_mcp_pentest_result_rows(response_task)
    diagnostic_events = _diagnostic_event_rows_for_run(db, task, run)
    status_summaries = _response_status_summaries(
        response_task,
        checklist,
        diagnostic_events,
    )

    report_url = None
    if include_report_share and user is not None:
        share = get_or_create_report_share(db, response_task, user)
        report_url = build_public_report_url(request, share.token) if share else None
        if share and share.newly_created:
            db.commit()
            audit_logger.log(
                action="agent_scan_report_share_create",
                user=user,
                resource_type="agent_scan_task",
                resource_id=str(task.id),
                details={"expires_at": share.expires_at.isoformat()},
            )

    response = {
        "id": task.id,
        "target_id": task.target_id,
        "project_id": task.project_id,
        "current_run_id": current_run.id if current_run else None,
        "run_id": run.id if run else None,
        "run_number": run.run_number if run else None,
        "execution_mode": run.execution_mode if run else None,
        "requested_execution_mode": run.requested_execution_mode if run else None,
        "baseline_run_id": run.baseline_run_id if run else None,
        "status": response_task.status,
        "scan_mode": response_task.scan_mode,
        "target_type": response_task.target_type,
        "target_type_label": _target_type_label(
            target_view.target_type if target_view else response_task.target_type
        ),
        "source_subdir": (
            getattr(target_view, "source_subdir", None)
            if target_view
            else None
        ),
        "effective_source_label": (
            getattr(target_view, "effective_source_label", None)
            if target_view
            else None
        ),
        "progress": response_task.progress,
        "trust_score": response_trust_score,
        "summary": response_summary,
        "checklist": checklist,
        "scan_config": _response_scan_config(response_task),
        "error_message": response_task.error_message,
        "started_at": format_beijing_datetime(response_task.started_at),
        "completed_at": format_beijing_datetime(response_task.completed_at),
        "duration_ms": response_task.duration_ms,
        "sandbox_enabled": bool(response_task.sandbox_enabled),
        "sandbox_status": response_task.sandbox_status,
        "sandbox_lifecycle_status": status_summaries[
            "sandbox_lifecycle_status"
        ],
        "sandbox_agent": response_task.sandbox_agent,
        "sandbox_result": _response_sandbox_result(response_task),
        "sandbox_container_id": response_task.sandbox_container_id,
        "coverage_summary": status_summaries["coverage_summary"],
        "runtime_coverage_status": status_summaries["runtime_coverage_status"],
        "runtime_coverage_reason": status_summaries["runtime_coverage_reason"],
        "runtime_coverage_explanation": status_summaries[
            "runtime_coverage_explanation"
        ],
        "runtime_coverage_evidence": status_summaries[
            "runtime_coverage_evidence"
        ],
        "runtime_coverage_summary": status_summaries[
            "runtime_coverage_summary"
        ],
        "ai_stage_status": status_summaries["ai_stage_status"],
        "ai_stage_reason": status_summaries["ai_stage_reason"],
        "ai_stage_warnings": status_summaries["ai_stage_warnings"],
        "target_name": target_view.name if target_view else None,
        "target_source_type": target_view.source_type if target_view else None,
        "findings": [
            _finding_api_response(
                finding,
                corroboration_findings,
                ai_mcp_results,
            )
            for finding in response_findings
        ],
        "suppressed_findings": [
            _finding_api_response(finding, findings, ai_mcp_results)
            for finding in response_suppressed_findings
        ],
        "created_at": format_beijing_datetime(task.created_at),
        "report_url": report_url,
    }
    if response_diagnostics is not None:
        response["diagnostics"] = response_diagnostics
    return response


def _current_task_detail_response(
    db: Session,
    task_id: int,
    request: Request,
    user,
    *,
    finding_view: FindingView,
    include_report_share: bool = True,
) -> dict[str, Any]:
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _current_run_or_none(db, task)
    result = _task_run_response(
        db,
        task,
        run,
        finding_view=finding_view,
        request=request,
        user=user,
        include_report_share=include_report_share,
    )
    manage = has_module_write_access(db, user, AGENT_SCAN_MODULE)
    active = task.status in {"pending", "running"}
    sandbox_active = task.sandbox_status in {"pending", "running"}
    result["capabilities"] = {"manage": manage, "cancel": manage and active, "delete": manage and not active and not sandbox_active, "rerun": manage and not active and not sandbox_active}
    return result


@router.post("/tasks/{task_id}/report-share", dependencies=[Depends(require_module_http_access("agent_scan"))])
def create_owned_agent_report_share(task_id: int, request: Request, db: Session = Depends(get_db), user=Depends(get_current_user)):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    try:
        share = get_or_create_report_share(db, task, user)
    except Exception as exc:
        raise HTTPException(503, "Report sharing vault is unavailable") from exc
    if not share:
        raise HTTPException(409, "Report sharing is available after the audit finishes")
    db.commit()
    if share.newly_created:
        audit_logger.log(action="agent_scan_report_share_create", user=user, resource_type="agent_scan_task", resource_id=str(task.id))
    return {"share_url": build_public_report_url(request, share.token), "reused": not share.newly_created}


@router.get("/report-shares")
def list_owned_agent_report_shares(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=200),
    task_id: int | None = None, db: Session = Depends(get_db), user=Depends(get_current_user),
):
    _require_agent_scan_access(db, user)
    query = db.query(AgentScanReportShare).join(AgentScanTask, AgentScanTask.id == AgentScanReportShare.task_id)
    if not _is_agent_scan_admin(db, user):
        query = query.join(AgentScanTarget, AgentScanTarget.id == AgentScanTask.target_id).filter(AgentScanTarget.created_by == user.id)
    if task_id is not None:
        query = query.filter(AgentScanReportShare.task_id == task_id)
    total = query.count()
    shares = query.order_by(AgentScanReportShare.created_at.desc(), AgentScanReportShare.id.desc()).offset((page-1)*page_size).limit(page_size).all()
    return {"total": total, "page": page, "page_size": page_size,
            "items": [{"id": share.id, "task_id": share.task_id, "created_at": share.created_at,
                       "revoked_at": share.revoked_at, "access_count": share.access_count,
                       "last_accessed_at": share.last_accessed_at,
                       "expires_label": "永久有效", "status": "revoked" if share.revoked_at else "active"} for share in shares]}


def _agent_report_share_for_user(db: Session, user, share_id: int):
    share = db.query(AgentScanReportShare).filter_by(id=share_id).first()
    if not share:
        raise HTTPException(404, "Report share not found")
    task = db.query(AgentScanTask).filter_by(id=share.task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    return share


@router.get("/report-shares/{share_id}/link")
def get_owned_agent_share_link(share_id: int, request: Request, db: Session = Depends(get_db), user=Depends(get_current_user)):
    share = _agent_report_share_for_user(db, user, share_id)
    if share.revoked_at:
        raise HTTPException(409, "Report share has been revoked")
    try:
        token = _decrypt_report_token(share.token_ciphertext)
    except Exception as exc:
        raise HTTPException(503, "Stored report share is unavailable") from exc
    return {"share_url": build_public_report_url(request, token)}


@router.delete("/report-shares/{share_id}", dependencies=[Depends(require_module_http_access("agent_scan"))])
def revoke_owned_agent_report_share(share_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    share = _agent_report_share_for_user(db, user, share_id)
    if not share.revoked_at:
        share.revoked_at = datetime.utcnow()
        db.commit()
        audit_logger.log(action="agent_scan_report_share_revoke", user=user, resource_type="agent_scan_report_share", resource_id=str(share.id))
    return {"id": share.id, "status": "revoked", "revoked_at": share.revoked_at}


@router.get("/public/reports/{token}")
def get_public_report(token: str, db: Session = Depends(get_db)):
    share = find_valid_report_share(db, token)
    if not share:
        raise HTTPException(404, "Report link expired or unavailable")
    task = db.query(AgentScanTask).filter_by(id=share.task_id).first()
    if not task:
        raise HTTPException(404, "Report link expired or unavailable")
    report = build_public_agent_scan_report(db, task, share)
    mark_share_accessed(db, share)
    db.commit()
    return report


@router.get("/tasks/{task_id}/runs")
def list_task_runs(
    task_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    runs = (
        db.query(AgentScanTaskRun)
        .filter(AgentScanTaskRun.task_id == task.id)
        .order_by(AgentScanTaskRun.run_number.asc(), AgentScanTaskRun.id.asc())
        .all()
    )
    return {
        "task_id": task.id,
        "current_run_id": task.current_run_id,
        "items": [_run_list_item(run) for run in runs],
    }


@router.get("/tasks/{task_id}/runs/{run_id}")
def get_task_run(
    task_id: int,
    run_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _run_for_task_or_404(db, task, run_id)
    return _task_run_response(
        db,
        task,
        run,
        finding_view="lifecycle",
    )


@router.get("/tasks/{task_id}/runs/{run_id}/report")
def export_task_run_report(
    task_id: int,
    run_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _run_for_task_or_404(db, task, run_id)
    if run.status in ("pending", "running"):
        raise HTTPException(
            status_code=409,
            detail="Report is available after the scan finishes",
        )

    findings = reportable_agent_scan_findings(_findings_for_run(db, run))
    from backend.agent_scan.report_export import build_agent_scan_report

    content = build_agent_scan_report(_task_view_for_run(task, run), findings)
    target_view = _task_target_view(task)
    target_name = target_view.name if target_view else f"task-{task.id}"
    filename = _report_filename(task.id, target_name)
    return Response(
        content=content,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/tasks/{task_id}/runs/{run_id}/diagnostic/events")
def get_task_run_diagnostic_events(
    task_id: int,
    run_id: int,
    limit: int = Query(1000, ge=1, le=1000),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _run_for_task_or_404(db, task, run_id)
    return _diagnostic_payload_for_run(db, task, run, limit=limit)


@router.get("/tasks/{task_id}/runs/{run_id}/log")
def get_task_run_log(
    task_id: int,
    run_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _run_for_task_or_404(db, task, run_id)
    return {
        "task_id": task.id,
        "run_id": run.id,
        "status": run.status,
        "progress": run.progress,
        "log_text": run.log_text or "",
        "error_message": run.error_message,
    }


@router.get("/tasks/{task_id}/lifecycle")
def get_task_lifecycle(
    task_id: int,
    request: Request,
    include_report_share: bool = Query(True),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    return _current_task_detail_response(
        db,
        task_id,
        request,
        user,
        finding_view="lifecycle",
        include_report_share=include_report_share,
    )


@router.get("/tasks/{task_id}")
def get_task(
    task_id: int,
    request: Request,
    include_report_share: bool = Query(True),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    return _current_task_detail_response(
        db,
        task_id,
        request,
        user,
        finding_view="active",
        include_report_share=include_report_share,
    )


@router.get("/tasks/{task_id}/report")
def export_task_report(
    task_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Export a deterministic Markdown report for a completed Agent Scan."""
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _current_run_or_none(db, task)
    response_task = _task_view_for_run(task, run)
    if response_task.status in ("pending", "running"):
        raise HTTPException(
            status_code=409,
            detail="Report is available after the scan finishes",
        )

    findings = reportable_agent_scan_findings(
        _findings_for_task_current(db, task, run)
    )
    from backend.agent_scan.report_export import build_agent_scan_report

    content = build_agent_scan_report(response_task, findings)
    target_view = _task_target_view(task)
    target_name = target_view.name if target_view else f"task-{task.id}"
    filename = _report_filename(task.id, target_name)
    return Response(
        content=content,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/tasks/{task_id}/diagnostic/events")
def get_task_diagnostic_events(
    task_id: int,
    limit: int = Query(1000, ge=1, le=1000),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _current_run_or_none(db, task)
    return _diagnostic_payload_for_run(db, task, run, limit=limit)


@router.get("/tasks/{task_id}/diagnostic/export")
def export_task_diagnostic(
    task_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _current_run_or_none(db, task)
    return _agent_scan_diagnostic_package(db, task, run)


@router.post("/tasks/{task_id}/cancel", dependencies=[Depends(require_module_http_access("agent_scan"))])
def cancel_task(task_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    task = db.query(AgentScanTask).filter_by(id=task_id).with_for_update().first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    if task.status not in {"pending", "running"}:
        raise HTTPException(409, "Only pending or running audits can be cancelled")
    run = _current_run_or_none(db, task)
    from backend.core.celery_app import celery_app
    queue_ids = {value for value in [task.celery_task_id, run.celery_task_id if run else None] if value}
    try:
        for queue_id in queue_ids:
            celery_app.control.revoke(queue_id, terminate=True, signal="SIGTERM")
    except Exception:
        raise HTTPException(503, "Could not cancel queue execution; retry cancellation")
    now = datetime.utcnow()
    for record in [task, run]:
        if record is not None:
            record.status = "cancelled"
            record.progress = 100
            record.completed_at = now
            record.error_message = "Cancelled by user"
            if record.started_at:
                record.duration_ms = int((now - record.started_at).total_seconds() * 1000)
    db.commit()
    audit_logger.log(action="agent_scan_task_cancel", user=user, resource_type="agent_scan_task", resource_id=str(task_id))
    return {"id": task.id, "status": task.status, "revoked_tasks": len(queue_ids)}


@router.delete("/tasks/{task_id}", dependencies=[Depends(require_module_http_access("agent_scan"))])
def delete_task(
    task_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)
):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    if task.status in {"pending", "running"} or task.sandbox_status in {"pending", "running"}:
        raise HTTPException(409, "Cancel active execution before deleting its records")
    db.delete(task)
    db.commit()
    audit_logger.log(
        action="agent_scan_task_delete",
        user=user,
        resource_type="agent_scan_task",
        resource_id=str(task_id),
        details={},
    )
    return {"message": "Deleted"}


@router.get("/tasks/{task_id}/log")
def get_task_log(
    task_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)
):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _current_run_or_none(db, task)
    response_task = _task_view_for_run(task, run)
    return {
        "task_id": task.id,
        "run_id": run.id if run else None,
        "status": response_task.status,
        "progress": response_task.progress,
        "log_text": response_task.log_text or "",
        "error_message": response_task.error_message,
    }


@router.put("/findings/{finding_id}/verdict", dependencies=[Depends(require_module_http_access("agent_scan"))])
def update_finding_verdict(
    finding_id: int,
    verdict: str = Query(..., pattern="^(TP|FP)$"),
    body: AgentScanVerdictUpdateRequest | None = None,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Admin overrides AI verdict on a finding and recomputes trust score."""
    finding = db.query(AgentScanFinding).filter_by(id=finding_id).first()
    if not finding:
        raise HTTPException(404, "Finding not found")

    task = db.query(AgentScanTask).filter_by(id=finding.scan_task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _current_run_or_404(db, task)
    if run.status != "completed":
        raise HTTPException(
            409,
            "Finding verdicts can only be updated on the current completed run",
        )
    if finding.scan_run_id != run.id:
        raise HTTPException(
            409,
            "Historical run findings are read-only; update the current run finding",
        )

    old_verdict = finding.ai_verdict
    reason = (body.reason or "").strip() if body else ""
    if verdict == "FP" and not reason:
        raise HTTPException(
            422,
            "A non-empty reason is required for FP verdicts",
        )

    target = (
        db.query(AgentScanTarget)
        .filter(AgentScanTarget.id == task.target_id)
        .first()
    )
    if not target:
        raise HTTPException(404, "Target not found")
    _check_target_owner(target, user, db)

    try:
        skill_key = (
            resolve_fp_memory_skill_key(db, task=task)
            if verdict == "FP"
            else None
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    from backend.tasks.agent_scan_task import (
        _recompute_task_effective_summary,
        _refresh_task_coverage_matrix,
    )

    memory = None
    deactivated_ids: list[int] = []
    try:
        finding.ai_verdict = verdict
        if reason:
            finding.ai_reason = reason
        elif verdict != old_verdict:
            finding.ai_reason = (
                f"Manually set to {verdict} by {user.username}"
            )

        if verdict == "FP":
            memory = upsert_target_fp_memory(
                db,
                target=target,
                task=task,
                finding=finding,
                skill_key=skill_key,
                reason=reason,
                created_by=getattr(user, "id", None),
            )
        else:
            deactivated_ids = deactivate_source_finding_memories(
                db,
                source_finding_id=finding.id,
                deactivated_by=getattr(user, "id", None),
                reason=reason or None,
            )

        _recompute_task_effective_summary(db, task, scan_run_id=run.id)
        _refresh_task_coverage_matrix(db, task, scan_run_id=run.id)
        run.summary = task.summary
        run.trust_score = task.trust_score
        run.checklist = task.checklist
        mirror_run_to_task(task, run)
        db.commit()
    except Exception:
        db.rollback()
        raise

    fp_memory = (
        {
            "id": memory.id,
            "scope": "target",
            "status": memory.status,
            "target_id": target.id,
        }
        if memory is not None
        else {
            "scope": "target",
            "target_id": target.id,
            "deactivated_ids": deactivated_ids,
        }
    )
    memory_ids = [memory.id] if memory is not None else deactivated_ids
    audit_logger.log(
        action="agent_scan_verdict_update",
        user=user,
        resource_type="agent_scan_finding",
        resource_id=str(finding_id),
        details={
            "target_id": target.id,
            "task_id": task.id,
            "run_id": run.id,
            "finding_id": finding.id,
            "memory_scope": "target",
            "memory_ids": memory_ids,
            "old": old_verdict,
            "new": verdict,
            "reason": redact_text(reason) if reason else None,
        },
    )
    return {
        "message": f"Verdict updated to {verdict}",
        "trust_score": task.trust_score if task else None,
        "fp_memory": fp_memory,
    }


@router.post("/tasks/{task_id}/retry-denoise", dependencies=[Depends(require_module_http_access("agent_scan"))])
def retry_denoise(
    task_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)
):
    """Re-run AI denoise on existing rule findings."""
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _current_run_or_404(db, task)
    if run.status != "completed":
        raise HTTPException(400, "Can only retry denoise on completed tasks")
    if run.scan_mode != "rules_and_ai":
        raise HTTPException(
            400,
            "Can only retry denoise on rules_and_ai tasks",
        )
    if run.execution_mode == "retest":
        raise HTTPException(
            400,
            "Cannot retry denoise on retest runs because they contain "
            "baseline-linked lifecycle evidence",
        )

    from backend.tasks.agent_scan_task import retry_agent_scan_denoise

    celery_result = retry_agent_scan_denoise.delay(run.id)
    audit_logger.log(
        action="agent_scan_retry_denoise",
        user=user,
        resource_type="agent_scan_task",
        resource_id=str(task_id),
        details={"run_id": run.id},
    )
    return {"message": "Denoise retry dispatched", "celery_task_id": celery_result.id}


@router.post("/tasks/{task_id}/sandbox/start", dependencies=[Depends(require_module_http_access("agent_scan"))])
def trigger_sandbox(
    task_id: int,
    req: SandboxStartRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Start sandbox dynamic verification for a completed scan task."""
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _current_run_or_404(db, task)
    if task.target_type == "ai_agent":
        raise HTTPException(400, AI_AGENT_SANDBOX_DISABLED_MESSAGE)
    if run.status != "completed":
        raise HTTPException(400, "Sandbox can only run on completed scan tasks")
    if run.sandbox_status in ("running", "pending"):
        raise HTTPException(400, f"Sandbox already {run.sandbox_status}")
    if req.platform and req.agent:
        requested_platform = normalize_platform(req.platform)
        requested_agent = normalize_platform(req.agent)
        if requested_platform != requested_agent:
            raise HTTPException(400, "platform and agent must match")

    scan_config = dict(task.scan_config or {})
    scan_config["sandbox_enabled"] = True
    try:
        scan_config = _normalize_sandbox_scan_config(
            db,
            task.target_type,
            scan_config,
            requested_platform=req.platform or req.agent,
            requested_profile_id=req.sandbox_runtime_profile_id,
        )
    except (SandboxPlatformError, SandboxRuntimeProfileError) as exc:
        raise HTTPException(400, str(exc)) from exc

    # Set sandbox config
    task.sandbox_enabled = True
    task.scan_config = scan_config
    task.sandbox_agent = scan_config.get("sandbox_agent")
    task.sandbox_status = "pending"
    task.sandbox_result = None
    task.sandbox_started_at = None
    task.sandbox_completed_at = None
    task.sandbox_container_id = None
    run.scan_config = scan_config
    run.sandbox_enabled = True
    run.sandbox_agent = task.sandbox_agent
    run.sandbox_status = task.sandbox_status
    run.sandbox_result = None
    run.sandbox_started_at = None
    run.sandbox_completed_at = None
    run.sandbox_container_id = None
    mirror_run_to_task(task, run)
    db.commit()

    # Dispatch Celery task
    from backend.tasks.agent_scan_task import execute_sandbox_verify

    max_timeout = int(get_setting("agent_sandbox_timeout", "300")) * 2
    timeout = min(req.timeout, max_timeout)
    celery_result = execute_sandbox_verify.apply_async(
        args=[run.id, timeout], queue="sandbox"
    )
    try:
        record_scan_diagnostic(
            db,
            task_type="agent_scan",
            task_id=task.id,
            owner_user_id=_agent_scan_owner_user_id(task),
            stage="agent_sandbox",
            tool="agent_sandbox",
            message="Sandbox manually triggered",
            data={
                "sandbox_status": task.sandbox_status,
                "sandbox_agent": task.sandbox_agent,
                "timeout": timeout,
                "run_id": run.id,
            },
        )
    except Exception:
        logger.debug("Failed to record manual sandbox diagnostic", exc_info=True)
    audit_logger.log(
        action="agent_scan_sandbox_start",
        user=user,
        resource_type="agent_scan_task",
        resource_id=str(task_id),
        details={"agent": task.sandbox_agent, "timeout": timeout, "run_id": run.id},
    )
    return {
        "message": "Sandbox verification dispatched",
        "celery_task_id": celery_result.id,
    }


@router.get("/tasks/{task_id}/sandbox/options")
def sandbox_options(task_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    from backend.agent_scan.sandbox.runtime_profile import parse_runtime_profiles, default_claude_profile_from_settings
    run = _current_run_or_none(db, task)
    platforms = ["claude-code"] if task.target_type in {"skill", "mcp"} else ["claude-code", "codex", "gemini", "cline", "openclaw", "hermes"]
    error = None
    max_timeout = 600
    try:
        max_timeout = max(1, min(600, int(get_setting("agent_sandbox_timeout", "300")) * 2))
        profiles = parse_runtime_profiles(get_setting("sandbox_runtime_profiles", "[]") or [])
        if not any(profile.id == "claude-default" for profile in profiles):
            profiles.append(default_claude_profile_from_settings())
        profiles = [profile for profile in profiles if profile.enabled and profile.client in platforms]
    except (ValueError, TypeError):
        profiles = []
        error = "Sandbox runtime configuration is invalid; update it in system settings"
    return {"platforms": platforms, "profiles": [{"id": profile.id, "name": profile.name,
            "platform": profile.client, "model": profile.model} for profile in profiles],
            "max_timeout": max_timeout,
            "configuration_error": error,
            "supported": task.target_type != "ai_agent",
            "can_start": bool(has_module_write_access(db, user, AGENT_SCAN_MODULE) and run and run.status == "completed" and run.sandbox_status not in {"pending", "running"} and task.target_type != "ai_agent" and not error)}


@router.get("/tasks/{task_id}/sandbox/status")
def get_sandbox_status(
    task_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)
):
    """Get sandbox verification status."""
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _current_run_or_none(db, task)
    response_task = _task_view_for_run(task, run)

    elapsed = None
    if response_task.sandbox_started_at:
        from datetime import datetime

        end = response_task.sandbox_completed_at or datetime.utcnow()
        elapsed = int((end - response_task.sandbox_started_at).total_seconds())

    result = response_task.sandbox_result or {}
    return {
        "status": response_task.sandbox_status,
        "agent": response_task.sandbox_agent,
        "container_id": response_task.sandbox_container_id,
        "elapsed": elapsed,
        "events_count": result.get("total_events", 0),
    }


@router.get("/tasks/{task_id}/sandbox/behaviors")
def get_sandbox_behaviors(
    task_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)
):
    """Get sandbox behavior details."""
    task = db.query(AgentScanTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    _check_task_owner(task, user, db)
    run = _current_run_or_none(db, task)
    response_task = _task_view_for_run(task, run)

    result = response_task.sandbox_result or {}
    # Get sandbox findings
    sandbox_query = db.query(AgentScanFinding).filter(
        AgentScanFinding.scan_task_id == task_id,
        AgentScanFinding.source == "sandbox",
    )
    if run is not None:
        sandbox_query = sandbox_query.filter(AgentScanFinding.scan_run_id == run.id)
    sandbox_findings = sandbox_query.all()

    return {
        "summary": result,
        "risk_score": result.get("risk_score", 0),
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "category": f.category,
                "description": f.description,
                "sandbox_evidence": f.sandbox_evidence,
            }
            for f in sandbox_findings
        ],
    }


@router.post("/hub/webhook", status_code=202)
def hub_webhook_reserved(
    req: HubNotificationRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _require_agent_scan_access(db, user)

    audit_logger.log(
        action="agent_scan_hub_webhook_reserved",
        user=user,
        resource_type="agent_scan_hub",
        resource_id=req.external_id,
        details={
            "provider": req.provider,
            "webhook_source": req.webhook_source,
        },
    )
    return {
        "status": "reserved",
        "provider": req.provider,
        "external_id": req.external_id,
    }


@router.post("/hub/sync", status_code=202)
def hub_sync_reserved(
    req: HubNotificationRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _require_agent_scan_access(db, user)

    audit_logger.log(
        action="agent_scan_hub_sync_reserved",
        user=user,
        resource_type="agent_scan_hub",
        resource_id=req.external_id,
        details={"provider": req.provider},
    )
    return {
        "status": "reserved",
        "provider": req.provider,
        "external_id": req.external_id,
    }


@router.get("/rules")
def list_rules(
    target_type: str = Query("skill"),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _require_agent_scan_access(db, user)
    registry = get_global_registry()
    categories = registry.get_categories(target_type)
    return {
        "total_rules": registry.total_rules,
        "applicable_rules": sum(c.rule_count for c in categories),
        "categories": [
            {"name": c.name, "rule_count": c.rule_count} for c in categories
        ],
    }


@router.get("/skills")
def list_ai_skills(
    target_type: str | None = Query(None),
    q: str | None = Query(None),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """List DB-backed AI audit skills available for Agent Scan."""
    _require_agent_scan_access(db, user)
    db_skills = db.query(SkillMapping).all()
    skills = [
        skill
        for skill in db_skills
        if skill_matches(
            skill,
            purpose="agent_scan",
            target_type=target_type,
            q=q,
        )
    ]
    default_skill_id = None
    if target_type:
        try:
            default_skill_id = resolve_agent_scan_skill(
                db_skills,
                target_type,
                None,
            )
        except ValueError:
            default_skill_id = None
    skills = sorted(
        skills,
        key=lambda skill: (
            normalize_agent_skill_id(skill.skill_name) != default_skill_id,
            -(skill.priority or 0),
            not skill.is_bundled,
            normalize_agent_skill_id(skill.skill_name) or "",
        ),
    )
    return {
        "skills": [
            {
                "id": normalize_agent_skill_id(skill.skill_name),
                "name": skill.display_name or skill.skill_name,
                "type": "builtin" if skill.is_bundled else "custom",
                "is_default": (
                    normalize_agent_skill_id(skill.skill_name) == default_skill_id
                ),
                "tags": get_json_list(skill, "tags"),
            }
            for skill in skills
        ],
        "default_skill_id": default_skill_id,
    }
