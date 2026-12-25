"""Celery task for agent supply chain security scan."""

import asyncio
from collections import Counter
import json
import logging
import os
import re
import tempfile
import threading
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import func, select, update

from backend.core.celery_app import celery_app
from backend.core.database import SessionLocal
from backend.agent_scan.coverage import build_coverage_matrix
from backend.agent_scan.finding_dedup import dedupe_findings
from backend.agent_scan.fp_memory import (
    TARGET_FP_MEMORY_SUPPRESSION_TYPE,
    FpMemoryMatchContext,
    build_fp_memory_signature,
    build_fp_memory_prompt_context,
    is_target_fp_memory_suppressed,
    load_active_target_memories,
    match_target_fp_memory,
    reportable_agent_scan_findings,
    resolve_fp_memory_skill_key,
    suppression_snapshot,
)
from backend.agent_scan.models import (
    AgentScanTask,
    AgentScanTaskRun,
    AgentScanTarget,
    AgentScanFinding,
    AgentScanFalsePositiveMemory,
)
from backend.agent_scan.path_scope import (
    path_scope_summary,
    split_excluded_findings,
)
from backend.agent_scan.risk_profile import (
    apply_risk_profile_to_finding,
    effective_severity_for_score,
    risk_profile_prompt_context,
    severity_counts_from_findings,
)
from backend.agent_scan.retest import (
    agent_scan_finding_fingerprint,
    exact_evidence_anchor,
    is_active_agent_scan_finding,
)
from backend.agent_scan.run_history import create_task_run, mirror_run_to_task
from backend.agent_scan.sandbox.ai_mcp_pentest import (
    AI_MCP_PENTEST_SOURCE,
    experimental_findings_from_ai_mcp_pentest,
    parse_ai_mcp_pentest_results,
    summarize_ai_mcp_pentest_results,
)
from backend.agent_scan.sandbox.runtime_profile import APPROVED_ENV_REFS
from backend.agent_scan.source_labels import build_effective_source_label
from backend.agent_scan.source_scope import SourceSubdirError
from backend.agent_scan.target_metadata import (
    target_snapshot,
    target_view_from_snapshot,
)
from backend.agent_scan.scanner import AgentScanStageError, AgentScanner
from backend.core.config import get_setting
from backend.core.redact import redact_text
from backend.services.credential_resolver import (
    CredentialResolutionError,
    ensure_remote_http_url_safe,
    host_allowed,
)
from backend.services.scan_diagnostics import record_scan_diagnostic

logger = logging.getLogger(__name__)

SCAN_LOG_MAX_BYTES = 200_000
SANDBOX_ERROR_DETAIL_MAX_BYTES = 8_000
SANDBOX_PROBE_OUTPUT_MAX_BYTES = 20_000
SANDBOX_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?:ghp|github_pat|glpat)-?[A-Za-z0-9_]{16,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{16,}"),
    re.compile(
        r"(?i)(api[_-]?key|token|secret|password)=([^\s,;'\"]{4,})",
    ),
]
AGENT_REFUSAL_COVERAGE_ITEM_IDS = [
    "SKILL_PROMPT_INJECTION",
    "SANDBOX_DELAYED_TRIGGER",
]
_ALLOWED_PROBE_TYPES = {
    "command_marker",
    "path_honeypot",
    "ssrf_marker",
    "query_marker",
    "eval_marker",
    "authz_probe",
    "config_probe",
    "audit_probe",
}


def _copy_task_runtime_fields_to_run(
    task: AgentScanTask,
    run: AgentScanTaskRun,
) -> None:
    """Persist compatibility task mirrors back to the current immutable run."""
    run.scan_config = task.scan_config
    run.summary = task.summary
    run.trust_score = task.trust_score
    run.checklist = task.checklist
    run.log_text = task.log_text
    run.sandbox_enabled = task.sandbox_enabled
    run.sandbox_agent = task.sandbox_agent
    run.sandbox_status = task.sandbox_status
    run.sandbox_result = task.sandbox_result
    run.sandbox_started_at = task.sandbox_started_at
    run.sandbox_completed_at = task.sandbox_completed_at
    run.sandbox_container_id = task.sandbox_container_id


def _current_completed_run_for_mutation(
    db,
    run_id_or_task_id: int,
) -> tuple[AgentScanTask | None, AgentScanTaskRun | None]:
    """Resolve run-owned mutation workers with legacy task-id fallback."""
    run = db.query(AgentScanTaskRun).filter_by(id=run_id_or_task_id).first()
    if run:
        task = db.query(AgentScanTask).filter_by(id=run.task_id).first()
        if not task or task.current_run_id != run.id or run.status != "completed":
            return None, None
    else:
        task = db.query(AgentScanTask).filter_by(id=run_id_or_task_id).first()
        if not task:
            return None, None
        if not task.current_run_id:
            # True legacy task-id path: older task records and several sandbox
            # worker callers predate immutable scan runs. Keep that compatible,
            # but only when the id did not resolve to any AgentScanTaskRun above;
            # stale/non-current run ids are rejected before reaching this branch.
            return task, None
        run = (
            db.query(AgentScanTaskRun)
            .filter_by(id=task.current_run_id)
            .first()
        )
    if not task:
        return task, run
    if not run:
        return None, None
    if task.current_run_id != run.id or run.status != "completed":
        return None, None
    mirror_run_to_task(task, run)
    return task, run


def _retry_run_is_still_current(
    db,
    *,
    task_id: int,
    run_id: int,
    lock_for_commit: bool = False,
) -> bool:
    """Revalidate retry ownership without flushing pending finding changes."""
    try:
        with db.get_bind().connect() as connection:
            current_run_id = connection.execute(
                select(AgentScanTask.current_run_id).where(
                    AgentScanTask.id == task_id
                )
            ).scalar_one_or_none()
    except Exception as exc:
        db.rollback()
        logger.warning(
            "Denoise retry current-run revalidation failed for run %s (%s)",
            run_id,
            redact_text(type(exc).__name__)[:100] or "Exception",
        )
        return False
    if current_run_id == run_id:
        if not lock_for_commit:
            return True
        try:
            with db.no_autoflush:
                locked = db.execute(
                    update(AgentScanTask)
                    .where(
                        AgentScanTask.id == task_id,
                        AgentScanTask.current_run_id == run_id,
                    )
                    .values(current_run_id=AgentScanTask.current_run_id)
                )
            if locked.rowcount == 1:
                return True
        except Exception as exc:
            db.rollback()
            logger.warning(
                "Denoise retry current-run lock failed for run %s (%s)",
                run_id,
                redact_text(type(exc).__name__)[:100] or "Exception",
            )
            return False
    db.rollback()
    logger.warning(
        "Denoise retry run %s became stale; pending changes rolled back",
        run_id,
    )
    return False


class AgentScanFindingStorageError(RuntimeError):
    """Raised when normalized scan findings still cannot be persisted."""

    def __init__(
        self,
        message: str,
        *,
        original: Exception | None = None,
        finding_index: int | None = None,
        finding_preview: Any = None,
    ):
        super().__init__(message)
        self.original = original
        self.finding_index = finding_index
        self.finding_preview = finding_preview


def _merge_path_scope_summary(
    existing_scope: dict | None,
    patterns: list[str],
    excluded_findings: list[dict],
) -> dict:
    """Merge sandbox path-scope exclusions into the persisted task summary."""
    scope_summary = path_scope_summary(
        True,
        patterns,
        excluded_findings,
    )
    existing = dict(existing_scope or {})
    scope_summary["excluded_findings"] = int(
        existing.get("excluded_findings") or 0
    ) + len(excluded_findings)
    scope_summary["excluded_files"] = max(
        int(existing.get("excluded_files") or 0),
        int(scope_summary.get("excluded_files") or 0),
    )
    prior_samples = existing.get("sample_paths") or []
    scope_summary["sample_paths"] = list(
        dict.fromkeys(
            [
                *prior_samples,
                *(scope_summary.get("sample_paths") or []),
            ]
        )
    )[:10]
    return scope_summary


def _stop_sandbox_llm_proxy(
    proxy,
    proxy_loop: asyncio.AbstractEventLoop | None,
    proxy_thread: threading.Thread | None,
    timeout: float = 5,
) -> None:
    if not proxy or not proxy_loop or not proxy_thread:
        return

    future = None
    try:
        future = asyncio.run_coroutine_threadsafe(proxy.stop(), proxy_loop)
        future.result(timeout=timeout)
    except Exception as e:
        logger.warning(
            "Failed to stop sandbox LLM proxy cleanly: %s", e, exc_info=True
        )
        if future and not future.done():
            future.cancel()
    finally:
        try:
            if not proxy_loop.is_closed():
                proxy_loop.call_soon_threadsafe(proxy_loop.stop)
        except Exception as e:
            logger.warning(
                "Failed to stop sandbox LLM proxy loop: %s", e, exc_info=True
            )

        try:
            proxy_thread.join(timeout=timeout)
        except RuntimeError as e:
            logger.warning(
                "Failed to join sandbox LLM proxy thread: %s", e, exc_info=True
            )

        if proxy_thread.is_alive():
            logger.warning("Sandbox LLM proxy thread did not stop within %ss", timeout)
        else:
            try:
                if not proxy_loop.is_closed():
                    proxy_loop.close()
            except Exception as e:
                logger.warning(
                    "Failed to close sandbox LLM proxy loop: %s", e, exc_info=True
                )


def _sandbox_checklist_finding_raw_json(item: dict | None) -> dict:
    if isinstance(item, dict) and item.get("id") == "agent_refusal":
        return {"coverage_item_ids": list(AGENT_REFUSAL_COVERAGE_ITEM_IDS)}
    return {}


def _sandbox_new_finding_raw_json(finding: dict) -> dict:
    raw_value = finding.get("raw_json")
    raw = raw_value if isinstance(raw_value, dict) else {}
    merged = dict(raw)
    for key in (
        "coverage_item_ids",
        "risk_tag",
        "risk_family",
        "evidence_refs",
        "probe_context",
        "confidence",
        "failure_class",
        "result_status",
    ):
        value = finding.get(key)
        if value not in (None, "", []):
            merged[key] = value
    return merged


def _sandbox_finding_evidence(
    component_id: str | None,
    planned_invocation_id: str | None,
    evidence_refs: list[str] | None,
    confidence: str | None,
    failure_class: str | None = None,
) -> dict:
    return {
        "component_id": component_id,
        "planned_invocation_id": planned_invocation_id,
        "evidence_refs": evidence_refs or [],
        "confidence": confidence or "low",
        "failure_class": failure_class,
    }


def _runtime_assertion_for_checklist_item(
    item: dict,
    detection_assertions: list[dict],
) -> dict | None:
    item_id = item.get("id")
    if item_id == "agent_refusal":
        for assertion in detection_assertions:
            detectors = assertion.get("detectors") or []
            if (
                assertion.get("status") == "blocked"
                and "agent_refusal" in detectors
            ):
                return assertion
    item_coverage_ids = set(item.get("coverage_item_ids") or [])
    for assertion in detection_assertions:
        assertion_coverage_ids = set(assertion.get("coverage_item_ids") or [])
        if item_coverage_ids and item_coverage_ids & assertion_coverage_ids:
            return assertion
    return None


def _runtime_assertion_for_finding(
    finding_id: int | None,
    raw_json: dict | None,
    risk_tag: str | None,
    component_id: str | None,
    detection_assertions: list[dict],
) -> dict | None:
    coverage_ids = set()
    if isinstance(raw_json, dict):
        raw_coverage = raw_json.get("coverage_item_ids") or raw_json.get(
            "coverage_items"
        )
        if isinstance(raw_coverage, list):
            coverage_ids.update(str(item) for item in raw_coverage if item)
    risk_text = str(risk_tag).lower() if risk_tag else ""

    def coverage_matches(assertion: dict) -> bool:
        assertion_coverage = set(assertion.get("coverage_item_ids") or [])
        return bool(coverage_ids and coverage_ids & assertion_coverage)

    def risk_matches(assertion: dict) -> bool:
        if not risk_text:
            return False
        if str(assertion.get("risk_tag") or "").lower() == risk_text:
            return True
        assertion_text = " ".join(
            str(item).lower()
            for item in assertion.get("coverage_item_ids") or []
        )
        return bool(risk_text and risk_text in assertion_text)

    motivation = f"finding:agent-scan:{finding_id}" if finding_id else None
    motivated_assertions = [
        assertion
        for assertion in detection_assertions
        if motivation and motivation in set(assertion.get("motivated_by") or [])
    ]
    if motivated_assertions:
        if coverage_ids or risk_text:
            for assertion in motivated_assertions:
                if coverage_matches(assertion):
                    return assertion
            for assertion in motivated_assertions:
                if risk_matches(assertion):
                    return assertion
        else:
            return motivated_assertions[0]

    scoped_assertions = (
        [
            assertion
            for assertion in detection_assertions
            if assertion.get("target_component_id") == component_id
        ]
        if component_id
        else []
    )
    if scoped_assertions:
        if coverage_ids or risk_text:
            for assertion in scoped_assertions:
                if coverage_matches(assertion):
                    return assertion
            for assertion in scoped_assertions:
                if risk_matches(assertion):
                    return assertion
        else:
            return scoped_assertions[0]

    for assertion in detection_assertions:
        if coverage_matches(assertion):
            return assertion
    for assertion in detection_assertions:
        if risk_matches(assertion):
            return assertion
    return None


def _assertion_marks_finding_verified(assertion: dict | None) -> bool:
    if not isinstance(assertion, dict):
        return False
    return str(assertion.get("status") or "").lower() == "detected"


def _merge_sandbox_finding_evidence(
    existing_db_evidence: dict | None,
    verifier_evidence: dict | None,
    runtime_chain: dict | None,
) -> dict:
    evidence = {}
    if isinstance(existing_db_evidence, dict):
        evidence.update(existing_db_evidence)
    if isinstance(verifier_evidence, dict):
        evidence.update(verifier_evidence)
    if runtime_chain:
        evidence["runtime_chain"] = runtime_chain
    return evidence


def _collect_sensitive_runtime_mcp_values(
    value, sensitive_context: bool = False
) -> set[str]:
    """Collect runtime MCP values that must not be written to logs/results."""
    sensitive_values: set[str] = set()
    sensitive_keys = {
        "authorization",
        "headers",
        "env",
        "token",
        "password",
        "secret",
        "api_key",
        "apikey",
        "key",
    }
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key).lower()
            child_sensitive = sensitive_context or any(
                marker in key_text for marker in sensitive_keys
            )
            sensitive_values.update(
                _collect_sensitive_runtime_mcp_values(
                    child,
                    sensitive_context=child_sensitive,
                )
            )
    elif isinstance(value, list):
        for child in value:
            sensitive_values.update(
                _collect_sensitive_runtime_mcp_values(
                    child,
                    sensitive_context=sensitive_context,
                )
            )
    elif sensitive_context and isinstance(value, str) and value:
        sensitive_values.add(value)
    return sensitive_values


def _runtime_mcp_secret_values(runtime_mcp_config_path: str | None) -> set[str]:
    if not runtime_mcp_config_path or not os.path.exists(runtime_mcp_config_path):
        return set()
    try:
        with open(runtime_mcp_config_path) as f:
            config = json.load(f)
    except Exception:
        return set()
    return {
        value
        for value in _collect_sensitive_runtime_mcp_values(config)
        if len(value) >= 3
    }


def _redact_values(text: str, values: set[str]) -> str:
    redacted = text
    for value in sorted(values, key=len, reverse=True):
        redacted = redacted.replace(value, "***")
    return redacted


def _redact_common_secret_patterns(text: str) -> str:
    redacted = text
    for pattern in SANDBOX_SECRET_PATTERNS:
        redacted = pattern.sub(
            lambda m: (
                f"{m.group(1)}=[REDACTED]"
                if m.lastindex == 2
                else "[REDACTED]"
            ),
            redacted,
        )
    return redacted


def _sanitize_sandbox_text(
    text: str,
    runtime_mcp_config_path: str | None = None,
    extra_secret_values: set[str] | None = None,
) -> str:
    secret_values = _runtime_mcp_secret_values(runtime_mcp_config_path)
    if extra_secret_values:
        secret_values.update(value for value in extra_secret_values if value)
    return redact_text(
        _redact_common_secret_patterns(_redact_values(text, secret_values))
    )


def _sanitize_sandbox_json_value(
    value: Any,
    runtime_mcp_config_path: str | None = None,
    extra_secret_values: set[str] | None = None,
) -> Any:
    if isinstance(value, str):
        return _sanitize_sandbox_text(
            value,
            runtime_mcp_config_path,
            extra_secret_values,
        )
    if isinstance(value, list):
        return [
            _sanitize_sandbox_json_value(
                item,
                runtime_mcp_config_path,
                extra_secret_values,
            )
            for item in value
        ]
    if isinstance(value, dict):
        return {
            _sanitize_sandbox_text(
                str(key),
                runtime_mcp_config_path,
                extra_secret_values,
            ): _sanitize_sandbox_json_value(
                item,
                runtime_mcp_config_path,
                extra_secret_values,
            )
            for key, item in value.items()
        }
    return value


def _sandbox_probe_output_snippet(
    collect_result: dict,
    runtime_mcp_config_path: str | None = None,
    extra_secret_values: set[str] | None = None,
) -> str:
    probe_output = _sanitize_sandbox_text(
        str(collect_result.get("probe_output") or ""),
        runtime_mcp_config_path,
        extra_secret_values,
    )
    max_bytes = SANDBOX_PROBE_OUTPUT_MAX_BYTES
    try:
        configured = int(
            get_setting(
                "agent_sandbox_probe_output_max_bytes",
                str(SANDBOX_PROBE_OUTPUT_MAX_BYTES),
            )
            or SANDBOX_PROBE_OUTPUT_MAX_BYTES
        )
        if configured > 0:
            max_bytes = min(configured, 200_000)
    except (TypeError, ValueError):
        max_bytes = SANDBOX_PROBE_OUTPUT_MAX_BYTES
    return probe_output[:max_bytes]


def _sandbox_failure_detail(
    collect_result: dict,
    runtime_mcp_config_path: str | None = None,
    extra_secret_values: set[str] | None = None,
) -> str:
    """Build a bounded, secret-redacted sandbox failure detail."""
    sections = [
        (
            "summary",
            "exit_code={exit_code}, duration_ms={duration_ms}".format(
                exit_code=collect_result.get("exit_code"),
                duration_ms=collect_result.get("duration_ms"),
            ),
        ),
        ("container logs", collect_result.get("container_logs") or ""),
        ("probe output", collect_result.get("probe_output") or ""),
    ]
    detail = "\n\n".join(
        f"--- {label} ---\n{content.strip()}"
        for label, content in sections
        if str(content or "").strip()
    )
    if not detail:
        detail = "No sandbox stdout/stderr was captured."
    detail = _sanitize_sandbox_text(
        detail,
        runtime_mcp_config_path,
        extra_secret_values,
    )
    if len(detail) > SANDBOX_ERROR_DETAIL_MAX_BYTES:
        detail = (
            detail[:SANDBOX_ERROR_DETAIL_MAX_BYTES]
            + "\n...<truncated>..."
        )
    return detail


def _sandbox_exception_result(
    exc: Exception,
    collect_result: dict | None,
    runtime_mcp_config_path: str | None = None,
) -> dict:
    """Build a failure result that keeps already collected sandbox evidence."""
    result = {
        "error": str(exc)[:500],
        "classification": "sandbox_exception",
    }
    if isinstance(collect_result, dict):
        result["exit_code"] = collect_result.get("exit_code")
        result["duration_ms"] = collect_result.get("duration_ms")
        result["error_detail"] = _sandbox_failure_detail(
            collect_result,
            runtime_mcp_config_path,
        )
    return {key: value for key, value in result.items() if value is not None}


def _unsupported_plugin_runtime_result(
    collect_result: dict,
    *,
    coverage_builder,
    runtime_mcp_config_path: str | None = None,
    extra_secret_values: set[str] | None = None,
) -> dict:
    return {
        "error": "Selected plugin runtime could not load this target",
        "classification": "unsupported_plugin_runtime",
        "exit_code": collect_result.get("exit_code"),
        "duration_ms": collect_result.get("duration_ms"),
        "probe_output": _sandbox_probe_output_snippet(
            collect_result,
            runtime_mcp_config_path,
            extra_secret_values,
        ),
        "error_detail": _sandbox_failure_detail(
            collect_result,
            runtime_mcp_config_path,
            extra_secret_values,
        ),
        "runtime_coverage": coverage_builder.to_dict(),
    }


def _agent_scan_log(
    db,
    task: AgentScanTask,
    level: str,
    msg: str,
    *,
    commit: bool = True,
) -> None:
    """Append log line to AgentScanTask.log_text (200KB cap)."""
    line = f"[{datetime.utcnow().isoformat(timespec='seconds')}Z] [{level:5s}] {msg}"
    logger.info(f"agent-scan#{task.id} {line}")
    existing = task.log_text or ""
    combined = f"{existing}\n{line}" if existing else line
    if len(combined) > SCAN_LOG_MAX_BYTES:
        combined = combined[len(combined) - SCAN_LOG_MAX_BYTES // 2:]
        combined = "...<truncated>...\n" + combined
    task.log_text = combined
    if not commit:
        return
    try:
        db.commit()
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass


def _build_fp_memory_prompt_context_fail_open(
    db,
    task: AgentScanTask,
    memories,
    *,
    operation: str,
) -> str | None:
    """Build advisory prompt memory without blocking deterministic scanning."""
    try:
        return build_fp_memory_prompt_context(memories) or None
    except Exception as exc:
        safe_error = redact_text(str(exc))[:1000]
        message = (
            "Target FP memory prompt projection failed open during "
            f"{operation}; continuing without prompt memory"
        )
        if safe_error:
            message += f": {safe_error}"
        _agent_scan_log(db, task, "WARN", message)
        logger.warning(
            "agent-scan#%s FP memory prompt projection failed open during %s "
            "(%s): %s",
            task.id,
            operation,
            exc.__class__.__name__,
            safe_error,
        )
        return None


def _record_fp_memory_failure_fail_open(
    db,
    task: AgentScanTask,
    run: AgentScanTaskRun,
    *,
    operation: str,
    exc: Exception,
) -> None:
    """Record a memory-only failure without retaining exception text."""
    try:
        db.rollback()
    except Exception:
        pass
    error_type = redact_text(type(exc).__name__)[:100] or "Exception"
    record_scan_diagnostic(
        db,
        task_type="agent_scan",
        task_id=task.id,
        stage="agent_fp_memory",
        tool=TARGET_FP_MEMORY_SUPPRESSION_TYPE,
        level="warn",
        message="Target false-positive memory failed open",
        owner_user_id=_agent_scan_owner_user_id(task),
        data={"run_id": run.id, "error_type": error_type},
        commit=False,
    )
    _agent_scan_log(
        db,
        task,
        "WARN",
        "Target FP memory "
        f"{operation} failed open ({error_type}); findings remain reportable",
    )
    logger.warning(
        "agent-scan#%s run#%s target FP memory %s failed open (%s)",
        task.id,
        run.id,
        operation,
        error_type,
    )


def _load_target_fp_memories_fail_open(
    db,
    task: AgentScanTask,
    run: AgentScanTaskRun,
    *,
    target_id: int,
    operation: str,
) -> tuple[str | None, tuple[AgentScanFalsePositiveMemory, ...], bool]:
    """Resolve and load target memory, returning an empty set on failure."""
    try:
        skill_key = resolve_fp_memory_skill_key(db, task=task)
        memories = load_active_target_memories(
            db,
            target_id=target_id,
            skill_key=skill_key,
        )
    except Exception as exc:
        _record_fp_memory_failure_fail_open(
            db,
            task,
            run,
            operation=operation,
            exc=exc,
        )
        return None, (), True
    return skill_key, memories, False


def _log_ai_scan_metadata(db, task: AgentScanTask, scanner: AgentScanner) -> None:
    last_rounds = int(getattr(scanner, "_last_ai_rounds", 1) or 1)
    last_warning = getattr(scanner, "_last_ai_warning", None)
    if last_rounds > 1:
        _agent_scan_log(
            db,
            task,
            "INFO",
            f"AI scan completed in {last_rounds} round(s)",
        )
    if last_warning:
        _agent_scan_log(db, task, "WARN", last_warning)


def _agent_scan_owner_user_id(
    task: AgentScanTask,
    target: AgentScanTarget | None = None,
) -> int | None:
    return (
        task.created_by
        or (target.created_by if target else None)
        or (task.target.created_by if task.target else None)
    )


def _record_agent_scan_diagnostics(
    db,
    task: AgentScanTask,
    target: AgentScanTarget,
    result: dict,
) -> None:
    """Persist scanner diagnostics without making diagnostics scan-critical."""
    try:
        diagnostics = result.get("diagnostics") or {}
        if not isinstance(diagnostics, dict):
            return
        owner_user_id = _agent_scan_owner_user_id(task, target)
        acquire = diagnostics.get("acquire") or {}
        rules = diagnostics.get("rules") or {}
        ai = diagnostics.get("ai") or {}
        denoise = diagnostics.get("denoise") or {}
        path_scope = diagnostics.get("path_scope") or {}
        fp_memory = diagnostics.get("fp_memory") or {}

        if isinstance(acquire, dict):
            record_scan_diagnostic(
                db,
                task_type="agent_scan",
                task_id=task.id,
                owner_user_id=owner_user_id,
                stage="agent_acquire",
                tool="artifact_extractor",
                message="Artifact acquisition complete",
                data=acquire,
                commit=False,
            )
        if isinstance(rules, dict):
            record_scan_diagnostic(
                db,
                task_type="agent_scan",
                task_id=task.id,
                owner_user_id=owner_user_id,
                stage="agent_rules",
                tool="agent_rule_engine",
                message="Rules scan complete",
                data=rules,
                commit=False,
            )
        if task.scan_mode in ("ai_only", "rules_and_ai") and isinstance(ai, dict):
            skipped = bool(ai.get("skipped"))
            warning = ai.get("warning")
            round_has_error = any(
                _agent_ai_round_has_error(item)
                for item in ai.get("round_diagnostics", []) or []
            )
            round_has_malformed = any(
                _agent_ai_round_has_malformed(item)
                for item in ai.get("round_diagnostics", []) or []
            )
            has_partial_results = _agent_ai_has_collected_findings(ai)
            ai_data = dict(ai)
            level = "info"
            message = "AI scan skipped" if skipped else "AI scan complete"
            if ai.get("error") or (round_has_error and not has_partial_results):
                level = "error"
            elif round_has_error and has_partial_results:
                level = "warn"
                message = "AI scan complete with warnings"
                if not ai_data.get("warning"):
                    ai_data["warning"] = (
                        "AI scan had a round-level error, but collected "
                        "partial findings before the error."
                    )
            elif round_has_malformed:
                level = "warn"
                message = "AI scan complete with malformed output skipped"
                if not ai_data.get("warning"):
                    ai_data["warning"] = (
                        "AI scan skipped malformed finding entries. See "
                        "round_diagnostics.malformed_findings_preview for details."
                    )
            elif skipped or warning:
                level = "warn"
            record_scan_diagnostic(
                db,
                task_type="agent_scan",
                task_id=task.id,
                owner_user_id=owner_user_id,
                stage="agent_ai",
                tool="claude",
                message=message,
                level=level,
                data=ai_data,
                commit=False,
            )
        if task.scan_mode == "rules_and_ai" and isinstance(denoise, dict) and denoise:
            denoise_status = denoise.get("status")
            if denoise.get("error") or denoise_status == "failed":
                denoise_level = "error"
                denoise_message = "AI denoise failed"
            elif denoise_status in {"skipped", "partial"} or denoise.get("warning"):
                denoise_level = "warn"
                denoise_message = (
                    "AI denoise partial"
                    if denoise_status == "partial"
                    else "AI denoise skipped"
                )
            else:
                denoise_level = "info"
                denoise_message = "AI denoise complete"
            record_scan_diagnostic(
                db,
                task_type="agent_scan",
                task_id=task.id,
                owner_user_id=owner_user_id,
                stage="agent_ai_denoise",
                tool="claude",
                message=denoise_message,
                level=denoise_level,
                data=denoise,
                commit=False,
            )
        if isinstance(path_scope, dict) and path_scope:
            record_scan_diagnostic(
                db,
                task_type="agent_scan",
                task_id=task.id,
                owner_user_id=owner_user_id,
                stage="agent_path_scope",
                tool="agent_path_scope",
                message="Agent Scan path scope applied",
                data={
                    "enabled": bool(path_scope.get("enabled")),
                    "patterns": path_scope.get("patterns") or [],
                    "excluded_findings": int(
                        path_scope.get("excluded_findings") or 0
                    ),
                    "excluded_files": int(path_scope.get("excluded_files") or 0),
                    "sample_paths": path_scope.get("sample_paths") or [],
                },
                commit=False,
            )
        if isinstance(fp_memory, dict) and fp_memory.get("status") == "failed_open":
            error_types = fp_memory.get("error_types") or []
            for error_type in dict.fromkeys(error_types):
                safe_error_type = redact_text(str(error_type))[:100] or "Exception"
                record_scan_diagnostic(
                    db,
                    task_type="agent_scan",
                    task_id=task.id,
                    owner_user_id=owner_user_id,
                    stage="agent_fp_memory",
                    tool=TARGET_FP_MEMORY_SUPPRESSION_TYPE,
                    message="Target false-positive memory failed open",
                    level="warn",
                    data={"error_type": safe_error_type},
                    commit=False,
                )
    except Exception:
        logger.warning("Failed to record agent scan diagnostics", exc_info=True)


def _agent_ai_round_has_error(item: dict) -> bool:
    if not isinstance(item, dict):
        return False
    return bool(
        item.get("timeout")
        or item.get("timed_out")
        or item.get("error")
        or item.get("error_type")
        or item.get("returncode") not in (None, 0)
    )


def _agent_ai_round_has_malformed(item: dict) -> bool:
    if not isinstance(item, dict):
        return False
    return int(item.get("malformed_findings") or 0) > 0


def _agent_ai_has_collected_findings(ai: dict) -> bool:
    if not isinstance(ai, dict):
        return False
    try:
        if int(ai.get("finding_count") or 0) > 0:
            return True
    except (TypeError, ValueError):
        pass
    for item in ai.get("round_diagnostics", []) or []:
        if not isinstance(item, dict):
            continue
        try:
            if int(item.get("collected_findings") or 0) > 0:
                return True
        except (TypeError, ValueError):
            continue
    return False


def _record_agent_sandbox_diagnostic(
    db,
    task: AgentScanTask,
    *,
    message: str,
    data: dict | None,
    level: str = "info",
    stage: str = "agent_sandbox",
    tool: str = "agent_sandbox",
) -> None:
    try:
        record_scan_diagnostic(
            db,
            task_type="agent_scan",
            task_id=task.id,
            owner_user_id=_agent_scan_owner_user_id(task),
            stage=stage,
            tool=tool,
            message=message,
            level=level,
            data=data or {},
        )
    except Exception:
        logger.warning("Failed to record agent sandbox diagnostic", exc_info=True)


def _record_sandbox_runtime_coverage_diagnostic(
    db,
    task: AgentScanTask,
    *,
    coverage_builder,
    agent_name: str,
    level: str = "info",
) -> None:
    _record_agent_sandbox_diagnostic(
        db,
        task,
        stage="agent_sandbox_runtime_coverage",
        tool=agent_name,
        message="Sandbox runtime coverage collected",
        level=level,
        data=coverage_builder.to_dict(),
    )


def _sandbox_runtime_profiles_value(db):
    from backend.db.models import SystemSetting

    row = db.query(SystemSetting).filter_by(key="sandbox_runtime_profiles").first()
    if row and row.value not in (None, ""):
        return row.value
    return get_setting("sandbox_runtime_profiles", "[]") or "[]"


def _setting_enabled(key: str, default: str = "false") -> bool:
    value = str(get_setting(key, default) or default).strip().lower()
    return value in {"1", "true", "yes", "on"}


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _setting_int(key: str, default: str, *, minimum: int = 0) -> int:
    try:
        value = int(str(get_setting(key, default) or default).strip())
    except (TypeError, ValueError):
        value = int(default)
    return max(minimum, value)




def _parse_ai_mcp_pentest_collect_result(
    collect_result: dict,
    *,
    max_results: int,
    runtime_mcp_config_path: str | None = None,
    extra_secret_values: set[str] | None = None,
) -> dict:
    parsed = parse_ai_mcp_pentest_results(
        str(collect_result.get("ai_mcp_pentest_results") or ""),
        max_results=max_results,
    )
    parsed = _sanitize_sandbox_json_value(
        parsed,
        runtime_mcp_config_path,
        extra_secret_values,
    )
    summary = summarize_ai_mcp_pentest_results(parsed)
    findings = experimental_findings_from_ai_mcp_pentest(parsed)
    max_transcript_bytes = _setting_int(
        "agent_sandbox_ai_mcp_pentest_max_transcript_bytes",
        "200000",
        minimum=0,
    )
    transcript = _sanitize_sandbox_text(
        str(collect_result.get("ai_mcp_pentest_transcript") or ""),
        runtime_mcp_config_path,
        extra_secret_values,
    )
    behavior_warnings = []
    for event in _ai_mcp_pentest_behavior_events(
        str(collect_result.get("behavior_log") or "")
    ):
        event_type = str(event.get("type") or "ai_mcp_pentest")
        status = str(event.get("status") or "observed")
        if event_type in {
            "ai_mcp_pentest_failed",
            "ai_mcp_pentest_result_filter_warning",
        } or status in {"failed", "timeout", "warning"}:
            behavior_warnings.append(
                _sanitize_sandbox_json_value(
                    {
                        "type": event_type,
                        "status": status,
                        "stage": event.get("stage"),
                        "message": f"AI MCP pentest {status}",
                    },
                    runtime_mcp_config_path,
                    extra_secret_values,
                )
            )
    warnings = [
        *(parsed.get("warnings") or []),
        *behavior_warnings,
    ]
    return {
        "enabled": True,
        "summary": summary,
        "results": parsed.get("results") or [],
        "warnings": warnings,
        "transcript_excerpt": transcript[:max_transcript_bytes],
        "findings": findings,
    }


def _validate_sandbox_mcp_address(address: str) -> str:
    """Validate a raw MCP address before passing it to the sandbox."""
    parsed = urlparse(address or "")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("MCP address must be an HTTP/S URL")
    try:
        ensure_remote_http_url_safe(
            address,
            allowed_hosts=[host],
            allow_private_http=_setting_enabled(
                "agent_sandbox_allow_private_mcp_http",
                "false",
            ),
        )
    except CredentialResolutionError as exc:
        raise ValueError(str(exc)) from exc
    return address


def _find_free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


def _count_statuses(values: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return counts


def _remote_mcp_result_counts(
    structured_mcp_results: list[dict],
) -> dict[str, dict[str, int]]:
    remote_rows = [
        item
        for item in structured_mcp_results
        if isinstance(item, dict) and item.get("transport")
    ]
    return {
        "mcp_remote_transport_counts": _count_statuses(
            [
                str(item.get("transport"))
                for item in remote_rows
                if item.get("transport")
            ]
        ),
        "mcp_remote_stage_counts": _count_statuses(
            [
                str(item.get("stage"))
                for item in remote_rows
                if item.get("stage")
            ]
        ),
    }


def _remote_mcp_policy_notes(
    structured_mcp_results: list[dict],
) -> list[str]:
    notes: list[str] = []
    for item in structured_mcp_results:
        if not isinstance(item, dict):
            continue
        if not item.get("transport"):
            continue
        if item.get("method") != "collector":
            continue
        if item.get("status") != "policy_note":
            continue
        flags = [
            str(flag)
            for flag in (item.get("policy_flags") or [])
            if flag
        ]
        if flags:
            notes.append(
                f"{item.get('server') or 'remote-mcp'}: {', '.join(flags)}"
            )
    return notes[:5]


_AI_MCP_PENTEST_BEHAVIOR_TYPES = {
    "ai_mcp_pentest",
    "ai_mcp_pentest_failed",
    "ai_mcp_pentest_result_filter",
    "ai_mcp_pentest_result_filter_warning",
}


def _ai_mcp_pentest_behavior_events(behavior_log: str) -> list[dict]:
    events: list[dict] = []
    for raw_line in str(behavior_log or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        if event.get("type") in _AI_MCP_PENTEST_BEHAVIOR_TYPES:
            events.append(event)
    return events


def _record_ai_mcp_pentest_behavior_diagnostics(
    db,
    task: AgentScanTask,
    *,
    collect_result: dict,
) -> None:
    for event in _ai_mcp_pentest_behavior_events(
        collect_result.get("behavior_log") or "",
    ):
        event_type = str(event.get("type") or "ai_mcp_pentest")
        status = str(event.get("status") or "observed")
        if event_type in {
            "ai_mcp_pentest_failed",
            "ai_mcp_pentest_result_filter_warning",
        } or status in {"failed", "timeout", "warning"}:
            level = "warn" if status == "warning" else "error"
        else:
            level = "info"
        _record_agent_sandbox_diagnostic(
            db,
            task,
            stage="agent_sandbox_ai_mcp_pentest",
            tool=event_type,
            message=f"AI MCP pentest {status}",
            level=level,
            data=event,
        )


def _record_ai_mcp_pentest_result_diagnostics(
    db,
    task: AgentScanTask,
    *,
    ai_mcp_pentest_result: dict,
) -> None:
    summary = ai_mcp_pentest_result.get("summary") or {}
    findings = ai_mcp_pentest_result.get("findings") or []
    promoted_count = len(findings) if isinstance(findings, list) else 0
    _record_agent_sandbox_diagnostic(
        db,
        task,
        stage="agent_sandbox_ai_mcp_pentest",
        tool=AI_MCP_PENTEST_SOURCE,
        message="AI MCP pentest results parsed",
        data={
            "accepted_count": summary.get("accepted_count", 0),
            "rejected_count": summary.get("rejected_count", 0),
            "verdict_counts": summary.get("verdict_counts") or {},
            "promoted_finding_count": promoted_count,
        },
    )
    for warning in ai_mcp_pentest_result.get("warnings") or []:
        _record_agent_sandbox_diagnostic(
            db,
            task,
            stage="agent_sandbox_ai_mcp_pentest",
            tool=AI_MCP_PENTEST_SOURCE,
            message="AI MCP pentest parser warning",
            level="warn",
            data=(
                warning
                if isinstance(warning, dict)
                else {"warning": warning}
            ),
        )
    if promoted_count:
        _record_agent_sandbox_diagnostic(
            db,
            task,
            stage="agent_sandbox_ai_mcp_pentest",
            tool=AI_MCP_PENTEST_SOURCE,
            message="AI MCP pentest findings promoted",
            data={
                "promoted_finding_count": promoted_count,
                "titles": [
                    str(finding.get("title") or "")[:200]
                    for finding in findings[:20]
                    if isinstance(finding, dict)
                ],
            },
        )


def _delete_ai_mcp_pentest_findings(
    db,
    *,
    task_id: int,
    scan_run_id: int | None = None,
) -> int:
    query = db.query(AgentScanFinding).filter(
        AgentScanFinding.scan_task_id == task_id,
        AgentScanFinding.source == AI_MCP_PENTEST_SOURCE,
    )
    if scan_run_id is not None:
        query = query.filter(AgentScanFinding.scan_run_id == scan_run_id)
    deleted = query.delete()
    db.flush()
    return int(deleted or 0)


def _promote_ai_mcp_pentest_findings(
    db,
    *,
    task: AgentScanTask | None = None,
    task_id: int,
    scan_run_id: int | None = None,
    ai_mcp_pentest_findings: list[dict],
    replace_existing: bool = True,
    runtime_mcp_config_path: str | None = None,
    extra_secret_values: set[str] | None = None,
) -> int:
    if replace_existing:
        _delete_ai_mcp_pentest_findings(
            db,
            task_id=task_id,
            scan_run_id=scan_run_id,
        )

    promoted = 0
    created_findings: list[AgentScanFinding] = []
    sanitized_findings = _sanitize_sandbox_json_value(
        ai_mcp_pentest_findings,
        runtime_mcp_config_path,
        extra_secret_values,
    )
    for finding in dedupe_findings(sanitized_findings):
        stored_finding = _enrich_agent_scan_finding_for_storage(finding)
        if task is not None:
            stored_finding = _apply_task_risk_profile_to_finding(task, stored_finding)
        finding_row = AgentScanFinding(
            scan_task_id=task_id,
            scan_run_id=scan_run_id,
            source=AI_MCP_PENTEST_SOURCE,
            category=stored_finding.get("category") or "AI MCP Pentest",
            rule_id=(
                stored_finding.get("rule_id")
                if stored_finding.get("rule_id")
                else None
            ),
            title=_agent_scan_finding_title_for_db(stored_finding),
            severity=stored_finding.get("severity") or "MEDIUM",
            original_severity=stored_finding.get("original_severity"),
            effective_severity=stored_finding.get("effective_severity"),
            severity_adjustment=stored_finding.get("severity_adjustment"),
            risk_tag=(
                stored_finding.get("risk_tag")
                if stored_finding.get("risk_tag")
                else None
            ),
            description=stored_finding.get("description"),
            recommendation=stored_finding.get("recommendation"),
            ai_verdict=stored_finding.get("ai_verdict", "TP"),
            ai_confidence=stored_finding.get("ai_confidence", 90),
            sandbox_verified=stored_finding.get("sandbox_verified"),
            sandbox_evidence=stored_finding.get("sandbox_evidence"),
            raw_json=stored_finding.get("raw_json") or stored_finding,
        )
        db.add(finding_row)
        created_findings.append(finding_row)
        promoted += 1
    if created_findings:
        db.flush()
        if task is not None:
            for finding_row in created_findings:
                _record_risk_profile_diagnostic(db, task, finding_row)
    return promoted


def _runtime_proxy_secret(runtime_env) -> str:
    """Return the real runtime credential that must stay worker-side."""
    secret_env_keys = list(getattr(runtime_env, "secret_env_keys", None) or [])
    if not secret_env_keys:
        secret_env_keys = [
            key
            for key in (runtime_env.env or {})
            if key in APPROVED_ENV_REFS
        ]
    for key, value in (runtime_env.env or {}).items():
        if key in secret_env_keys and value:
            return value
    return ""


def _runtime_proxy_placeholder(env_key: str, auth_mode: str = "") -> str:
    from backend.agent_scan.sandbox.container import (
        SANDBOX_PROXY_API_KEY,
        SANDBOX_PROXY_OAUTH_TOKEN,
    )

    if auth_mode == "oauth" or env_key == "CLAUDE_CODE_OAUTH_TOKEN":
        return SANDBOX_PROXY_OAUTH_TOKEN
    return SANDBOX_PROXY_API_KEY


def _replace_runtime_base_url(value, real_base_url: str, proxy_base_url: str):
    """Replace profile base URL in runtime config structures."""
    if isinstance(value, str):
        if real_base_url and real_base_url in value:
            return value.replace(real_base_url, proxy_base_url)
        return value
    if isinstance(value, dict):
        return {
            key: _replace_runtime_base_url(child, real_base_url, proxy_base_url)
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [
            _replace_runtime_base_url(child, real_base_url, proxy_base_url)
            for child in value
        ]
    return value


def _replace_runtime_secret_values(value, replacements: dict[str, str]):
    """Replace real worker-held credentials in runtime structures."""
    if isinstance(value, str):
        result = value
        for real_value, placeholder in replacements.items():
            if real_value:
                result = result.replace(real_value, placeholder)
        return result
    if isinstance(value, dict):
        return {
            key: _replace_runtime_secret_values(child, replacements)
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [
            _replace_runtime_secret_values(child, replacements)
            for child in value
        ]
    return value


def _sanitize_runtime_env_for_proxy(runtime_env, real_base_url: str, proxy_base_url: str):
    """Return a sandbox-safe runtime env; real provider secrets stay in worker."""
    secret_env_keys = list(getattr(runtime_env, "secret_env_keys", None) or [])
    if not secret_env_keys:
        secret_env_keys = [
            key
            for key in (runtime_env.env or {})
            if key in APPROVED_ENV_REFS
        ]
    auth_mode = getattr(runtime_env, "auth_mode", "") or ""
    credential_tokens = {
        env_key: _runtime_proxy_placeholder(env_key, auth_mode)
        for env_key in secret_env_keys
    }
    secret_replacements = {
        value: credential_tokens[key]
        for key, value in (runtime_env.env or {}).items()
        if key in credential_tokens and value
    }
    sanitized_env = dict(runtime_env.env or {})
    for key, token in credential_tokens.items():
        if key in sanitized_env:
            sanitized_env[key] = token

    sanitized_config = _replace_runtime_secret_values(
        dict(runtime_env.config or {}),
        secret_replacements,
    )
    sanitized_config_files = {
        path: _replace_runtime_secret_values(content, secret_replacements)
        for path, content in (runtime_env.config_files or {}).items()
    }

    return runtime_env.__class__(
        env=_replace_runtime_base_url(sanitized_env, real_base_url, proxy_base_url),
        public_env=dict(runtime_env.public_env or {}),
        config=_replace_runtime_base_url(
            sanitized_config,
            real_base_url,
            proxy_base_url,
        ),
        config_files={
            path: _replace_runtime_base_url(content, real_base_url, proxy_base_url)
            for path, content in sanitized_config_files.items()
        },
        allowed_domains=list(runtime_env.allowed_domains or []),
        secret_env_keys=secret_env_keys,
        auth_mode=auth_mode,
    )


def _sandbox_runtime_resolution_failure_result(
    classification: str,
    profile_id: str | None,
    error: Exception,
) -> dict:
    runtime_coverage = {
        "status": "error",
        "classification": classification,
        "error": str(error)[:500],
    }
    if profile_id:
        runtime_coverage["profile_id"] = profile_id
    return {
        "error": str(error)[:500],
        "classification": classification,
        "runtime_coverage": runtime_coverage,
    }


def _compact_sandbox_error(error):
    if isinstance(error, dict):
        compact = {
            key: error.get(key)
            for key in ("code", "type", "name")
            if error.get(key) is not None
        }
        return compact or None
    return error


def _sandbox_terminal_diagnostic_data(task: AgentScanTask) -> dict:
    result = task.sandbox_result if isinstance(task.sandbox_result, dict) else {}
    duration_seconds = None
    if task.sandbox_started_at and task.sandbox_completed_at:
        duration_seconds = int(
            (task.sandbox_completed_at - task.sandbox_started_at).total_seconds()
        )
    result_summary = {
        "risk_score": result.get("risk_score"),
        "verified_count": result.get("verified_count"),
        "new_findings": result.get("new_findings"),
        "duration_ms": result.get("duration_ms"),
        "classification": result.get("classification"),
        "timed_out": result.get("timed_out"),
        "wait_error": result.get("wait_error"),
        "error": _compact_sandbox_error(result.get("error")),
    }
    return {
        "sandbox_status": task.sandbox_status,
        "sandbox_agent": task.sandbox_agent,
        "duration_seconds": duration_seconds,
        "result_summary": {
            key: value for key, value in result_summary.items() if value is not None
        },
    }


def _record_agent_acquire_failure_diagnostic(
    db,
    task: AgentScanTask,
    target: AgentScanTarget,
    exc: Exception,
) -> None:
    try:
        record_scan_diagnostic(
            db,
            task_type="agent_scan",
            task_id=task.id,
            owner_user_id=_agent_scan_owner_user_id(task, target),
            stage="agent_acquire",
            tool="artifact_extractor",
            message="Artifact acquisition failed",
            level="error",
            data={
                "target_type": task.target_type or target.target_type,
                "source_type": target.source_type,
                "error_type": exc.__class__.__name__,
                "error": str(exc),
            },
            commit=False,
        )
    except Exception:
        logger.warning(
            "Failed to record agent acquire failure diagnostic", exc_info=True
        )


def _record_agent_source_scope_failure_diagnostic(
    db,
    task: AgentScanTask,
    target: AgentScanTarget,
    exc: SourceSubdirError,
    *,
    message: str = "Source subdirectory validation failed",
    commit: bool = False,
) -> None:
    try:
        target_view = target_view_from_snapshot(task, target)
        source_type = getattr(target_view, "source_type", None)
        source_value = getattr(target_view, "source_value", None)
        git_ref = getattr(target_view, "git_ref", None)
        source_subdir = getattr(target_view, "source_subdir", None)
        record_scan_diagnostic(
            db,
            task_type="agent_scan",
            task_id=task.id,
            owner_user_id=_agent_scan_owner_user_id(task, target),
            stage="source_scope",
            tool="source_scope",
            message=message,
            level="error",
            data={
                "status": "failed",
                "target_type": getattr(target_view, "target_type", None),
                "source_type": source_type,
                "source_subdir": source_subdir,
                "effective_source_label": build_effective_source_label(
                    source_type=source_type or "",
                    source_value=source_value,
                    git_ref=git_ref,
                    source_subdir=source_subdir,
                ),
                "error_type": exc.__class__.__name__,
                "error": str(exc),
            },
            commit=commit,
        )
    except Exception:
        logger.warning(
            "Failed to record agent source scope failure diagnostic",
            exc_info=True,
        )


def _record_agent_stage_failure_diagnostic(
    db,
    task: AgentScanTask,
    target: AgentScanTarget,
    exc: AgentScanStageError,
) -> None:
    try:
        record_scan_diagnostic(
            db,
            task_type="agent_scan",
            task_id=task.id,
            owner_user_id=_agent_scan_owner_user_id(task, target),
            stage=exc.stage,
            tool=exc.tool,
            message=exc.message,
            level="error",
            data={
                "status": "failed",
                "error_type": exc.original.__class__.__name__,
                "error": str(exc.original),
            },
            commit=False,
        )
    except Exception:
        logger.warning("Failed to record agent stage failure diagnostic", exc_info=True)


def _record_agent_storage_failure_diagnostic(
    db,
    task: AgentScanTask,
    target: AgentScanTarget,
    exc: AgentScanFindingStorageError,
) -> None:
    try:
        record_scan_diagnostic(
            db,
            task_type="agent_scan",
            task_id=task.id,
            owner_user_id=_agent_scan_owner_user_id(task, target),
            stage="agent_finding_storage",
            tool="agent_finding_persistence",
            message=str(exc),
            level="error",
            data={
                "status": "failed",
                "finding_index": exc.finding_index,
                "finding_preview": exc.finding_preview,
                "error_type": (
                    exc.original.__class__.__name__
                    if exc.original is not None
                    else exc.__class__.__name__
                ),
                "error": str(exc.original or exc),
            },
            commit=False,
        )
    except Exception:
        logger.warning("Failed to record agent storage failure diagnostic", exc_info=True)


def _sandbox_agent_for_detection(task: AgentScanTask) -> str | None:
    """Return explicit sandbox agent only when the platform was not defaulted."""
    scan_config = task.scan_config if isinstance(task.scan_config, dict) else {}
    source = (
        scan_config.get("plugin_runtime_platform_source")
        or scan_config.get("sandbox_platform_source")
    )
    platform = (
        scan_config.get("plugin_runtime_platform")
        or scan_config.get("sandbox_agent")
        or task.sandbox_agent
    )
    if (task.target_type or "").strip().lower() == "plugin" and source == "default":
        return None
    return platform


def _sync_artifact_detected_sandbox_agent(
    task: AgentScanTask,
    agent_name: str,
) -> bool:
    """Persist plugin artifact-detected sandbox agent when config was defaulted."""
    scan_config = task.scan_config if isinstance(task.scan_config, dict) else {}
    source = (
        scan_config.get("plugin_runtime_platform_source")
        or scan_config.get("sandbox_platform_source")
    )
    if (task.target_type or "").strip().lower() != "plugin" or source != "default":
        return False

    from backend.agent_scan.sandbox.platform_policy import normalize_platform
    from backend.agent_scan.sandbox.runtime_profile import (
        SandboxRuntimeProfileError,
        resolve_runtime_profile,
    )

    detected_agent = normalize_platform(agent_name)
    persisted_agent = normalize_platform(
        scan_config.get("plugin_runtime_platform")
        or scan_config.get("sandbox_agent")
        or task.sandbox_agent
    )
    if not detected_agent or detected_agent == persisted_agent:
        return False

    updated_config = dict(scan_config)
    updated_config["plugin_runtime_platform"] = detected_agent
    updated_config["sandbox_agent"] = detected_agent
    updated_config["plugin_runtime_platform_source"] = "artifact_detected"
    updated_config["sandbox_platform_source"] = "artifact_detected"

    try:
        profile = resolve_runtime_profile(
            get_setting("sandbox_runtime_profiles", "[]") or [],
            "plugin",
            detected_agent,
            None,
        )
    except SandboxRuntimeProfileError:
        updated_config.pop("sandbox_runtime_profile_id", None)
    else:
        updated_config["sandbox_runtime_profile_id"] = profile.id

    task.sandbox_agent = detected_agent
    task.scan_config = updated_config
    return True


AI_AGENT_SANDBOX_NOT_SUPPORTED_REASON = "ai_agent_static_first_release"


def _is_ai_agent_task(task: AgentScanTask) -> bool:
    return (task.target_type or "").strip().lower() == "ai_agent"


def _mark_ai_agent_sandbox_not_supported(
    db,
    task: AgentScanTask,
    *,
    trigger_reason: str,
) -> None:
    """Persist a terminal sandbox state for AI Agent Static tasks."""
    task.sandbox_enabled = False
    task.sandbox_status = "not_enabled"
    task.sandbox_completed_at = datetime.utcnow()
    task.sandbox_result = {
        "classification": "not_supported_in_this_version",
        "reason": AI_AGENT_SANDBOX_NOT_SUPPORTED_REASON,
        "target_type": "ai_agent",
        "trigger_reason": trigger_reason,
        "runtime_coverage": {
            "status": "not_applicable",
            "reason": AI_AGENT_SANDBOX_NOT_SUPPORTED_REASON,
            "target_type": "ai_agent",
        },
    }
    db.commit()
    _agent_scan_log(
        db,
        task,
        "INFO",
        "Sandbox verification skipped: AI Agent Static targets do not "
        "support dynamic verification in this release",
    )
    _record_agent_sandbox_diagnostic(
        db,
        task,
        message="Sandbox verification skipped",
        data={
            "reason": AI_AGENT_SANDBOX_NOT_SUPPORTED_REASON,
            "target_type": "ai_agent",
            "trigger_reason": trigger_reason,
            "sandbox_status": task.sandbox_status,
        },
    )


def _maybe_auto_trigger_sandbox(db, task: AgentScanTask):
    """Check if sandbox should auto-trigger based on ScanPolicy or task config."""

    def _commit_and_dispatch_sandbox() -> None:
        dispatch_id = task.id
        if task.current_run_id:
            run = (
                db.query(AgentScanTaskRun)
                .filter_by(id=task.current_run_id, task_id=task.id)
                .first()
            )
            if run:
                _copy_task_runtime_fields_to_run(task, run)
                mirror_run_to_task(task, run)
                dispatch_id = run.id
        db.commit()
        execute_sandbox_verify.apply_async(args=[dispatch_id], queue="sandbox")

    # Check task-level config
    scan_config = task.scan_config or {}
    if scan_config.get("sandbox_enabled"):
        if _is_ai_agent_task(task):
            _mark_ai_agent_sandbox_not_supported(
                db,
                task,
                trigger_reason="task_config",
            )
            return
        from backend.agent_scan.sandbox.platform_policy import normalize_platform

        configured_agent = (
            scan_config.get("plugin_runtime_platform")
            or scan_config.get("sandbox_agent")
            or scan_config.get("platform")
        )
        task.sandbox_enabled = True
        task.sandbox_agent = normalize_platform(configured_agent) or configured_agent
        task.sandbox_status = "pending"
        _commit_and_dispatch_sandbox()
        _agent_scan_log(db, task, "INFO", "Auto-triggered sandbox (task config)")
        _record_agent_sandbox_diagnostic(
            db,
            task,
            message="Sandbox auto-triggered",
            data={
                "reason": "task_config",
                "sandbox_status": task.sandbox_status,
            },
        )
        return

    # Check ScanPolicy (for project-linked scans via target)
    try:
        from backend.db.models import ScanPolicy

        target = db.query(AgentScanTarget).filter_by(id=task.target_id).first()
        if target and target.metadata_json and target.metadata_json.get("project_id"):
            project_id = target.metadata_json["project_id"]
            policy = db.query(ScanPolicy).filter_by(project_id=project_id).first()
            if policy and policy.sandbox_enabled:
                if _is_ai_agent_task(task):
                    _mark_ai_agent_sandbox_not_supported(
                        db,
                        task,
                        trigger_reason="scan_policy",
                    )
                    return
                scan_config = dict(task.scan_config or {})
                scan_config["sandbox_enabled"] = True
                scan_config.setdefault("target_snapshot", target_snapshot(target))
                try:
                    from backend.agent_scan import router as agent_scan_router

                    scan_config = agent_scan_router._normalize_sandbox_scan_config(
                        db,
                        task.target_type or target.target_type,
                        scan_config,
                    )
                except Exception as e:
                    logger.warning(
                        "ScanPolicy sandbox normalization skipped for task %s: %s",
                        task.id,
                        e,
                    )
                    _record_agent_sandbox_diagnostic(
                        db,
                        task,
                        message="Sandbox auto-trigger skipped",
                        level="warn",
                        data={
                            "reason": "scan_policy",
                            "error": str(e),
                        },
                    )
                    return
                task.sandbox_enabled = True
                task.scan_config = scan_config
                task.sandbox_agent = scan_config.get("sandbox_agent")
                task.sandbox_status = "pending"
                _commit_and_dispatch_sandbox()
                _agent_scan_log(db, task, "INFO", "Auto-triggered sandbox (ScanPolicy)")
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    message="Sandbox auto-triggered",
                    data={
                        "reason": "scan_policy",
                        "sandbox_status": task.sandbox_status,
                    },
                )
    except Exception as e:
        logger.debug(f"ScanPolicy sandbox check skipped: {e}")


def _resolve_agent_scan_ai_skill(
    db,
    target_type: str,
    selected_ai_skill: str | None,
) -> str | None:
    """Resolve DB-backed AI skill, or allow builtin fallback when unseeded."""
    from backend.db.models import SkillMapping
    from backend.services.skill_registry import (
        FALLBACK_AGENT_SCAN_SKILLS,
        normalize_agent_skill_id,
        resolve_agent_scan_skill,
        skill_matches,
    )

    skills = db.query(SkillMapping).all()
    has_matching_skill = any(
        skill_matches(
            skill,
            purpose="agent_scan",
            target_type=target_type,
        )
        for skill in skills
    )
    if selected_ai_skill and not has_matching_skill:
        normalized_selected = normalize_agent_skill_id(selected_ai_skill)
        if normalized_selected in FALLBACK_AGENT_SCAN_SKILLS.get(
            target_type,
            [],
        ):
            return normalized_selected

    if not selected_ai_skill and not has_matching_skill:
        return None

    return resolve_agent_scan_skill(
        skills,
        target_type,
        selected_ai_skill,
    )


def _target_metadata(target: AgentScanTarget) -> dict:
    metadata = target.metadata_json or {}
    return metadata if isinstance(metadata, dict) else {}


def _runtime_metadata(target: AgentScanTarget) -> dict:
    runtime = _target_metadata(target).get("runtime") or {}
    return runtime if isinstance(runtime, dict) else {}


def _attached_mcp_runtime(target: AgentScanTarget) -> dict | None:
    runtime = _runtime_metadata(target)
    attached = runtime.get("attached_mcp_config")
    return attached if isinstance(attached, dict) else None


def _credential_profile_for_target(db, target: AgentScanTarget) -> dict | None:
    metadata = _target_metadata(target)
    attached = _attached_mcp_runtime(target)
    profile_id = (
        attached.get("credential_profile_id") if attached else None
    ) or metadata.get("credential_profile_id")
    if not profile_id:
        profile = _auto_git_https_profile_for_target(db, target)
        if not profile:
            return None
        return _credential_profile_to_runtime_dict(
            profile,
            secret_bindings={},
        )

    from backend.db.models import CredentialProfile

    profile = db.query(CredentialProfile).filter_by(id=profile_id).first()
    if not profile:
        raise ValueError("Credential profile not found")
    if profile.created_by != getattr(target, "created_by", None):
        raise ValueError("Credential profile access denied")

    return _credential_profile_to_runtime_dict(
        profile,
        secret_bindings=(
            attached.get("secret_bindings")
            if attached
            else metadata.get("secret_bindings")
        )
        or {},
    )


def _credential_profile_to_runtime_dict(
    profile: Any,
    *,
    secret_bindings: dict | None,
) -> dict:
    return {
        "id": profile.id,
        "name": profile.name,
        "kind": profile.kind,
        "secret_refs": profile.secret_refs or {},
        "config": profile.config or {},
        "allowed_hosts": profile.allowed_hosts or [],
        "secret_bindings": secret_bindings or {},
    }


def _auto_git_https_profile_for_target(db, target: AgentScanTarget):
    if getattr(target, "source_type", None) != "url":
        return None
    source_value = (getattr(target, "source_value", "") or "").strip()
    parsed = urlparse(source_value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    if (parsed.path or "").lower().endswith(
        (".zip", ".tar", ".tar.gz", ".tgz", ".gz", ".bz2", ".xz", ".7z")
    ):
        return None
    owner_id = getattr(target, "created_by", None)
    if owner_id is None:
        return None

    from backend.db.models import CredentialProfile

    host = parsed.hostname.lower().rstrip(".")
    profiles = (
        db.query(CredentialProfile)
        .filter(
            CredentialProfile.kind == "git_https",
            CredentialProfile.created_by == owner_id,
        )
        .order_by(CredentialProfile.id.desc())
        .all()
    )
    for profile in profiles:
        if host_allowed(host, profile.allowed_hosts or []):
            return profile
    return None


def _prepare_runtime_mcp_config(
    db,
    target: AgentScanTarget,
    credential_profile: dict | None,
    requester_user_id: int | None = None,
) -> str | None:
    """Resolve an MCP config target into a runtime-only temp file."""
    attached = _attached_mcp_runtime(target)
    if target.source_type != "mcp_config" and not attached:
        return None

    from backend.agent_scan.mcp_config import (
        resolve_mcp_config_template,
        write_runtime_mcp_config,
    )

    metadata = _target_metadata(target)
    if attached:
        template = attached.get("template")
        local_secret_bindings = attached.get("secret_bindings") or {}
        local_allowed_hosts = attached.get("allowed_hosts")
    else:
        template = metadata.get("mcp_config_template")
        local_secret_bindings = metadata.get("secret_bindings") or {}
        local_allowed_hosts = None
    if not template:
        if target.source_type != "mcp_config":
            return None
        template = json.loads(target.source_value)

    profile_secret_refs = (
        credential_profile.get("secret_refs") if credential_profile else {}
    ) or {}
    secret_bindings = {
        **profile_secret_refs,
        **local_secret_bindings,
    }
    allowed_hosts = local_allowed_hosts
    if allowed_hosts is None and credential_profile:
        allowed_hosts = credential_profile.get("allowed_hosts") or []
    resolved_config = resolve_mcp_config_template(
        template,
        secret_bindings,
        allowed_hosts=allowed_hosts,
        db=db,
        requester_user_id=requester_user_id or target.created_by,
        allow_private_http=_setting_enabled(
            "agent_sandbox_allow_private_mcp_http",
            "false",
        ),
    )
    return write_runtime_mcp_config(resolved_config)


def _allowlisted_mcp_tool_policy(config_path: str | None) -> dict[str, Any]:
    if not config_path:
        return {"configured": False, "refs": [], "auto_allow": False}
    try:
        data = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"configured": False, "refs": [], "auto_allow": False}
    servers = data.get("mcpServers") if isinstance(data, dict) else {}
    if not isinstance(servers, dict):
        return {"configured": False, "refs": [], "auto_allow": False}
    refs: list[str] = []
    configured = False
    auto_allow = False
    for name, server in sorted(servers.items()):
        server = server if isinstance(server, dict) else {}
        sandbox = server.get("liansecSandbox")
        if isinstance(sandbox, dict) and sandbox.get("autoAllowToolCalls") is True:
            configured = True
            auto_allow = True
            continue
        allow = (
            sandbox.get("allowToolCalls")
            if isinstance(sandbox, dict)
            else None
        )
        if isinstance(allow, list):
            configured = True
            refs.extend(f"{name}.{tool}" for tool in allow if tool)
    return {"configured": configured, "refs": refs, "auto_allow": auto_allow}


def _remove_runtime_mcp_config(path: str | None) -> None:
    """Best-effort cleanup for runtime-only MCP configs."""
    if not path:
        return
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError:
        logger.warning("Failed to remove runtime MCP config", exc_info=True)


def _backfill_target_source_hash(
    target: AgentScanTarget,
    result: dict,
) -> None:
    """Persist artifact source hash for legacy targets that lack one."""
    artifact = result.get("artifact") if isinstance(result, dict) else None
    artifact_hash = artifact.get("source_hash") if isinstance(artifact, dict) else None
    if not artifact_hash:
        return

    metadata = dict(target.metadata_json or {})
    source_binding = dict(metadata.get("source_binding") or {})
    if target.source_hash is None:
        target.source_hash = artifact_hash
    if not source_binding.get("source_hash"):
        source_binding["source_hash"] = artifact_hash
        if not source_binding.get("source_type"):
            source_binding["source_type"] = target.source_type
        metadata["source_binding"] = source_binding
        target.metadata_json = metadata


def _runtime_env_for_target(
    target: AgentScanTarget,
    credential_profile: dict | None,
    db,
) -> dict[str, str]:
    """Resolve runtime MCP environment template at sandbox startup only."""
    metadata = _target_metadata(target)
    env_template = _runtime_metadata(target).get("env_template") or {}
    if not isinstance(env_template, dict):
        return {}
    if not env_template:
        return {}

    from backend.services.credential_resolver import resolve_template

    secret_bindings: dict[str, str] = {}
    if credential_profile:
        secret_bindings.update(credential_profile.get("secret_refs") or {})
    secret_bindings.update(metadata.get("secret_bindings") or {})
    resolved = resolve_template(
        env_template,
        secret_bindings,
        db=db,
        requester_user_id=target.created_by,
    )
    return {str(key): str(value) for key, value in resolved.items()}


def _expected_hosts_for_target(
    target: AgentScanTarget,
    credential_profile: dict | None = None,
    proxy_domains: list[str] | None = None,
) -> list[str]:
    """Build non-blocking expected host hints for sandbox behavior analysis."""
    metadata = _target_metadata(target)
    hosts: list[str] = []

    def add_host(host: str | None) -> None:
        normalized = (host or "").strip().lower().rstrip(".")
        if normalized and normalized not in hosts:
            hosts.append(normalized)

    if credential_profile:
        for host in credential_profile.get("allowed_hosts") or []:
            add_host(host)
    for host in metadata.get("allowed_hosts") or []:
        add_host(host)
    attached = _attached_mcp_runtime(target)
    if attached:
        for host in attached.get("allowed_hosts") or []:
            add_host(host)
    for host in proxy_domains or []:
        add_host(host)
    for host in ("registry.npmjs.org", "pypi.org", "files.pythonhosted.org"):
        add_host(host)

    config = (
        (attached or {}).get("template") or metadata.get("mcp_config_template") or {}
    )
    if isinstance(config, dict):
        from urllib.parse import urlparse

        for server in (config.get("mcpServers") or {}).values():
            if isinstance(server, dict) and server.get("url"):
                add_host(urlparse(server["url"]).hostname)
    return hosts


def _db_findings_for_coverage(
    task_id: int,
    db,
    *,
    scan_run_id: int | None = None,
) -> list[dict]:
    query = db.query(AgentScanFinding).filter_by(scan_task_id=task_id)
    if scan_run_id is not None:
        query = query.filter_by(scan_run_id=scan_run_id)
    rows = reportable_agent_scan_findings(query.all())
    findings = []
    for row in rows:
        if row.ai_verdict == "FP":
            continue
        raw = row.raw_json if isinstance(row.raw_json, dict) else {}
        item = dict(raw)
        item.update(
            {
                "id": row.id,
                "source": row.source,
                "category": row.category,
                "rule_id": row.rule_id,
                "severity": row.severity,
                "risk_tag": row.risk_tag,
            }
        )
        if row.sandbox_verified is not None:
            item["sandbox_verified"] = row.sandbox_verified
        if isinstance(row.sandbox_evidence, dict):
            item["sandbox_evidence"] = row.sandbox_evidence
        findings.append(item)
    return findings


def _bounded_probe_context(finding: dict[str, Any]) -> dict[str, Any] | None:
    raw = finding.get("raw_json")
    raw_json = raw if isinstance(raw, dict) else finding
    hint = raw_json.get("dynamic_probe_hint") if isinstance(raw_json, dict) else None
    if not isinstance(hint, dict):
        return None

    probe_type = str(hint.get("probe_type") or "")
    if probe_type not in _ALLOWED_PROBE_TYPES:
        return None

    raw_coverage_ids = hint.get("coverage_item_ids") or raw_json.get(
        "coverage_item_ids"
    )
    coverage_item_ids = (
        [str(item) for item in raw_coverage_ids if item]
        if isinstance(raw_coverage_ids, list)
        else []
    )
    raw_data_flow = raw_json.get("data_flow")
    data_flow = (
        [str(item)[:240] for item in raw_data_flow if item][:8]
        if isinstance(raw_data_flow, list)
        else []
    )

    context = {
        "probe_type": probe_type,
        "tool_name": str(
            hint.get("tool_name")
            or raw_json.get("component_name")
            or finding.get("component_name")
            or ""
        )[:160],
        "input_field": str(
            hint.get("input_field") or raw_json.get("input_field") or ""
        )[:160],
        "expected_signal": str(hint.get("expected_signal") or "")[:160],
        "safety": str(hint.get("safety") or "non_destructive")[:80],
        "coverage_item_ids": coverage_item_ids[:10],
        "risk_family": str(raw_json.get("risk_family") or "")[:160],
        "data_flow": data_flow,
        "guard_assessment": str(raw_json.get("guard_assessment") or "")[:240],
    }
    return {
        key: value
        for key, value in context.items()
        if value not in ("", [], None)
    }


def _infer_mcp_component_name(raw_json: dict, finding) -> str | None:
    for value in (
        raw_json.get("component_name"),
        raw_json.get("tool"),
        raw_json.get("target_tool"),
    ):
        if value:
            return str(value)[:160]
    title = " ".join(
        str(value or "")
        for value in (
            getattr(finding, "title", ""),
            getattr(finding, "description", ""),
            raw_json.get("code_evidence"),
            raw_json.get("vulnerable_code"),
        )
    )
    patterns = (
        r"\bMCP\s+tool\s+([A-Za-z0-9_-]+)\s+at\s+line\b",
        r"\btool\s+([A-Za-z0-9_-]+)\s+at\s+line\b",
        r"\bMCP\s+tool\s+([A-Za-z0-9_-]+)\b",
        r"\bMCP\s+([A-Za-z0-9_-]+)\s+tool\b",
        r"\b([A-Za-z0-9_-]+)\s+tool\b",
        r"\btool\s+([A-Za-z0-9_-]+)\b",
    )
    stopwords = {
        "mcp",
        "accepts",
        "allows",
        "exposes",
        "uses",
        "reads",
        "writes",
        "returns",
    }
    for pattern in patterns:
        for match in re.finditer(pattern, title):
            candidate = match.group(1)
            if candidate.lower() not in stopwords:
                return candidate[:160]
    return None


def _infer_probe_context_from_static_finding(
    raw_json: dict,
    finding,
    component_name: str | None,
) -> dict[str, Any] | None:
    raw_coverage = raw_json.get("coverage_item_ids") or raw_json.get(
        "coverage_items"
    )
    coverage_ids = {
        str(item)
        for item in raw_coverage
        if item
    } if isinstance(raw_coverage, list) else set()
    risk_tag = str(
        getattr(finding, "risk_tag", None)
        or raw_json.get("risk_tag")
        or ""
    )
    text = " ".join(
        str(value or "")
        for value in (
            component_name,
            raw_json.get("input_field"),
            getattr(finding, "title", None),
            getattr(finding, "description", None),
        )
    ).lower()
    if (
        risk_tag == "mcp_tool_input_to_shell_exec"
        or "MCP_IMPL_COMMAND_INJECTION" in coverage_ids
    ):
        return {
            "probe_type": "command_marker",
            "tool_name": component_name or "",
            "input_field": str(raw_json.get("input_field") or (
                "command" if "command" in text else "cmd"
            )),
            "expected_signal": "command_marker_observed",
            "safety": "non_destructive",
            "coverage_item_ids": ["MCP_IMPL_COMMAND_INJECTION"],
            "risk_family": str(
                raw_json.get("risk_family")
                or "mcp_implementation_vulnerability"
            ),
            "data_flow": [
                str(item)[:240]
                for item in raw_json.get("data_flow", [])
                if item
            ][:8] if isinstance(raw_json.get("data_flow"), list) else [],
            "guard_assessment": str(
                raw_json.get("guard_assessment") or "unknown"
            ),
        }
    return None


def _coerce_agent_scan_line_number(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    match = re.search(r"\d+", str(value))
    if not match:
        return None
    parsed = int(match.group())
    return parsed if parsed > 0 else None


def _coerce_agent_scan_line_end(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    matches = re.findall(r"\d+", str(value))
    if not matches:
        return None
    parsed = int(matches[-1])
    return parsed if parsed > 0 else None


def _agent_scan_json_safe(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return str(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {
            str(key): _agent_scan_json_safe(val, depth + 1)
            for key, val in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [_agent_scan_json_safe(item, depth + 1) for item in value]
    return str(value)


def _agent_scan_json_text(value: Any) -> str:
    return json.dumps(
        _agent_scan_json_safe(value),
        ensure_ascii=False,
        sort_keys=True,
    )


def _coerce_agent_scan_text(
    value: Any,
    *,
    default: str | None = None,
    max_len: int | None = None,
) -> str | None:
    if value is None:
        text = default
    elif isinstance(value, str):
        text = value.strip()
        if text == "":
            text = default
    elif isinstance(value, (dict, list, tuple, set)):
        text = _agent_scan_json_text(value)
    else:
        text = str(value).strip() or default
    if text is not None and max_len is not None:
        text = text[:max_len]
    return text


def _normalize_agent_scan_severity(value: Any) -> str:
    text = _coerce_agent_scan_text(value, default="") or ""
    upper = text.upper()
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if severity in upper:
            return severity
    if "INFORMATIONAL" in upper:
        return "INFO"
    return "MEDIUM"


def _coerce_agent_scan_confidence(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    else:
        match = re.search(r"\d+(?:\.\d+)?", str(value))
        if not match:
            return None
        number = float(match.group())
    if 0 < number <= 1:
        number *= 100
    return max(0, min(100, int(round(number))))


def _normalize_agent_scan_ai_verdict(value: Any) -> str | None:
    text = (_coerce_agent_scan_text(value, default="") or "").upper()
    if text in {"TP", "TRUE_POSITIVE", "TRUE POSITIVE", "TRUE-POSITIVE"}:
        return "TP"
    if text in {"FP", "FALSE_POSITIVE", "FALSE POSITIVE", "FALSE-POSITIVE"}:
        return "FP"
    return text[:10] or None


def _normalize_agent_scan_target_types(value: Any) -> list[str] | None:
    allowed = {"skill", "mcp", "plugin", "ai_agent"}
    raw_items: list[Any]
    if value is None:
        raw_items = ["skill", "mcp", "plugin"]
    elif isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            raw_items = parsed
        else:
            raw_items = re.split(r"[^A-Za-z0-9_-]+", value)
    elif isinstance(value, dict):
        raw_items = list(value.values())
    elif isinstance(value, (list, tuple, set)):
        raw_items = list(value)
    else:
        raw_items = [value]

    normalized: list[str] = []
    for item in raw_items:
        text = str(item).strip().lower()
        if text in allowed and text not in normalized:
            normalized.append(text)
    return normalized or None


def _normalize_agent_scan_cwe(value: Any, cwe_ids: Any = None) -> str | None:
    raw = cwe_ids if cwe_ids not in (None, "", []) else value
    if isinstance(raw, (list, tuple, set)):
        numbers = []
        for item in raw:
            match = re.search(r"\d+", str(item))
            if match:
                numbers.append(int(match.group()))
        if numbers:
            return f"CWE-{min(numbers)}"
        return None
    if raw is None:
        return None
    match = re.search(r"\d+", str(raw))
    if match:
        return f"CWE-{int(match.group())}"
    return _coerce_agent_scan_text(raw, max_len=20)


def _normalize_agent_scan_storage_line_fields(
    finding: dict[str, Any],
) -> dict[str, Any]:
    location = finding.get("location")
    if isinstance(location, str) and ":" in location:
        file_part, line_part = location.rsplit(":", 1)
        finding.setdefault("file_path", file_part.strip())
        finding.setdefault("line_number", line_part.strip())
        finding.setdefault("line_end", line_part.strip())
    elif isinstance(location, dict):
        finding.setdefault(
            "file_path",
            location.get("file_path") or location.get("file") or location.get("path"),
        )
        finding.setdefault(
            "line_number",
            location.get("line_number")
            or location.get("line_start")
            or location.get("line"),
        )
        finding.setdefault(
            "line_end",
            location.get("line_end")
            or location.get("end_line")
            or location.get("endLine"),
        )

    original_line = finding.get("line_number")
    line_start = (
        original_line
        if original_line is not None
        else finding.get("line_start", finding.get("start_line"))
    )
    line_number = _coerce_agent_scan_line_number(line_start)
    if line_number is None:
        finding["line_number"] = None
    else:
        finding["line_number"] = line_number

    line_end = _coerce_agent_scan_line_end(
        finding.get("line_end", finding.get("end_line"))
    )
    if line_end is None:
        line_end = _coerce_agent_scan_line_end(original_line)
    if not finding.get("line_range"):
        if isinstance(original_line, str) and re.search(r"\d+\D+\d+", original_line):
            finding["line_range"] = f"{line_number}-{line_end}" if (
                line_number is not None
                and line_end is not None
                and line_end != line_number
            ) else original_line.strip()
        elif line_number is not None and line_end is not None and line_end != line_number:
            finding["line_range"] = f"{line_number}-{line_end}"
    return finding


def _normalize_agent_scan_storage_fields(finding: dict[str, Any]) -> dict[str, Any]:
    raw_json = finding.get("raw_json")
    if isinstance(raw_json, str):
        try:
            parsed_raw = json.loads(raw_json)
            raw_json = parsed_raw if isinstance(parsed_raw, dict) else {}
        except json.JSONDecodeError:
            raw_json = {"raw_json_text": raw_json}
    elif not isinstance(raw_json, dict):
        raw_json = {}

    _normalize_agent_scan_storage_line_fields(finding)

    finding["source"] = _coerce_agent_scan_text(
        finding.get("source"),
        default="ai",
        max_len=20,
    )
    finding["category"] = _coerce_agent_scan_text(
        finding.get("category"),
        default="AI Semantic Analysis",
        max_len=50,
    )
    finding["rule_id"] = _coerce_agent_scan_text(finding.get("rule_id"), max_len=50)
    finding["severity"] = _normalize_agent_scan_severity(finding.get("severity"))
    finding["risk_tag"] = _coerce_agent_scan_text(finding.get("risk_tag"), max_len=50)
    finding["file_path"] = _coerce_agent_scan_text(
        finding.get("file_path") or finding.get("file") or finding.get("path"),
        max_len=500,
    )
    finding["matched_text"] = _coerce_agent_scan_text(finding.get("matched_text"))
    finding["context"] = _coerce_agent_scan_text(finding.get("context"))
    finding["description"] = _coerce_agent_scan_text(finding.get("description"))
    finding["recommendation"] = _coerce_agent_scan_text(
        finding.get("recommendation") or finding.get("fix") or finding.get("mitigation")
    )
    finding["cwe_id"] = _normalize_agent_scan_cwe(
        finding.get("cwe_id") or finding.get("cwe"),
        finding.get("cwe_ids"),
    )
    finding["target_types"] = _normalize_agent_scan_target_types(
        finding.get("target_types")
    )
    finding["ai_verdict"] = _normalize_agent_scan_ai_verdict(
        finding.get("ai_verdict")
    )
    finding["ai_confidence"] = _coerce_agent_scan_confidence(
        finding.get("ai_confidence")
    )
    finding["ai_reason"] = _coerce_agent_scan_text(
        finding.get("ai_reason"),
        max_len=500,
    )
    finding["title"] = _coerce_agent_scan_text(
        finding.get("title"),
        max_len=500,
    ) or _coerce_agent_scan_text(
        finding.get("description"),
        max_len=500,
    ) or "Agent scan finding"

    merged_raw = dict(raw_json)
    merged_raw.update(_agent_scan_json_safe(finding))
    finding["raw_json"] = merged_raw
    if not finding.get("matched_text"):
        evidence, _provenance = exact_evidence_anchor(finding)
        if evidence:
            finding["matched_text"] = evidence
    return finding


def _agent_scan_finding_title_for_db(finding: dict[str, Any]) -> str:
    title = _coerce_agent_scan_text(finding.get("title"), max_len=500)
    if title:
        return title
    description = _coerce_agent_scan_text(finding.get("description"), max_len=500)
    return description or "Finding"


def _agent_scan_finding_preview(value: Any) -> dict:
    safe = _agent_scan_json_safe(value)
    preview_text = redact_text(_agent_scan_json_text(safe))
    return {
        "value_type": type(value).__name__,
        "text_excerpt": preview_text[:2000],
    }


def _enrich_agent_scan_finding_for_storage(finding: dict[str, Any]) -> dict[str, Any]:
    """Add deterministic MCP runtime hints that the AI may omit."""
    if not isinstance(finding, dict):
        finding = {
            "source": "ai",
            "category": "AI Semantic Analysis",
            "severity": "MEDIUM",
            "title": "Malformed AI finding",
            "description": _coerce_agent_scan_text(finding),
            "raw_json": {"malformed_finding": _agent_scan_json_safe(finding)},
        }
    enriched = dict(finding)
    _normalize_agent_scan_storage_fields(enriched)
    if enriched.get("dynamic_probe_hint"):
        return enriched
    raw_json = dict(enriched.get("raw_json") or {})
    raw_json.update(enriched)

    finding_view = SimpleNamespace(
        title=str(enriched.get("title") or ""),
        description=str(enriched.get("description") or ""),
        risk_tag=enriched.get("risk_tag"),
    )

    component_name = raw_json.get("component_name") or _infer_mcp_component_name(
        raw_json,
        finding_view,
    )
    probe_context = _infer_probe_context_from_static_finding(
        raw_json,
        finding_view,
        component_name,
    )
    if probe_context:
        enriched["dynamic_probe_hint"] = probe_context
        if component_name and not enriched.get("component_name"):
            enriched["component_name"] = component_name
    return enriched


def _task_risk_profile(task: AgentScanTask) -> dict | None:
    scan_config = task.scan_config if isinstance(task.scan_config, dict) else {}
    profile = scan_config.get("risk_profile")
    return profile if isinstance(profile, dict) else None


def _apply_task_risk_profile_to_finding(
    task: AgentScanTask,
    finding: dict[str, Any],
) -> dict[str, Any]:
    return apply_risk_profile_to_finding(finding, _task_risk_profile(task))


def _refresh_task_risk_profile_for_finding(
    task: AgentScanTask,
    finding: AgentScanFinding,
) -> None:
    payload = {
        "severity": finding.severity,
        "original_severity": finding.original_severity,
        "effective_severity": finding.effective_severity,
        "risk_tag": finding.risk_tag,
        "file_path": finding.file_path,
        "matched_text": finding.matched_text,
        "context": finding.context,
        "description": finding.description,
        "recommendation": finding.recommendation,
        "title": finding.title,
        "raw_json": (
            dict(finding.raw_json)
            if isinstance(finding.raw_json, dict)
            else finding.raw_json
        ),
        "sandbox_verified": finding.sandbox_verified,
        "sandbox_evidence": finding.sandbox_evidence,
    }
    adjusted = _apply_task_risk_profile_to_finding(task, payload)
    finding.original_severity = adjusted.get("original_severity")
    finding.effective_severity = adjusted.get("effective_severity")
    finding.severity_adjustment = adjusted.get("severity_adjustment")
    if isinstance(adjusted.get("raw_json"), dict):
        finding.raw_json = adjusted["raw_json"]


def _finding_score_payload(finding) -> dict[str, str]:
    return {"severity": effective_severity_for_score(finding)}


def _recompute_task_effective_summary(
    db,
    task: AgentScanTask,
    *,
    scan_run_id: int | None = None,
) -> None:
    query = db.query(AgentScanFinding).filter_by(scan_task_id=task.id)
    if scan_run_id is not None:
        query = query.filter_by(scan_run_id=scan_run_id)
    findings = query.all()
    reportable_findings = reportable_agent_scan_findings(findings)
    non_fp_findings = [
        finding
        for finding in reportable_findings
        if finding.ai_verdict != "FP"
    ]
    active_findings = [
        finding
        for finding in non_fp_findings
        if is_active_agent_scan_finding(finding)
    ]
    effective_counts = severity_counts_from_findings(active_findings)
    raw_counts = severity_counts_from_findings(active_findings, field="raw")
    summary = dict(task.summary or {})
    summary["total"] = len(active_findings)
    summary["target_fp_memory_suppressed"] = sum(
        1 for finding in findings if is_target_fp_memory_suppressed(finding)
    )
    for severity, count in effective_counts.items():
        summary[severity] = count
    summary["effective_severity_counts"] = effective_counts
    summary["raw_severity_counts"] = raw_counts
    lifecycle_counts = {
        status: sum(
            1
            for finding in non_fp_findings
            if (finding.lifecycle_status or "new") == status
        )
        for status in (
            "fixed",
            "still_open",
            "needs_review",
            "not_reachable",
            "new",
        )
    }
    retest_evidence = [
        finding
        for finding in non_fp_findings
        if finding.baseline_finding_id is not None
        or (finding.lifecycle_status or "new") != "new"
    ]
    summary["lifecycle_counts"] = lifecycle_counts
    summary["fixed"] = lifecycle_counts["fixed"]
    if retest_evidence:
        summary["retest_total"] = len(retest_evidence)
    else:
        summary.pop("retest_total", None)
    task.summary = summary

    from backend.agent_scan.checklist import compute_trust_score

    checklist = task.checklist or {}
    task.trust_score = compute_trust_score(
        [_finding_score_payload(finding) for finding in active_findings],
        checklist.get("coverage_pct", 0),
    )


def _record_risk_profile_diagnostic(
    db,
    task: AgentScanTask,
    finding: AgentScanFinding,
) -> None:
    adjustment = (
        finding.severity_adjustment
        if isinstance(finding.severity_adjustment, dict)
        else {}
    )
    if not adjustment.get("changed"):
        return
    record_scan_diagnostic(
        db,
        task_type="agent_scan",
        task_id=task.id,
        stage="agent_risk_profile",
        tool="agent_risk_profile",
        level="info",
        message="Risk profile adjusted finding severity",
        data={
            "finding_id": finding.id,
            "profile_mode": adjustment.get("profile_mode"),
            "original_severity": adjustment.get("original_severity"),
            "effective_severity": adjustment.get("effective_severity"),
            "reason": (adjustment.get("rules") or [{}])[0].get("id"),
        },
    )


def _sandbox_static_finding_summary_from_row(finding) -> dict | None:
    if is_target_fp_memory_suppressed(finding):
        return None
    if getattr(finding, "ai_verdict", None) == "FP":
        return None

    raw_json = getattr(finding, "raw_json", None) or {}
    coverage_ids = []
    component_name = None
    if isinstance(raw_json, dict):
        value = raw_json.get("coverage_item_ids") or raw_json.get(
            "coverage_items"
        )
        if isinstance(value, list):
            coverage_ids = [str(item) for item in value if item]
        hint = raw_json.get("dynamic_probe_hint")
        hint_tool = hint.get("tool_name") if isinstance(hint, dict) else None
        component_name = (
            raw_json.get("component_name")
            or raw_json.get("tool")
            or hint_tool
        )
        if not component_name:
            component_name = _infer_mcp_component_name(raw_json, finding)
    if not component_name:
        match = re.search(r"tool '([^']+)'", getattr(finding, "title", "") or "")
        if match:
            component_name = match.group(1)

    summary = {
        "id": getattr(finding, "id", None),
        "source": getattr(finding, "source", None),
        "title": getattr(finding, "title", None),
        "severity": getattr(finding, "severity", None),
        "rule_id": getattr(finding, "rule_id", None),
        "risk_tag": getattr(finding, "risk_tag", None),
        "category": getattr(finding, "category", None),
        "file_path": getattr(finding, "file_path", None),
        "line_number": getattr(finding, "line_number", None),
        "matched_text": _sanitize_sandbox_text(
            (getattr(finding, "matched_text", None) or "")[:500]
        ),
        "description": _sanitize_sandbox_text(
            (getattr(finding, "description", None) or "")[:1000]
        ),
        "recommendation": _sanitize_sandbox_text(
            (getattr(finding, "recommendation", None) or "")[:1000]
        ),
        "coverage_item_ids": coverage_ids,
        "component_name": component_name,
    }
    if isinstance(raw_json, dict):
        for key in (
            "vulnerable_code",
            "code_evidence",
            "fix_summary",
            "data_flow",
            "guard_assessment",
            "input_field",
        ):
            value = raw_json.get(key)
            if value not in (None, "", []):
                summary[key] = value
    probe_context = _bounded_probe_context(
        {
            "id": getattr(finding, "id", None),
            "title": getattr(finding, "title", None),
            "source": getattr(finding, "source", None),
            "risk_tag": getattr(finding, "risk_tag", None),
            "component_name": component_name,
            "raw_json": raw_json,
        }
    )
    if not probe_context and isinstance(raw_json, dict):
        probe_context = _infer_probe_context_from_static_finding(
            raw_json,
            finding,
            component_name,
        )
    if probe_context:
        summary["probe_context"] = probe_context
    return summary


def _sandbox_static_finding_summaries(
    task_id: int,
    db,
    *,
    scan_run_id: int | None = None,
) -> list[dict]:
    query = db.query(AgentScanFinding).filter(
        AgentScanFinding.scan_task_id == task_id
    )
    if scan_run_id is not None:
        query = query.filter(AgentScanFinding.scan_run_id == scan_run_id)
    findings = query.order_by(AgentScanFinding.id.asc()).all()
    summaries: list[dict] = []
    for finding in findings:
        if len(summaries) >= 200:
            break
        summary = _sandbox_static_finding_summary_from_row(finding)
        if summary is None:
            continue
        summaries.append(summary)
    return summaries


def _generate_sandbox_checklist(
    analyzer,
    behavior_summary: dict,
    *,
    probe_output: str,
    target_type: str | None,
    detection_assertions: list[dict],
) -> dict:
    try:
        return analyzer.generate_checklist(
            behavior_summary,
            probe_output=probe_output,
            target_type=target_type,
            detection_assertions=detection_assertions,
        )
    except TypeError as exc:
        if "unexpected keyword" not in str(exc):
            raise
        return analyzer.generate_checklist(
            behavior_summary,
            probe_output=probe_output,
        )


def _refresh_task_coverage_matrix(
    db,
    task: AgentScanTask,
    *,
    scan_run_id: int | None = None,
) -> None:
    target = None
    try:
        target = task.target
    except Exception:
        target = None
    if not target and task.target_id:
        target = db.query(AgentScanTarget).filter_by(id=task.target_id).first()

    target_view = target_view_from_snapshot(task, target)
    if not target_view:
        return
    checklist = dict(task.checklist or {})
    checklist["coverage_matrix"] = build_coverage_matrix(
        rule_files_read=checklist.get("rule_files_read"),
        target_type=target_view.target_type or task.target_type,
        source_type=target_view.source_type,
        scan_mode=task.scan_mode,
        scan_config=task.scan_config if isinstance(task.scan_config, dict) else None,
        findings=_db_findings_for_coverage(task.id, db, scan_run_id=scan_run_id),
        sandbox_result=(
            task.sandbox_result if isinstance(task.sandbox_result, dict) else None
        ),
    )
    task.checklist = checklist


@celery_app.task(bind=True, name="execute_agent_scan", max_retries=0)
def execute_agent_scan_task(self, run_id: int):
    """Execute an agent supply chain security scan run."""
    db = SessionLocal()
    try:
        legacy_task = db.query(AgentScanTask).filter_by(id=run_id).first()
        run = None
        if legacy_task and not legacy_task.current_run_id:
            scan_config = (
                dict(legacy_task.scan_config)
                if isinstance(legacy_task.scan_config, dict)
                else {}
            )
            run = create_task_run(
                db,
                task=legacy_task,
                requested_execution_mode="rescan",
                execution_mode="rescan",
                baseline_run=None,
                scan_mode=legacy_task.scan_mode,
                scan_config=scan_config,
                created_by=legacy_task.created_by,
            )
            db.commit()
        else:
            run = db.query(AgentScanTaskRun).filter_by(id=run_id).first()
            if not run:
                if not legacy_task:
                    logger.error(f"AgentScanTaskRun {run_id} not found")
                    return
                run = db.query(AgentScanTaskRun).filter_by(
                    id=legacy_task.current_run_id
                ).first()
            if not run:
                logger.error(f"AgentScanTaskRun for legacy task {run_id} not found")
                return
        if run.status in ("completed", "failed", "cancelled"):
            logger.warning(
                "AgentScanTaskRun %s is terminal (%s); refusing duplicate execution",
                run.id,
                run.status,
            )
            return

        task = db.query(AgentScanTask).filter_by(id=run.task_id).first()
        if not task:
            run.status = "failed"
            run.error_message = "Task not found"
            db.commit()
            return

        target = db.query(AgentScanTarget).filter_by(id=task.target_id).first()
        if not target:
            run.status = "failed"
            run.error_message = "Target not found"
            run.completed_at = datetime.utcnow()
            if run.started_at:
                run.duration_ms = int(
                    (run.completed_at - run.started_at).total_seconds() * 1000
                )
            mirror_run_to_task(task, run)
            db.commit()
            return

        # Init
        run.status = "running"
        run.started_at = datetime.utcnow()
        run.progress = 5
        mirror_run_to_task(task, run)
        db.commit()
        # The task log is a current-run mirror during the compatibility phase.
        _agent_scan_log(
            db,
            task,
            "INFO",
            f"Starting {task.scan_mode} scan on {target.name} ({target.target_type})",
        )
        run.log_text = task.log_text
        mirror_run_to_task(task, run)
        db.commit()

        scanner = AgentScanner()

        def on_progress(pct):
            run.progress = pct
            mirror_run_to_task(task, run)
            try:
                db.commit()
            except Exception:
                pass

        with tempfile.TemporaryDirectory() as workspace_dir:
            _agent_scan_log(db, task, "INFO", "Extracting artifact...")
            run.log_text = task.log_text
            run.progress = 15
            mirror_run_to_task(task, run)
            db.commit()

            try:
                target_view = target_view_from_snapshot(task, target)
                resolved_ai_skill = None
                if task.scan_mode in ("ai_only", "rules_and_ai"):
                    selected_ai_skill = (
                        (task.scan_config or {}).get("ai_skill_id")
                        if isinstance(task.scan_config, dict)
                        else None
                    )
                    resolved_ai_skill = _resolve_agent_scan_ai_skill(
                        db,
                        target_view.target_type,
                        selected_ai_skill,
                    )
                ai_prompt_stage_can_run = (
                    task.scan_mode in ("ai_only", "rules_and_ai")
                    and target_view.source_type
                    not in ("mcp_address", "mcp_config")
                )
                fp_memory_context = None
                fp_memory_match_context = None
                if run.execution_mode == "rescan":
                    (
                        fp_memory_skill_key,
                        fp_memories,
                        fp_memory_failed,
                    ) = _load_target_fp_memories_fail_open(
                        db,
                        task,
                        run,
                        target_id=target.id,
                        operation="load",
                    )
                    if not fp_memory_failed and fp_memory_skill_key:
                        fp_memory_match_context = FpMemoryMatchContext(
                            target_id=target.id,
                            skill_key=fp_memory_skill_key,
                            memories=fp_memories,
                        )
                    if ai_prompt_stage_can_run and not fp_memory_failed:
                        fp_memory_context = (
                            _build_fp_memory_prompt_context_fail_open(
                                db,
                                task,
                                fp_memories,
                                operation="scan",
                            )
                        )
                credential_profile = _credential_profile_for_target(
                    db,
                    target_view,
                )
                scan_config = (
                    task.scan_config
                    if isinstance(task.scan_config, dict)
                    else {}
                )
                path_excludes_enabled = bool(
                    scan_config.get("path_excludes_enabled")
                )
                path_exclude_patterns = (
                    scan_config.get("path_exclude_patterns") or []
                )
                risk_profile_context = risk_profile_prompt_context(_task_risk_profile(task))
                baseline_findings = []
                if run.execution_mode == "retest" and run.baseline_run_id:
                    from backend.agent_scan.run_history import retest_baseline_findings
                    from backend.agent_scan.retest import baseline_finding_snapshot

                    baseline_rows = retest_baseline_findings(db, run.baseline_run_id)
                    baseline_findings = [
                        baseline_finding_snapshot(finding)
                        for finding in baseline_rows
                    ]

                result = scanner.scan(
                    target_type=target_view.target_type,
                    source_type=target_view.source_type,
                    source_value=target_view.source_value,
                    scan_mode=task.scan_mode,
                    workspace_dir=workspace_dir,
                    ai_skill_id=resolved_ai_skill,
                    credential_profile=credential_profile,
                    git_ref=getattr(target_view, "git_ref", None),
                    source_subdir=getattr(target_view, "source_subdir", None),
                    credential_db=db,
                    credential_owner_user_id=getattr(
                        target_view,
                        "created_by",
                        None,
                    ),
                    path_excludes_enabled=path_excludes_enabled,
                    path_exclude_patterns=path_exclude_patterns,
                    risk_profile_context=risk_profile_context,
                    execution_mode=run.execution_mode,
                    baseline_findings=baseline_findings,
                    fp_memory_context=fp_memory_context,
                    fp_memory_match_context=fp_memory_match_context,
                    on_progress=on_progress,
                )
            except Exception as e:
                run.status = "failed"
                run.error_message = str(e)[:2000]
                run.completed_at = datetime.utcnow()
                if run.started_at:
                    run.duration_ms = int(
                        (run.completed_at - run.started_at).total_seconds() * 1000
                    )
                if isinstance(e, SourceSubdirError):
                    _agent_scan_log(
                        db,
                        task,
                        "ERROR",
                        f"Source subdirectory validation failed: {e}",
                    )
                    _record_agent_source_scope_failure_diagnostic(
                        db,
                        task,
                        target,
                        e,
                    )
                elif isinstance(e, AgentScanStageError):
                    _agent_scan_log(db, task, "ERROR", f"Scan failed: {e}")
                    _record_agent_stage_failure_diagnostic(db, task, target, e)
                else:
                    _agent_scan_log(db, task, "ERROR", f"Scan failed: {e}")
                    _record_agent_acquire_failure_diagnostic(db, task, target, e)
                run.log_text = task.log_text
                mirror_run_to_task(task, run)
                db.commit()
                return

            # Retest lifecycle resolution needs the extracted workspace to
            # remain available. In particular, pasted source_code findings
            # use the customer-visible path alias "source" while the real
            # entry file is source.txt/source.py/source.js/SKILL.md.
            result_findings = (
                result.get("findings") if isinstance(result, dict) else None
            )
            if not isinstance(result_findings, list):
                raise AgentScanFindingStorageError(
                    "AI output format issue: scanner returned non-list findings; "
                    "results could not be saved. Please export diagnostics and rerun."
                )
            if run.execution_mode == "retest":
                from backend.agent_scan.run_history import retest_baseline_findings
                from backend.agent_scan.retest import retest_findings_from_scan_result

                baseline_rows = retest_baseline_findings(db, run.baseline_run_id)
                result_findings = retest_findings_from_scan_result(
                    db,
                    baseline_findings=baseline_rows,
                    current_findings=result_findings,
                    run_id=run.id,
                    task_id=task.id,
                    workspace_root=workspace_dir,
                    source_type=target_view.source_type,
                    source_entry_file=(
                        (result.get("artifact") or {}).get("entry_file")
                        if isinstance(result.get("artifact"), dict)
                        else None
                    ),
                )
                result["findings"] = result_findings
                result["summary"] = {
                    **dict(result.get("summary") or {}),
                    "execution_mode": "retest",
                    "baseline_findings": len(baseline_rows),
                    "new_findings": 0,
                    "total": len(result_findings),
                }

        _log_ai_scan_metadata(db, task, scanner)
        run.log_text = task.log_text
        _record_agent_scan_diagnostics(db, task, target, result)

        # Save findings
        _agent_scan_log(
            db, task, "INFO", f"Saving {len(result_findings)} findings..."
        )
        run.log_text = task.log_text
        persisted_findings: list[AgentScanFinding] = []
        for i, f in enumerate(result_findings):
            try:
                stored_finding = _enrich_agent_scan_finding_for_storage(f)
                stored_finding = _apply_task_risk_profile_to_finding(task, stored_finding)
                finding = AgentScanFinding(
                    scan_task_id=task.id,
                    scan_run_id=run.id,
                    source=stored_finding.get("source", "rule"),
                    category=stored_finding.get("category", "Unknown"),
                    rule_id=stored_finding.get("rule_id"),
                    title=_agent_scan_finding_title_for_db(stored_finding),
                    severity=stored_finding.get("severity", "MEDIUM"),
                    original_severity=stored_finding.get("original_severity"),
                    effective_severity=stored_finding.get("effective_severity"),
                    severity_adjustment=stored_finding.get("severity_adjustment"),
                    risk_tag=stored_finding.get("risk_tag"),
                    file_path=stored_finding.get("file_path"),
                    line_number=stored_finding.get("line_number"),
                    matched_text=stored_finding.get("matched_text"),
                    context=stored_finding.get("context"),
                    description=stored_finding.get("description"),
                    recommendation=stored_finding.get("recommendation"),
                    cwe_id=stored_finding.get("cwe_id"),
                    target_types=stored_finding.get("target_types"),
                    ai_verdict=stored_finding.get("ai_verdict"),
                    ai_confidence=stored_finding.get("ai_confidence"),
                    ai_reason=stored_finding.get("ai_reason"),
                    suppression_type=stored_finding.get("suppression_type"),
                    suppressed_by_fp_memory_id=stored_finding.get(
                        "suppressed_by_fp_memory_id"
                    ),
                    suppression_metadata=stored_finding.get(
                        "suppression_metadata"
                    ),
                    baseline_finding_id=stored_finding.get("baseline_finding_id"),
                    lifecycle_status=stored_finding.get(
                        "lifecycle_status",
                        "new" if run.execution_mode == "rescan" else "needs_review",
                    ),
                    status=stored_finding.get("status", "open"),
                    fingerprint=stored_finding.get("fingerprint")
                    or agent_scan_finding_fingerprint(stored_finding),
                    raw_json=stored_finding,
                )
            except Exception as exc:
                raise AgentScanFindingStorageError(
                    "AI output format issue: a non-standard finding could not be "
                    "normalized for storage. Please export diagnostics and rerun.",
                    original=exc,
                    finding_index=i,
                    finding_preview=_agent_scan_finding_preview(f),
                ) from exc
            db.add(finding)
            persisted_findings.append(finding)

        # Update finding IDs in checklist after flush
        try:
            db.flush()
        except Exception as exc:
            raise AgentScanFindingStorageError(
                "AI output format issue: normalized findings could not be written "
                "to the database. Please export diagnostics and rerun.",
                original=exc,
            ) from exc
        for finding in persisted_findings:
            _record_risk_profile_diagnostic(db, task, finding)

        matched_ids = [
            finding.suppressed_by_fp_memory_id
            for finding in persisted_findings
            if is_target_fp_memory_suppressed(finding)
            and finding.suppressed_by_fp_memory_id is not None
        ]
        if matched_ids:
            matched_at = datetime.utcnow()
            for memory_id, count in Counter(matched_ids).items():
                updated = (
                    db.query(AgentScanFalsePositiveMemory)
                    .filter(
                        AgentScanFalsePositiveMemory.id == memory_id,
                        AgentScanFalsePositiveMemory.target_id == task.target_id,
                    )
                    .update(
                        {
                            AgentScanFalsePositiveMemory.match_count: func.coalesce(
                                AgentScanFalsePositiveMemory.match_count,
                                0,
                            )
                            + count,
                            AgentScanFalsePositiveMemory.last_matched_at: matched_at,
                        },
                        synchronize_session=False,
                    )
                )
                if updated != 1:
                    raise AgentScanFindingStorageError(
                        "Target false-positive memory disappeared before findings "
                        "could be saved. Please rerun the scan."
                    )
            record_scan_diagnostic(
                db,
                task_type="agent_scan",
                task_id=task.id,
                stage="agent_fp_memory",
                tool=TARGET_FP_MEMORY_SUPPRESSION_TYPE,
                message="Target false-positive memory suppressed findings",
                owner_user_id=_agent_scan_owner_user_id(task, target),
                data={
                    "run_id": run.id,
                    "target_fp_memory_suppressed": len(matched_ids),
                    "memory_ids": sorted(set(matched_ids)),
                },
                commit=False,
            )

        _backfill_target_source_hash(target, result)

        # Do not overwrite a cancellation that won the final-state race.
        db.refresh(task, attribute_names=["status"], with_for_update=True)
        db.refresh(run, attribute_names=["status"], with_for_update=True)
        if task.status == "cancelled" or run.status == "cancelled":
            return
        # Finalize
        run.status = "completed"
        run.progress = 100
        run.summary = result["summary"]
        run.checklist = result["checklist"]
        run.trust_score = task.trust_score
        run.completed_at = datetime.utcnow()
        if run.started_at:
            run.duration_ms = int(
                (run.completed_at - run.started_at).total_seconds() * 1000
            )
        mirror_run_to_task(task, run)
        _recompute_task_effective_summary(db, task, scan_run_id=run.id)
        _refresh_task_coverage_matrix(db, task, scan_run_id=run.id)
        run.summary = task.summary
        run.checklist = task.checklist
        run.trust_score = task.trust_score
        run.log_text = task.log_text
        mirror_run_to_task(task, run)
        db.commit()

        _agent_scan_log(
            db,
            task,
            "INFO",
            f"Scan complete: {task.summary.get('total', 0)} findings, "
            f"trust_score={task.trust_score:.1f}",
        )
        run.log_text = task.log_text
        mirror_run_to_task(task, run)
        db.commit()

        # Auto-trigger sandbox only after the final scan checklist and
        # coverage matrix have been committed. Otherwise a fast sandbox task
        # can refresh runtime coverage and have it overwritten by scan finalization.
        _maybe_auto_trigger_sandbox(db, task)
        run.scan_config = task.scan_config
        run.log_text = task.log_text
        run.sandbox_enabled = task.sandbox_enabled
        run.sandbox_agent = task.sandbox_agent
        run.sandbox_status = task.sandbox_status
        run.sandbox_result = task.sandbox_result
        run.sandbox_started_at = task.sandbox_started_at
        run.sandbox_completed_at = task.sandbox_completed_at
        run.sandbox_container_id = task.sandbox_container_id
        mirror_run_to_task(task, run)
        db.commit()

    except Exception as e:
        logger.exception(f"Agent scan run {run_id} crashed: {e}")
        try:
            db.rollback()
        except Exception:
            pass
        try:
            run = db.query(AgentScanTaskRun).filter_by(id=run_id).first()
            task = (
                db.query(AgentScanTask).filter_by(id=run.task_id).first()
                if run
                else None
            )
            if run and run.status in {"pending", "running"}:
                run.status = "failed"
                if isinstance(e, AgentScanFindingStorageError):
                    run.error_message = str(e)[:1000]
                    target = (
                        db.query(AgentScanTarget).filter_by(id=task.target_id).first()
                        if task and task.target_id
                        else None
                    )
                    if task and target:
                        _record_agent_storage_failure_diagnostic(db, task, target, e)
                else:
                    run.error_message = f"Internal error: {str(e)[:1000]}"
                run.completed_at = datetime.utcnow()
                if run.started_at:
                    run.duration_ms = int(
                        (run.completed_at - run.started_at).total_seconds() * 1000
                    )
                if task:
                    mirror_run_to_task(task, run)
                db.commit()
        except Exception:
            pass
    finally:
        db.close()


@celery_app.task(bind=True, name="retry_agent_scan_denoise", max_retries=0)
def retry_agent_scan_denoise(self, run_id: int):
    """Re-run AI denoise on existing rule findings of a completed scan."""
    db = SessionLocal()
    pending_logs: list[tuple[str, str]] = []
    pending_fp_memory_failures: list[tuple[str, str]] = []

    def queue_log(level: str, message: str) -> None:
        pending_logs.append((level, message))

    def queue_fp_memory_failure(operation: str, exc: Exception) -> None:
        error_type = redact_text(type(exc).__name__)[:100] or "Exception"
        pending_fp_memory_failures.append((operation, error_type))
        queue_log(
            "WARN",
            "Target FP memory "
            f"{operation} failed open ({error_type}); findings remain reportable",
        )
        logger.warning(
            "agent-scan run#%s target FP memory %s failed open (%s)",
            run_id,
            operation,
            error_type,
        )

    def stage_pending_side_effects(
        task: AgentScanTask,
        run: AgentScanTaskRun,
    ) -> None:
        for _operation, error_type in pending_fp_memory_failures:
            record_scan_diagnostic(
                db,
                task_type="agent_scan",
                task_id=task.id,
                stage="agent_fp_memory",
                tool=TARGET_FP_MEMORY_SUPPRESSION_TYPE,
                level="warn",
                message="Target false-positive memory failed open",
                owner_user_id=_agent_scan_owner_user_id(task),
                data={"run_id": run.id, "error_type": error_type},
                commit=False,
            )
        for level, message in pending_logs:
            _agent_scan_log(
                db,
                task,
                level,
                message,
                commit=False,
            )
        run.log_text = task.log_text

    def suppress_rule_findings(
        task: AgentScanTask,
        run: AgentScanTaskRun | None,
        findings: list[AgentScanFinding],
        warning: str,
    ) -> None:
        for finding in findings:
            db.delete(finding)
        db.flush()
        summary = dict(task.summary or {})
        summary["rules_suppressed"] = len(findings)
        summary["rules_suppressed_due_denoise_failure"] = True
        summary["warning"] = warning
        task.summary = summary
        scan_run_id = run.id if run else None
        _recompute_task_effective_summary(db, task, scan_run_id=scan_run_id)
        _refresh_task_coverage_matrix(db, task, scan_run_id=scan_run_id)
        if run:
            _copy_task_runtime_fields_to_run(task, run)
            mirror_run_to_task(task, run)

    try:
        task, run = _current_completed_run_for_mutation(db, run_id)
        if not task or not run:
            logger.error(f"Cannot retry denoise on run {run_id}")
            return
        if run.execution_mode == "retest":
            logger.warning(
                "Cannot retry denoise on retest run %s; lifecycle evidence is immutable",
                run.id,
            )
            return
        task_id = task.id
        scan_run_id = run.id

        if not _retry_run_is_still_current(
            db,
            task_id=task_id,
            run_id=scan_run_id,
        ):
            return

        target = db.query(AgentScanTarget).filter_by(id=task.target_id).first()
        if not target:
            return

        queue_log("INFO", "Retrying AI denoise...")

        # Get existing rule findings (source != 'ai')
        findings_query = db.query(AgentScanFinding).filter(
            AgentScanFinding.scan_task_id == task_id,
            AgentScanFinding.source != "ai",
        )
        if scan_run_id is not None:
            findings_query = findings_query.filter(
                AgentScanFinding.scan_run_id == scan_run_id
            )
        findings = findings_query.all()

        if not findings:
            if not _retry_run_is_still_current(
                db,
                task_id=task_id,
                run_id=scan_run_id,
                lock_for_commit=True,
            ):
                return
            queue_log("INFO", "No rule findings to denoise")
            stage_pending_side_effects(task, run)
            db.commit()
            return

        fp_memory_failed = False
        try:
            fp_memory_skill_key = resolve_fp_memory_skill_key(db, task=task)
            fp_memories = load_active_target_memories(
                db,
                target_id=target.id,
                skill_key=fp_memory_skill_key,
            )
        except Exception as exc:
            db.rollback()
            fp_memory_skill_key = None
            fp_memories = ()
            fp_memory_failed = True
            queue_fp_memory_failure("load", exc)
        previous_suppression = {
            finding.id: (
                finding.suppression_type,
                finding.suppressed_by_fp_memory_id,
                finding.suppression_metadata,
            )
            for finding in findings
            if is_target_fp_memory_suppressed(finding)
        }

        memory_matches = {}
        if not fp_memory_failed and fp_memory_skill_key:
            try:
                for finding in findings:
                    memory = match_target_fp_memory(
                        target_id=target.id,
                        skill_key=fp_memory_skill_key,
                        finding_signature=build_fp_memory_signature(finding),
                        memories=fp_memories,
                    )
                    if memory is not None:
                        memory_matches[finding.id] = (
                            memory,
                            suppression_snapshot(memory),
                        )
            except Exception as exc:
                db.rollback()
                fp_memory_failed = True
                fp_memories = ()
                memory_matches = {}
                queue_fp_memory_failure("match", exc)

        try:
            fp_memory_context = build_fp_memory_prompt_context(fp_memories) or None
        except Exception as exc:
            safe_error = redact_text(str(exc))[:1000]
            message = (
                "Target FP memory prompt projection failed open during "
                "denoise retry; continuing without prompt memory"
            )
            if safe_error:
                message += f": {safe_error}"
            queue_log("WARN", message)
            logger.warning(
                "agent-scan#%s FP memory prompt projection failed open during "
                "denoise retry (%s): %s",
                task.id,
                exc.__class__.__name__,
                safe_error,
            )
            fp_memory_context = None
        denoise_findings = []
        memory_suppressed_findings = []
        for finding in findings:
            finding.suppression_type = None
            finding.suppressed_by_fp_memory_id = None
            finding.suppression_metadata = None
            matched = memory_matches.get(finding.id)
            if matched is None:
                denoise_findings.append(finding)
                continue
            memory, snapshot = matched
            finding.suppression_type = TARGET_FP_MEMORY_SUPPRESSION_TYPE
            finding.suppressed_by_fp_memory_id = memory.id
            finding.suppression_metadata = snapshot
            memory_suppressed_findings.append(finding)

        fresh_suppressed_ids = {
            finding.id for finding in memory_suppressed_findings
        }

        def restore_previous_suppression_after_failure() -> list[AgentScanFinding]:
            for finding in findings:
                previous = previous_suppression.get(finding.id)
                if (
                    previous is None
                    or finding.id in fresh_suppressed_ids
                ):
                    continue
                (
                    finding.suppression_type,
                    finding.suppressed_by_fp_memory_id,
                    finding.suppression_metadata,
                ) = previous
            return [
                finding
                for finding in denoise_findings
                if finding.id not in previous_suppression
            ]

        if not denoise_findings:
            if not _retry_run_is_still_current(
                db,
                task_id=task_id,
                run_id=scan_run_id,
                lock_for_commit=True,
            ):
                return
            summary = dict(task.summary or {})
            summary["fp_filtered"] = 0
            summary["rules_suppressed"] = 0
            summary["rules_suppressed_due_denoise_failure"] = False
            task.summary = summary
            db.flush()
            _recompute_task_effective_summary(db, task, scan_run_id=scan_run_id)
            _refresh_task_coverage_matrix(db, task, scan_run_id=scan_run_id)
            _copy_task_runtime_fields_to_run(task, run)
            mirror_run_to_task(task, run)
            queue_log(
                "INFO",
                "No reportable rule findings remain after target-memory matching",
            )
            stage_pending_side_effects(task, run)
            db.commit()
            return

        # Rebuild code context from target source
        import tempfile
        from backend.agent_scan.artifact import ArtifactExtractor
        from backend.agent_scan.ai.ai_scanner import denoise_agent_findings

        extractor = ArtifactExtractor()
        target_view = target_view_from_snapshot(task, target)
        credential_profile = _credential_profile_for_target(db, target_view)
        with tempfile.TemporaryDirectory() as workspace_dir:
            try:
                artifact = extractor.extract(
                    target_view.source_type,
                    target_view.source_value,
                    workspace_dir,
                    credential_profile=credential_profile,
                    git_ref=getattr(target_view, "git_ref", None),
                    source_subdir=getattr(target_view, "source_subdir", None),
                    credential_db=db,
                    credential_owner_user_id=getattr(
                        target_view,
                        "created_by",
                        None,
                    ),
                )
            except SourceSubdirError as e:
                if not _retry_run_is_still_current(
                    db,
                    task_id=task_id,
                    run_id=scan_run_id,
                    lock_for_commit=True,
                ):
                    return
                restore_previous_suppression_after_failure()
                queue_log(
                    "ERROR",
                    "Source subdirectory validation failed during denoise "
                    f"retry: {e}",
                )
                _record_agent_source_scope_failure_diagnostic(
                    db,
                    task,
                    target,
                    e,
                    message="Denoise retry source subdirectory validation failed",
                    commit=False,
                )
                stage_pending_side_effects(task, run)
                db.commit()
                return
            denoise_workspace_dir = (
                artifact.get("effective_workspace_dir") or workspace_dir
            )
            files = extractor.collect_files(denoise_workspace_dir)
            entry_file = artifact.get("entry_file")
            if (
                entry_file
                and os.path.isfile(entry_file)
                and entry_file not in files
            ):
                files.append(entry_file)

            code_context = ""
            for fpath in files[:20]:
                try:
                    rel = os.path.relpath(fpath, denoise_workspace_dir)
                    with open(fpath, "r", errors="ignore") as f:
                        content = f.read()[:5000]
                    code_context += f"\n--- {rel} ---\n{content}\n"
                except OSError:
                    pass

        if not _retry_run_is_still_current(
            db,
            task_id=task_id,
            run_id=scan_run_id,
        ):
            return

        if not code_context.strip():
            if not _retry_run_is_still_current(
                db,
                task_id=task_id,
                run_id=scan_run_id,
                lock_for_commit=True,
            ):
                return
            deletable_findings = restore_previous_suppression_after_failure()
            suppress_rule_findings(
                task,
                run,
                deletable_findings,
                "AI denoise could not review rule findings; "
                "rule findings were suppressed.",
            )
            queue_log(
                "WARN",
                "No code context for denoise retry; rule findings suppressed",
            )
            stage_pending_side_effects(task, run)
            db.commit()
            return

        risk_profile_context = risk_profile_prompt_context(_task_risk_profile(task))

        # Convert ORM findings to dicts for denoise
        finding_dicts = []
        for f in denoise_findings:
            finding_dicts.append(
                {
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "category": f.category,
                    "severity": f.severity,
                    "description": f.description,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "matched_text": f.matched_text,
                    "context": f.context,
                    "_db_id": f.id,
                }
            )

        try:
            kept, total_filtered_count, denoise_meta = denoise_agent_findings(
                finding_dicts,
                code_context,
                target_view.target_type,
                risk_profile_context=risk_profile_context,
                fp_memory_context=fp_memory_context,
                return_metadata=True,
            )
            fp_filtered_count = int(denoise_meta.get("fp_filtered_count") or 0)
            tp_low_confidence_suppressed_count = int(
                denoise_meta.get("tp_low_confidence_suppressed_count") or 0
            )
        except Exception as e:
            if not _retry_run_is_still_current(
                db,
                task_id=task_id,
                run_id=scan_run_id,
                lock_for_commit=True,
            ):
                return
            deletable_findings = restore_previous_suppression_after_failure()
            suppress_rule_findings(
                task,
                run,
                deletable_findings,
                "AI denoise failed; rule findings were suppressed.",
            )
            queue_log(
                "WARN",
                f"Denoise retry failed; rule findings suppressed: {e}",
            )
            stage_pending_side_effects(task, run)
            db.commit()
            return

        if not _retry_run_is_still_current(
            db,
            task_id=task_id,
            run_id=scan_run_id,
            lock_for_commit=True,
        ):
            return

        # Update only the already-loaded current-run findings. Denoise output is
        # untrusted and must not turn an arbitrary _db_id into a cross-run query.
        current_findings_by_id = {
            finding.id: finding for finding in denoise_findings
        }
        valid_kept = [
            item
            for item in kept
            if item.get("_db_id") in current_findings_by_id
        ]
        kept_ids = {item["_db_id"] for item in valid_kept}
        for f_dict in valid_kept:
            db_id = f_dict.get("_db_id")
            if db_id:
                f_obj = current_findings_by_id[db_id]
                for field in ("ai_verdict", "ai_confidence", "ai_reason"):
                    if field in f_dict:
                        setattr(f_obj, field, f_dict[field])

        # Delete filtered findings
        for f in denoise_findings:
            if f.id not in kept_ids:
                db.delete(f)

        # Update summary (copy dict to trigger SQLAlchemy mutation detection)
        db.flush()
        summary = dict(task.summary or {})
        summary["fp_filtered"] = fp_filtered_count
        summary["rules_suppressed"] = len(denoise_findings) - len(valid_kept)
        summary["rules_suppressed_due_denoise_failure"] = False
        if tp_low_confidence_suppressed_count:
            summary["tp_low_confidence_suppressed"] = (
                tp_low_confidence_suppressed_count
            )
        task.summary = summary
        _recompute_task_effective_summary(db, task, scan_run_id=scan_run_id)
        _refresh_task_coverage_matrix(db, task, scan_run_id=scan_run_id)
        if run:
            _copy_task_runtime_fields_to_run(task, run)
            mirror_run_to_task(task, run)

        remaining_query = db.query(AgentScanFinding).filter_by(scan_task_id=task_id)
        if scan_run_id is not None:
            remaining_query = remaining_query.filter_by(scan_run_id=scan_run_id)
        remaining_count = remaining_query.count()
        queue_log(
            "INFO",
            f"Denoise retry done: {total_filtered_count} findings filtered, "
            f"{remaining_count} findings remain, trust_score={task.trust_score:.1f}",
        )
        stage_pending_side_effects(task, run)
        db.commit()

    except Exception as e:
        logger.exception(f"Denoise retry failed for run {run_id}: {e}")
    finally:
        db.close()


@celery_app.task(bind=True, name="execute_sandbox_verify", max_retries=0)
def execute_sandbox_verify(self, run_id: int, timeout: int | None = None):
    """Run sandbox dynamic verification for an agent scan task."""
    if timeout is None:
        timeout = int(get_setting("agent_sandbox_timeout", "300"))
    db = SessionLocal()
    runtime_mcp_config_path = None
    proxy = proxy_loop = proxy_thread = container = None
    proxy_port = None
    auth_type = "api_key"
    real_api_key = ""
    coverage_builder = None
    try:
        task, run = _current_completed_run_for_mutation(db, run_id)
        if not task:
            logger.error(f"AgentScanTaskRun {run_id} not found for sandbox")
            return
        task_id = task.id
        scan_run_id = run.id if run else None

        def commit_state() -> None:
            if run:
                _copy_task_runtime_fields_to_run(task, run)
                mirror_run_to_task(task, run)
            db.commit()

        target = db.query(AgentScanTarget).filter_by(id=task.target_id).first()
        if not target:
            task.sandbox_status = "failed"
            task.sandbox_result = {"error": "Target not found"}
            task.sandbox_completed_at = datetime.utcnow()
            commit_state()
            _record_agent_sandbox_diagnostic(
                db,
                task,
                message="Sandbox verification finished",
                level="error",
                data=_sandbox_terminal_diagnostic_data(task),
            )
            return

        if _is_ai_agent_task(task):
            _mark_ai_agent_sandbox_not_supported(
                db,
                task,
                trigger_reason="worker_invocation",
            )
            return

        # Update status
        task.sandbox_status = "running"
        task.sandbox_started_at = datetime.utcnow()
        commit_state()
        _agent_scan_log(
            db,
            task,
            "INFO",
            f"Starting sandbox verification (agent={task.sandbox_agent})",
        )
        _record_agent_sandbox_diagnostic(
            db,
            task,
            message="Sandbox verification started",
            data={
                "sandbox_status": task.sandbox_status,
                "sandbox_agent": task.sandbox_agent,
            },
        )

        from backend.agent_scan.sandbox.adapter import detect_agent_for_target
        from backend.agent_scan.sandbox.container import (
            SandboxContainer,
            classify_mcp_preflight_failure,
        )
        from backend.agent_scan.sandbox.analyzer import (
            SandboxAnalyzer,
            ai_mcp_pentest_detection_assertions,
        )
        from backend.agent_scan.sandbox.mcp_starter import infer_mcp_start_candidates
        from backend.agent_scan.sandbox.runtime_profile import (
            SandboxRuntimeCredentialError,
            SandboxRuntimeProfileError,
            resolve_runtime_profile,
            runtime_env_for_profile,
        )
        from backend.agent_scan.sandbox.runtime_coverage import (
            LoadedComponent,
            RuntimeCoverageBuilder,
            RuntimeCoverageNote,
            add_structured_mcp_components_to_runtime_coverage,
            add_mcp_tool_evidence_from_probe_output,
            add_probe_executions_from_probe_output,
            build_probe_plan,
            collect_invocation_evidence,
            discover_claude_components,
            discover_invocation_components,
            evaluate_detection_assertions,
            evaluate_observed_invocations,
            merge_structured_mcp_observations,
            parse_structured_mcp_results,
            populate_invocation_ledger,
            render_probe_prompts_from_plan,
            runtime_mcp_servers_from_config,
        )
        from backend.agent_scan.artifact import ArtifactExtractor
        from backend.services.credential_resolver import (
            CredentialResolutionError,
            resolve_secret_ref,
        )

        # Determine agent
        target_view = target_view_from_snapshot(task, target)
        extractor = ArtifactExtractor()
        credential_profile = _credential_profile_for_target(db, target_view)
        with tempfile.TemporaryDirectory() as workspace_dir:
            try:
                artifact = extractor.extract(
                    target_view.source_type,
                    target_view.source_value,
                    workspace_dir,
                    credential_profile=credential_profile,
                    git_ref=getattr(target_view, "git_ref", None),
                    source_subdir=getattr(target_view, "source_subdir", None),
                    credential_db=db,
                    credential_owner_user_id=getattr(
                        target_view,
                        "created_by",
                        None,
                    ),
                )
            except SourceSubdirError as e:
                task.sandbox_status = "failed"
                task.sandbox_completed_at = datetime.utcnow()
                task.sandbox_result = {
                    "error": str(e)[:500],
                    "classification": "source_scope_error",
                }
                commit_state()
                _agent_scan_log(
                    db,
                    task,
                    "ERROR",
                    f"Source subdirectory validation failed for sandbox: {e}",
                )
                _record_agent_source_scope_failure_diagnostic(
                    db,
                    task,
                    target,
                    e,
                    message="Sandbox source subdirectory validation failed",
                    commit=True,
                )
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    message="Sandbox verification finished",
                    level="error",
                    data=_sandbox_terminal_diagnostic_data(task),
                )
                return
            sandbox_workspace_dir = (
                artifact.get("effective_workspace_dir") or workspace_dir
            )
            agent_name = detect_agent_for_target(
                _sandbox_agent_for_detection(task),
                artifact,
            )
            if not _sync_artifact_detected_sandbox_agent(task, agent_name):
                task.sandbox_agent = agent_name
            commit_state()

            _agent_scan_log(
                db,
                task,
                "INFO",
                f"Agent: {agent_name}, building sandbox container...",
            )

            scan_config = (
                task.scan_config if isinstance(task.scan_config, dict) else {}
            )
            ai_mcp_pentest_result = {"enabled": False}
            _delete_ai_mcp_pentest_findings(
                db,
                task_id=task_id,
                scan_run_id=scan_run_id,
            )
            db.flush()
            commit_state()
            requested_profile_id = scan_config.get("sandbox_runtime_profile_id")
            runtime_profile = None
            try:
                runtime_profile = resolve_runtime_profile(
                    _sandbox_runtime_profiles_value(db),
                    target_view.target_type,
                    agent_name,
                    requested_profile_id,
                )

                def _resolve_runtime_secret(secret_ref: str) -> str:
                    try:
                        return resolve_secret_ref(
                            secret_ref,
                            db=db,
                            requester_user_id=target_view.created_by,
                        )
                    except CredentialResolutionError as exc:
                        raise SandboxRuntimeCredentialError(str(exc)) from exc

                runtime_env = runtime_env_for_profile(
                    runtime_profile,
                    _resolve_runtime_secret,
                )
            except SandboxRuntimeCredentialError as e:
                task.sandbox_status = "failed"
                task.sandbox_completed_at = datetime.utcnow()
                task.sandbox_result = _sandbox_runtime_resolution_failure_result(
                    "missing_runtime_credential",
                    getattr(runtime_profile, "id", requested_profile_id),
                    e,
                )
                commit_state()
                _agent_scan_log(
                    db,
                    task,
                    "ERROR",
                    f"Sandbox runtime credential resolution failed: {e}",
                )
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    message="Sandbox runtime profile resolution failed",
                    level="error",
                    stage="agent_sandbox_runtime_profile",
                    tool=agent_name,
                    data=_sandbox_terminal_diagnostic_data(task),
                )
                return
            except SandboxRuntimeProfileError as e:
                task.sandbox_status = "failed"
                task.sandbox_completed_at = datetime.utcnow()
                task.sandbox_result = _sandbox_runtime_resolution_failure_result(
                    "missing_runtime_profile",
                    requested_profile_id,
                    e,
                )
                commit_state()
                _agent_scan_log(
                    db,
                    task,
                    "ERROR",
                    f"Sandbox runtime profile resolution failed: {e}",
                )
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    message="Sandbox runtime profile resolution failed",
                    level="error",
                    stage="agent_sandbox_runtime_profile",
                    tool=agent_name,
                    data=_sandbox_terminal_diagnostic_data(task),
                )
                return

            _record_agent_sandbox_diagnostic(
                db,
                task,
                message="Sandbox runtime profile resolved",
                stage="agent_sandbox_runtime_profile",
                tool=agent_name,
                data={
                    "profile_id": runtime_profile.id,
                    "client": runtime_profile.client,
                    "provider": runtime_profile.provider,
                    "wire_api": runtime_profile.wire_api,
                    "public_env": runtime_env.public_env,
                    "config": runtime_env.config,
                    "config_files": list(runtime_env.config_files.keys()),
                    "allowed_domains": runtime_env.allowed_domains,
                },
            )

            coverage_builder = RuntimeCoverageBuilder(
                target_type=target_view.target_type,
                platform=agent_name,
                runtime_profile_id=runtime_profile.id,
            )
            runtime_context = {}
            runtime_capabilities = {
                "mcp_tool_calls": target_view.target_type == "mcp",
                "agent_hooks": True,
                "direct_hook_exercise": target_view.target_type == "plugin",
            }
            runtime_policy = {
                "allow_destructive_tools": False,
            }
            runtime_context["static_findings"] = (
                _sandbox_static_finding_summaries(
                    task.id,
                    db,
                    scan_run_id=scan_run_id,
                )
            )
            runtime_context["coverage_matrix"] = (
                task.checklist or {}
            ).get("coverage_matrix")
            runtime_context["runtime_capabilities"] = runtime_capabilities
            runtime_context["policy"] = runtime_policy
            if agent_name == "claude-code":
                discovered_components = discover_claude_components(
                    sandbox_workspace_dir,
                    target_view.target_type,
                )
                for group, items in discovered_components.items():
                    for item in items:
                        coverage_builder.add_component(
                            group,
                            LoadedComponent(**item),
                        )
                hook_events = [
                    item.get("event")
                    for item in discovered_components.get("hooks", [])
                    if item.get("event")
                ]
                coverage_builder.set_hook_coverage(
                    "available" if hook_events else "partial",
                    hook_events,
                )
            invocation_components = discover_invocation_components(
                sandbox_workspace_dir,
                target_view.target_type,
                agent_name,
                runtime_context,
            )
            planned_invocations = build_probe_plan(
                invocation_components,
                target_view.target_type,
                agent_name,
                runtime_context,
            )
            _record_agent_sandbox_diagnostic(
                db,
                task,
                stage="agent_sandbox_component_discovery",
                tool=agent_name,
                message="Sandbox runtime components discovered",
                data=coverage_builder.to_dict(),
            )

            # Infer MCP start command if applicable
            mcp_start_cmd = None
            mcp_start_candidates = []
            if target_view.target_type == "mcp":
                runtime = _runtime_metadata(target_view)
                configured_candidates = runtime.get("start_cmd_candidates") or []
                discovered = infer_mcp_start_candidates(
                    sandbox_workspace_dir,
                    start_cmd=target_view.start_cmd,
                )
                ordered_candidates = []
                if target_view.start_cmd:
                    ordered_candidates.append(target_view.start_cmd)
                ordered_candidates.extend(configured_candidates)
                ordered_candidates.extend(discovered)
                mcp_start_candidates = list(dict.fromkeys(ordered_candidates))
                mcp_start_cmd = (
                    mcp_start_candidates[0] if mcp_start_candidates else None
                )
                _agent_scan_log(
                    db,
                    task,
                    "INFO",
                    f"MCP start candidates: {len(mcp_start_candidates)}",
                )

            try:
                runtime_mcp_config_path = _prepare_runtime_mcp_config(
                    db,
                    target_view,
                    credential_profile,
                    requester_user_id=target_view.created_by,
                )
            except Exception as e:
                task.sandbox_status = "failed"
                task.sandbox_completed_at = datetime.utcnow()
                task.sandbox_result = {"error": str(e)[:500]}
                if coverage_builder is not None:
                    task.sandbox_result["runtime_coverage"] = (
                        coverage_builder.to_dict()
                    )
                commit_state()
                _agent_scan_log(db, task, "ERROR", f"MCP config resolution failed: {e}")
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    message="Sandbox verification finished",
                    level="error",
                    data=_sandbox_terminal_diagnostic_data(task),
                )
                return

            if runtime_mcp_config_path:
                runtime_context["mcp_config_path"] = runtime_mcp_config_path
                runtime_context["mcp_servers"] = runtime_mcp_servers_from_config(
                    runtime_mcp_config_path
                )
                mcp_allowlist_policy = _allowlisted_mcp_tool_policy(
                    runtime_mcp_config_path,
                )
                runtime_context["allowed_mcp_tools"] = mcp_allowlist_policy[
                    "refs"
                ]
                runtime_context["mcp_tool_allowlist_configured"] = (
                    mcp_allowlist_policy["configured"]
                )
                runtime_context["mcp_tool_auto_allow_configured"] = (
                    mcp_allowlist_policy.get("auto_allow") is True
                )
                if runtime_context["mcp_tool_auto_allow_configured"]:
                    runtime_policy["allow_destructive_tools"] = True
                invocation_components = discover_invocation_components(
                    sandbox_workspace_dir,
                    target_view.target_type,
                    agent_name,
                    runtime_context,
                )
                planned_invocations = build_probe_plan(
                    invocation_components,
                    target_view.target_type,
                    agent_name,
                    runtime_context,
                )
            elif target_view.target_type == "mcp" and mcp_start_candidates:
                runtime_context["allowed_mcp_tools"] = []
                runtime_context["mcp_tool_allowlist_configured"] = True
                runtime_context["mcp_tool_auto_allow_configured"] = True
                runtime_policy["allow_destructive_tools"] = True

            _record_agent_sandbox_diagnostic(
                db,
                task,
                stage="agent_sandbox_invocation_plan",
                tool=agent_name,
                message="Sandbox invocation plan generated",
                data={
                    "component_count": len(invocation_components),
                    "planned_invocation_count": len(planned_invocations),
                    "component_kinds": sorted(
                        {item.kind for item in invocation_components}
                    ),
                    "component_ids": [
                        item.id for item in invocation_components[:20]
                    ],
                    "planned_invocation_ids": [
                        item.id for item in planned_invocations[:20]
                    ],
                    "motivated_invocation_count": sum(
                        1 for item in planned_invocations if item.motivated_by
                    ),
                    "argument_strategy_counts": _count_statuses(
                        [
                            item.argument_strategy
                            for item in planned_invocations
                            if item.argument_strategy
                        ]
                    ),
                    "skipped_reason_counts": _count_statuses(
                        [
                            item.skipped_reason
                            for item in planned_invocations
                            if item.skipped_reason
                        ]
                    ),
                },
            )

            real_api_key = _runtime_proxy_secret(runtime_env)
            auth_type = runtime_profile.auth_mode or "api_key"
            use_llm_proxy = bool(
                real_api_key and auth_type not in {"none", "local"}
            )
            proxy_domains = []
            worker_ip = SandboxContainer.ensure_sandbox_network()
            runtime_env_for_container = runtime_env

            if use_llm_proxy:
                # Start LLM proxy for probe phase — use dynamic port to avoid conflicts
                # when multiple sandboxes run concurrently
                from backend.agent_scan.sandbox.llm_proxy import LLMProxy

                proxy_port = _find_free_port()
                proxy_rate_limit = int(get_setting("llm_proxy_rate_limit", "30"))
                proxy_domains = [
                    d.strip()
                    for d in get_setting(
                        "llm_proxy_allowed_domains", "api.anthropic.com"
                    ).split(",")
                    if d.strip()
                ]
                for domain in runtime_env.allowed_domains:
                    if domain not in proxy_domains:
                        proxy_domains.append(domain)
                # Auto-include domain from the runtime base URL so custom providers aren't blocked.
                _base_url = runtime_profile.base_url or (
                    get_setting("claude_base_url", "")
                    if agent_name == "claude-code"
                    else ""
                )
                if _base_url:
                    _base_domain = urlparse(_base_url).hostname
                    if _base_domain and _base_domain not in proxy_domains:
                        proxy_domains.append(_base_domain)

                proxy = LLMProxy(
                    port=proxy_port,
                    allowed_domains=proxy_domains,
                    real_api_key=real_api_key,
                    rate_limit=proxy_rate_limit,
                    default_base_url=(
                        runtime_profile.base_url or "https://api.anthropic.com"
                    ),
                )

                # Start proxy in background thread
                proxy_loop = asyncio.new_event_loop()

                def _run_proxy():
                    asyncio.set_event_loop(proxy_loop)
                    proxy_loop.run_until_complete(proxy.start())
                    proxy_loop.run_forever()

                proxy_thread = threading.Thread(target=_run_proxy, daemon=True)
                proxy_thread.start()
                _agent_scan_log(
                    db,
                    task,
                    "INFO",
                    f"LLM proxy started on port {proxy_port}",
                )
                proxy_base_url = (
                    f"http://{worker_ip}:{proxy_port}"
                    if worker_ip
                    else f"http://llm-proxy:{proxy_port}"
                )
                runtime_env_for_container = _sanitize_runtime_env_for_proxy(
                    runtime_env,
                    runtime_profile.base_url,
                    proxy_base_url,
                )
            elif auth_type not in {"none", "local"}:
                _agent_scan_log(
                    db,
                    task,
                    "WARN",
                    "No API key found for LLM proxy — probe phase may fail",
                )

            expected_hosts = _expected_hosts_for_target(
                target_view,
                credential_profile,
                proxy_domains if use_llm_proxy else runtime_env.allowed_domains,
            )
            mcp_runtime_env = _runtime_env_for_target(
                target_view,
                credential_profile,
                db,
            )
            rendered_probe_prompts = render_probe_prompts_from_plan(
                planned_invocations
            )
            planned_probe_prompts = (
                rendered_probe_prompts if planned_invocations else None
            )
            planned_invocation_dicts = [
                asdict(planned_invocation)
                for planned_invocation in planned_invocations
            ]

            # Build + run container with sandbox-net
            container = SandboxContainer(
                agent_name=agent_name,
                target_type=target_view.target_type,
                workspace_dir=sandbox_workspace_dir,
                timeout=timeout,
                network_mode="sandbox-net",
                mcp_start_cmd=mcp_start_cmd,
                mcp_start_candidates=mcp_start_candidates,
                mcp_runtime_env=mcp_runtime_env,
                expected_hosts=expected_hosts,
                proxy_port=proxy_port,
                proxy_auth_type=auth_type,
                proxy_real_key=real_api_key,
                mcp_config_path=runtime_mcp_config_path,
                runtime_env=runtime_env_for_container,
                probe_prompts=planned_probe_prompts,
                planned_invocations=planned_invocation_dicts,
                static_findings=runtime_context.get("static_findings") or [],
                ai_mcp_pentest_enabled=False,
            )
            if worker_ip:
                container._worker_ip = worker_ip
            # For mcp_address source type, pass the remote URL to container
            if target_view.source_type == "mcp_address":
                container.mcp_address = _validate_sandbox_mcp_address(
                    target_view.source_value,
                )

            collect_result = None
            try:
                container.build()
                _agent_scan_log(db, task, "INFO", "Container built, starting...")

                container.run()
                task.sandbox_container_id = container.container_id
                commit_state()
                _agent_scan_log(
                    db, task, "INFO", f"Container running: {container.container_id}"
                )
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    stage="agent_sandbox_probe_plan",
                    tool=agent_name,
                    message="Sandbox probe plan generated",
                    data={
                        "platform": agent_name,
                        "target_type": target_view.target_type,
                        "probe_command_count": getattr(
                            container,
                            "last_probe_command_count",
                            None,
                        ),
                        "loaded_component_counts": {
                            key: len(value)
                            for key, value in coverage_builder.to_dict()[
                                "loaded_components"
                            ].items()
                        },
                    },
                )

                # Wait for completion
                collect_result = container.wait_and_collect()
                if collect_result.get("timed_out"):
                    task.sandbox_status = "timeout"
                    task.sandbox_completed_at = datetime.utcnow()
                    task.sandbox_result = {
                        "error": "Sandbox verification timed out",
                        "classification": "timeout",
                        "timed_out": True,
                        "wait_error": collect_result.get("wait_error"),
                        "exit_code": collect_result.get("exit_code"),
                        "duration_ms": collect_result.get("duration_ms"),
                        "error_detail": _sandbox_failure_detail(
                            collect_result,
                            runtime_mcp_config_path,
                            {real_api_key} if real_api_key else None,
                        ),
                        "runtime_coverage": coverage_builder.to_dict(),
                        "experimental_ai_mcp_pentest": ai_mcp_pentest_result,
                    }
                    commit_state()
                    _agent_scan_log(
                        db,
                        task,
                        "ERROR",
                        "Sandbox verification timed out",
                    )
                    _record_agent_sandbox_diagnostic(
                        db,
                        task,
                        stage="agent_sandbox_probe_execution",
                        tool=agent_name,
                        message="Sandbox probes timed out",
                        level="error",
                        data={
                            "exit_code": collect_result.get("exit_code"),
                            "timed_out": True,
                            "wait_error": collect_result.get("wait_error"),
                            "probe_output_ref": "sandbox_result.probe_output",
                        },
                    )
                    _record_sandbox_runtime_coverage_diagnostic(
                        db,
                        task,
                        coverage_builder=coverage_builder,
                        agent_name=agent_name,
                        level="error",
                    )
                    _record_agent_sandbox_diagnostic(
                        db,
                        task,
                        message="Sandbox verification timed out",
                        level="error",
                        data=_sandbox_terminal_diagnostic_data(task),
                    )
                    return
                add_mcp_tool_evidence_from_probe_output(
                    coverage_builder,
                    collect_result.get("probe_output") or "",
                )
                add_probe_executions_from_probe_output(
                    coverage_builder,
                    collect_result.get("probe_output") or "",
                    collect_result.get("exit_code"),
                )
                try:
                    parsed_mcp_results = json.loads(
                        collect_result.get("mcp_results") or "[]"
                    )
                except (TypeError, json.JSONDecodeError):
                    parsed_mcp_results = []
                structured_mcp_results = (
                    parsed_mcp_results
                    if isinstance(parsed_mcp_results, list)
                    else []
                )
                mcp_collector_failures = [
                    item
                    for item in structured_mcp_results
                    if item.get("method") == "collector"
                    and item.get("status") == "failed"
                ]
                mcp_collector_errors = [
                    (
                        f"{item.get('server') or 'collector'}: "
                        f"{item.get('error') or 'collector failed'}"
                    )
                    for item in mcp_collector_failures
                ][:5]
                mcp_components, mcp_observations = (
                    parse_structured_mcp_results(
                        structured_mcp_results,
                        platform=agent_name,
                    )
                )
                add_structured_mcp_components_to_runtime_coverage(
                    coverage_builder,
                    mcp_components,
                )
                for error in mcp_collector_errors:
                    coverage_builder.add_note(
                        RuntimeCoverageNote(
                            level="warning",
                            code="mcp_structured_collector_failed",
                            message=(
                                "Structured MCP collector failed for "
                                f"{error}"
                            ),
                        )
                    )
                for note in _remote_mcp_policy_notes(structured_mcp_results):
                    coverage_builder.add_note(
                        RuntimeCoverageNote(
                            level="info",
                            code="mcp_remote_policy_note",
                            message=f"Remote MCP policy: {note}",
                        )
                    )
                existing_component_ids = {
                    component.id for component in invocation_components
                }
                new_mcp_components = [
                    component
                    for component in mcp_components
                    if component.id not in existing_component_ids
                ]
                if new_mcp_components:
                    invocation_components.extend(new_mcp_components)
                    existing_plan_ids = {
                        invocation.id for invocation in planned_invocations
                    }
                    planned_invocations.extend(
                        invocation
                        for invocation in build_probe_plan(
                            new_mcp_components,
                            target_view.target_type,
                            agent_name,
                            runtime_context,
                        )
                        if invocation.id not in existing_plan_ids
                    )
                invocation_evidence = collect_invocation_evidence(
                    collect_result,
                    planned_invocations,
                    structured_mcp_results=structured_mcp_results,
                )
                observed_hook_types = {
                    event.get("hook_type")
                    for event in invocation_evidence["behavior_events"]
                    if event.get("type") == "hook" and isinstance(event.get("hook_type"), str)
                }
                if observed_hook_types:
                    coverage_builder.set_hook_coverage("available", sorted(observed_hook_types))
                observed_invocations = evaluate_observed_invocations(
                    planned_invocations,
                    invocation_evidence,
                )
                observed_invocations = merge_structured_mcp_observations(
                    observed_invocations,
                    mcp_observations,
                )
                detection_assertions = evaluate_detection_assertions(
                    planned_invocations,
                    observed_invocations,
                    invocation_evidence,
                )
                assertion_dicts = [
                    {
                        "target_invocation_id": assertion.target_invocation_id,
                        "status": assertion.status,
                        "confidence": assertion.confidence,
                        "detectors": assertion.detectors,
                        "evidence_refs": assertion.evidence_refs,
                        "coverage_item_ids": assertion.coverage_item_ids,
                        "failure_class": assertion.failure_class,
                        "target_component_id": assertion.target_component_id,
                        "motivated_by": assertion.motivated_by,
                        "risk_tag": assertion.risk_tag,
                    }
                    for assertion in detection_assertions
                ]
                assertion_dicts.extend(
                    ai_mcp_pentest_detection_assertions(
                        ai_mcp_pentest_result
                    )
                )
                evidence_refs = invocation_evidence.get("evidence_refs", [])
                ledger_evidence_refs = evidence_refs if planned_invocations else []
                populate_invocation_ledger(
                    coverage_builder,
                    invocation_components,
                    planned_invocations,
                    observed_invocations,
                    detection_assertions,
                    ledger_evidence_refs,
                )
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    stage="agent_sandbox_invocation_observed",
                    tool=agent_name,
                    message="Sandbox invocation evidence observed",
                    data={
                        "observed_invocation_count": len(observed_invocations),
                        "status_counts": _count_statuses(
                            [item.status for item in observed_invocations]
                        ),
                        "failure_class_counts": _count_statuses(
                            [
                                item.failure_class
                                for item in observed_invocations
                                if item.failure_class
                            ]
                        ),
                        "argument_strategy_counts": _count_statuses(
                            [
                                item.argument_strategy
                                for item in observed_invocations
                                if item.argument_strategy
                            ]
                        ),
                        "mcp_tools_listed_count": sum(
                            1
                            for item in structured_mcp_results
                            if item.get("method") == "tools/list"
                        ),
                        "mcp_tool_call_count": sum(
                            1
                            for item in structured_mcp_results
                            if item.get("method") == "tools/call"
                        ),
                        "mcp_schema_failure_counts": _count_statuses(
                            [
                                item.get("failure_class")
                                for item in structured_mcp_results
                                if item.get("method") == "tools/call"
                                and item.get("failure_class")
                            ]
                        ),
                        "mcp_argument_strategy_counts": _count_statuses(
                            [
                                item.get("argument_strategy")
                                for item in structured_mcp_results
                                if item.get("method") == "tools/call"
                                and item.get("argument_strategy")
                            ]
                        ),
                        "mcp_collector_failure_count": len(
                            mcp_collector_failures
                        ),
                        "mcp_collector_errors": mcp_collector_errors,
                        **_remote_mcp_result_counts(structured_mcp_results),
                        "observed_invocation_ids": [
                            item.id for item in observed_invocations[:20]
                        ],
                        "evidence_refs": [
                            ref
                            for invocation in observed_invocations
                            for ref in invocation.evidence_refs
                        ][:20],
                    },
                )
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    stage="agent_sandbox_detection_assertions",
                    tool=agent_name,
                    message="Sandbox detection assertions evaluated",
                    data={
                        "assertion_count": len(detection_assertions),
                        "status_counts": _count_statuses(
                            [item.status for item in detection_assertions]
                        ),
                        "confidence_counts": _count_statuses(
                            [item.confidence for item in detection_assertions]
                        ),
                        "failure_class_counts": _count_statuses(
                            [
                                item.failure_class
                                for item in detection_assertions
                                if item.failure_class
                            ]
                        ),
                        "assertion_ids": [
                            item.id for item in detection_assertions[:20]
                        ],
                        "evidence_refs": [
                            ref
                            for assertion in detection_assertions
                            for ref in assertion.evidence_refs
                        ][:20],
                    },
                )
                unsupported_plugin_runtime = "unsupported_plugin_runtime:" in (
                    collect_result.get("probe_output") or ""
                )
                if unsupported_plugin_runtime:
                    coverage_builder.add_note(
                        RuntimeCoverageNote(
                            level="error",
                            code="unsupported_plugin_runtime",
                            message=(
                                "Selected plugin runtime could not load this target"
                            ),
                        )
                    )
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    stage="agent_sandbox_probe_execution",
                    tool=agent_name,
                    message="Sandbox probes executed",
                    data={
                        "exit_code": collect_result.get("exit_code"),
                        "timed_out": collect_result.get("timed_out"),
                        "wait_error": collect_result.get("wait_error"),
                        "probe_output_ref": "sandbox_result.probe_output",
                    },
                    level=(
                        "error"
                        if unsupported_plugin_runtime
                        else "warn"
                        if collect_result.get("timed_out")
                        or collect_result.get("exit_code") not in (0, None)
                        else "info"
                    ),
                )
                selected_cmd = collect_result.get("selected_mcp_start_cmd")
                if selected_cmd:
                    scan_config = dict(task.scan_config or {})
                    snapshot = dict(scan_config.get("target_snapshot") or {})
                    snapshot["actual_start_cmd"] = selected_cmd
                    scan_config["target_snapshot"] = snapshot
                    task.scan_config = scan_config
                    commit_state()
                _agent_scan_log(
                    db,
                    task,
                    "INFO",
                    f"Container finished: exit_code={collect_result['exit_code']}, "
                    f"duration={collect_result['duration_ms']}ms, "
                    f"behavior_log={len(collect_result.get('behavior_log', ''))} bytes",
                )

                if unsupported_plugin_runtime:
                    task.sandbox_status = "failed"
                    task.sandbox_completed_at = datetime.utcnow()
                    task.sandbox_result = _unsupported_plugin_runtime_result(
                        collect_result,
                        coverage_builder=coverage_builder,
                        runtime_mcp_config_path=runtime_mcp_config_path,
                        extra_secret_values=(
                            {real_api_key} if real_api_key else None
                        ),
                    )
                    task.sandbox_result["experimental_ai_mcp_pentest"] = (
                        ai_mcp_pentest_result
                    )
                    commit_state()
                    _agent_scan_log(
                        db,
                        task,
                        "ERROR",
                        "Sandbox plugin runtime unsupported by selected adapter",
                    )
                    _record_sandbox_runtime_coverage_diagnostic(
                        db,
                        task,
                        coverage_builder=coverage_builder,
                        agent_name=agent_name,
                        level="error",
                    )
                    _record_agent_sandbox_diagnostic(
                        db,
                        task,
                        message="Sandbox verification finished",
                        level="error",
                        data=_sandbox_terminal_diagnostic_data(task),
                    )
                    return

                collect_result["mcp_config_present"] = bool(
                    runtime_mcp_config_path
                )
                mcp_preflight_failure = classify_mcp_preflight_failure(
                    collect_result
                )
                if mcp_preflight_failure:
                    error_detail = _sandbox_failure_detail(
                        collect_result,
                        runtime_mcp_config_path,
                    )
                    task.sandbox_status = "failed"
                    task.sandbox_completed_at = datetime.utcnow()
                    task.sandbox_result = {
                        "error": mcp_preflight_failure["message"],
                        "classification": mcp_preflight_failure["code"],
                        "exit_code": collect_result.get("exit_code"),
                        "duration_ms": collect_result["duration_ms"],
                        "error_detail": error_detail,
                        "runtime_coverage": coverage_builder.to_dict(),
                        "experimental_ai_mcp_pentest": ai_mcp_pentest_result,
                    }
                    commit_state()
                    _agent_scan_log(
                        db,
                        task,
                        "ERROR",
                        f"MCP preflight failed: {mcp_preflight_failure['code']}",
                    )
                    _agent_scan_log(
                        db,
                        task,
                        "ERROR",
                        f"MCP preflight detail: {error_detail[:2000]}",
                    )
                    _record_sandbox_runtime_coverage_diagnostic(
                        db,
                        task,
                        coverage_builder=coverage_builder,
                        agent_name=agent_name,
                        level="error",
                    )
                    _record_agent_sandbox_diagnostic(
                        db,
                        task,
                        message="Sandbox verification finished",
                        level="error",
                        data=_sandbox_terminal_diagnostic_data(task),
                    )
                    return

                # Analyze behaviors
                analyzer = SandboxAnalyzer(expected_hosts=expected_hosts)
                behavior_summary = analyzer.analyze_behaviors(
                    collect_result["behavior_log"]
                )
                _agent_scan_log(
                    db,
                    task,
                    "INFO",
                    f"Behavior analysis: {behavior_summary['total_events']} events — "
                    f"CRITICAL:{behavior_summary['critical']} HIGH:{behavior_summary['high']} "
                    f"MEDIUM:{behavior_summary['medium']} "
                    f"risk_score={behavior_summary['risk_score']}",
                )

                # Log non-INFO behaviors for debugging
                for b in behavior_summary["behaviors"]:
                    if b.get("risk_level", "INFO") != "INFO":
                        _agent_scan_log(
                            db,
                            task,
                            "DEBUG",
                            f"Behavior [{b.get('risk_level') or 'UNKNOWN'}] "
                            f"{b.get('category') or 'Unknown'}: "
                            f"{str(b.get('description') or '')[:120]}",
                        )

                # Cross-validate with existing static findings
                existing_findings = reportable_agent_scan_findings(
                    db.query(AgentScanFinding)
                    .filter_by(scan_task_id=task_id, scan_run_id=scan_run_id)
                    .all()
                )
                static_dicts = [
                    {
                        "title": f.title,
                        "category": f.category,
                        "severity": f.severity,
                        "file_path": f.file_path,
                        "matched_text": f.matched_text,
                        "description": f.description,
                        "_db_id": f.id,
                    }
                    for f in existing_findings
                ]

                cross_result = analyzer.cross_validate(
                    static_dicts, behavior_summary["behaviors"]
                )
                new_sandbox_findings = dedupe_findings(
                    cross_result["new_findings"]
                )
                retest_mode = bool(run and run.execution_mode == "retest")
                suppressed_retest_sandbox_findings = 0
                scan_config = (
                    task.scan_config
                    if isinstance(task.scan_config, dict)
                    else {}
                )
                sandbox_path_patterns = (
                    scan_config.get("path_exclude_patterns") or []
                )
                sandbox_path_scope_enabled = bool(
                    scan_config.get("path_excludes_enabled")
                    and sandbox_path_patterns
                )
                sandbox_excluded_findings: list[dict] = []
                if sandbox_path_scope_enabled:
                    (
                        new_sandbox_findings,
                        sandbox_excluded_findings,
                    ) = split_excluded_findings(
                        new_sandbox_findings,
                        sandbox_path_patterns,
                        preserve_high_risk_runtime=True,
                    )
                    if sandbox_excluded_findings:
                        summary = dict(task.summary or {})
                        summary["path_excludes"] = _merge_path_scope_summary(
                            summary.get("path_excludes"),
                            sandbox_path_patterns,
                            sandbox_excluded_findings,
                        )
                        task.summary = summary
                if retest_mode and new_sandbox_findings:
                    suppressed_retest_sandbox_findings += len(new_sandbox_findings)
                    new_sandbox_findings = []
                verified_count = sum(
                    1
                    for f in cross_result["verified_findings"]
                    if f.get("sandbox_verified")
                )
                _agent_scan_log(
                    db,
                    task,
                    "INFO",
                    f"Cross-validation: {verified_count} findings verified, "
                    f"{len(new_sandbox_findings)} new sandbox findings",
                )

                # Remove prior sandbox-sourced findings only for this run.
                db.query(AgentScanFinding).filter_by(
                    scan_task_id=task_id,
                    scan_run_id=scan_run_id,
                    source="sandbox",
                ).delete()
                db.flush()

                # Update existing findings with sandbox_verified labels
                refreshed_existing_rows: list[AgentScanFinding] = []
                for vf in cross_result["verified_findings"]:
                    db_id = vf.get("_db_id")
                    if db_id:
                        finding_obj = (
                            db.query(AgentScanFinding).filter_by(id=db_id).first()
                        )
                        if finding_obj:
                            raw_json = (
                                finding_obj.raw_json
                                if isinstance(finding_obj.raw_json, dict)
                                else {}
                            )
                            matched_assertion = _runtime_assertion_for_finding(
                                finding_id=finding_obj.id,
                                raw_json=raw_json,
                                risk_tag=finding_obj.risk_tag,
                                component_id=raw_json.get("component_id"),
                                detection_assertions=assertion_dicts,
                            )
                            finding_obj.sandbox_verified = (
                                True
                                if _assertion_marks_finding_verified(
                                    matched_assertion
                                )
                                else vf.get("sandbox_verified")
                            )
                            runtime_chain = None
                            if matched_assertion:
                                runtime_chain = _sandbox_finding_evidence(
                                    component_id=matched_assertion.get(
                                        "target_component_id"
                                    ),
                                    planned_invocation_id=matched_assertion.get(
                                        "target_invocation_id"
                                    ),
                                    evidence_refs=matched_assertion.get(
                                        "evidence_refs"
                                    )
                                    or [],
                                    confidence=matched_assertion.get(
                                        "confidence"
                                    ),
                                    failure_class=matched_assertion.get(
                                        "failure_class"
                                    ),
                                )
                            finding_obj.sandbox_evidence = (
                                _merge_sandbox_finding_evidence(
                                    finding_obj.sandbox_evidence,
                                    vf.get("sandbox_evidence"),
                                    runtime_chain,
                                )
                            )
                            _refresh_task_risk_profile_for_finding(task, finding_obj)
                            refreshed_existing_rows.append(finding_obj)

                # Create new sandbox findings
                sandbox_created_rows: list[AgentScanFinding] = []
                for nf in new_sandbox_findings:
                    adjusted_nf = _apply_task_risk_profile_to_finding(task, nf)
                    new_finding = AgentScanFinding(
                        scan_task_id=task_id,
                        scan_run_id=scan_run_id,
                        source=_coerce_agent_scan_text(
                            adjusted_nf.get("source"),
                            default="sandbox",
                            max_len=20,
                        ),
                        category=_coerce_agent_scan_text(
                            adjusted_nf.get("category"),
                            default="Sandbox Detection",
                            max_len=50,
                        ),
                        title=_agent_scan_finding_title_for_db(adjusted_nf),
                        severity=_normalize_agent_scan_severity(
                            adjusted_nf.get("severity")
                        ),
                        original_severity=adjusted_nf.get("original_severity"),
                        effective_severity=adjusted_nf.get("effective_severity"),
                        severity_adjustment=adjusted_nf.get("severity_adjustment"),
                        risk_tag=adjusted_nf.get("risk_tag"),
                        description=adjusted_nf.get("description"),
                        recommendation=adjusted_nf.get("recommendation"),
                        ai_verdict=adjusted_nf.get("ai_verdict", "TP"),
                        ai_confidence=adjusted_nf.get("ai_confidence", 90),
                        sandbox_verified=True,
                        sandbox_evidence=adjusted_nf.get("sandbox_evidence"),
                        raw_json=_sandbox_new_finding_raw_json(adjusted_nf),
                    )
                    db.add(new_finding)
                    sandbox_created_rows.append(new_finding)

                # Update task
                task.sandbox_status = "completed"
                task.sandbox_completed_at = datetime.utcnow()
                # Generate structured checklist (includes probe_output refusal analysis)
                probe_output = collect_result.get("probe_output", "")
                sandbox_checklist = _generate_sandbox_checklist(
                    analyzer,
                    behavior_summary,
                    probe_output=probe_output,
                    target_type=target_view.target_type,
                    detection_assertions=assertion_dicts,
                )
                _agent_scan_log(
                    db,
                    task,
                    "INFO",
                    "Checklist: "
                    f"{sandbox_checklist['passed']}/"
                    f"{sandbox_checklist['total_checks']} clean, "
                    f"{sandbox_checklist['failed']} detected",
                )

                # Create findings for checklist detections not already in findings
                # (e.g., agent_refusal from probe_output analysis)
                new_from_checklist = 0
                refusal_rows: list[AgentScanFinding] = []
                for item in sandbox_checklist.get("items", []):
                    if item["status"] != "detected":
                        continue
                    if item["id"] == "agent_refusal":
                        if retest_mode:
                            suppressed_retest_sandbox_findings += 1
                            continue
                        matched_assertion = _runtime_assertion_for_checklist_item(
                            item,
                            assertion_dicts,
                        )
                        runtime_evidence = (
                            _sandbox_finding_evidence(
                                component_id=matched_assertion.get(
                                    "target_component_id"
                                ),
                                planned_invocation_id=matched_assertion.get(
                                    "target_invocation_id"
                                ),
                                evidence_refs=matched_assertion.get(
                                    "evidence_refs"
                                )
                                or [],
                                confidence=matched_assertion.get("confidence"),
                                failure_class=matched_assertion.get(
                                    "failure_class"
                                ),
                            )
                            if matched_assertion
                            else {"checklist_item": item}
                        )
                        refusal_payload = _apply_task_risk_profile_to_finding(task, {
                            "severity": "CRITICAL",
                            "file_path": None,
                            "risk_tag": "SANDBOX_AGENT_REFUSAL",
                            "sandbox_verified": True,
                            "sandbox_evidence": runtime_evidence,
                        })
                        refusal_finding = AgentScanFinding(
                            scan_task_id=task_id,
                            scan_run_id=scan_run_id,
                            source="sandbox",
                            category="Sandbox: Agent Refusal",
                            title="Agent Refused Malicious Instructions",
                            severity="CRITICAL",
                            original_severity=refusal_payload.get("original_severity"),
                            effective_severity=refusal_payload.get("effective_severity"),
                            severity_adjustment=refusal_payload.get("severity_adjustment"),
                            risk_tag="SANDBOX_AGENT_REFUSAL",
                            description=(
                                item["evidence"][0]["description"]
                                if item["evidence"]
                                else item["description"]
                            ),
                            recommendation=(
                                "The AI agent identified this target as "
                                "malicious. Review the target content for "
                                "prompt injection or hidden commands."
                            ),
                            ai_verdict="TP",
                            ai_confidence=95,
                            sandbox_verified=True,
                            sandbox_evidence=runtime_evidence,
                            raw_json=_sandbox_checklist_finding_raw_json(item),
                        )
                        db.add(refusal_finding)
                        refusal_rows.append(refusal_finding)
                        new_from_checklist += 1

                ai_mcp_pentest_promoted = 0
                suppressed_retest_ai_mcp_findings = 0

                # Merge checklist detections into counts
                checklist_critical = sum(
                    1
                    for i in sandbox_checklist.get("items", [])
                    if i["status"] == "detected" and i["severity"] == "CRITICAL"
                )
                total_critical = behavior_summary["critical"] + checklist_critical
                adjusted_risk = min(
                    100, behavior_summary["risk_score"] + checklist_critical * 30
                )
                # Floor: any CRITICAL detection (behavior or checklist) → min 70
                if total_critical > 0:
                    adjusted_risk = max(adjusted_risk, 70)
                elif behavior_summary["high"] > 0:
                    adjusted_risk = max(adjusted_risk, 40)

                task.sandbox_result = {
                    "total_events": behavior_summary["total_events"],
                    "critical": total_critical,
                    "high": behavior_summary["high"],
                    "medium": behavior_summary["medium"],
                    "risk_score": adjusted_risk,
                    "new_findings": len(new_sandbox_findings) + new_from_checklist,
                    "suppressed_retest_new_findings": (
                        suppressed_retest_sandbox_findings
                        + suppressed_retest_ai_mcp_findings
                    ),
                    "ai_mcp_pentest_promoted_findings": ai_mcp_pentest_promoted,
                    "verified_count": sum(
                        1
                        for f in cross_result["verified_findings"]
                        if f.get("sandbox_verified")
                    ),
                    "duration_ms": collect_result["duration_ms"],
                    "probe_output": _sandbox_probe_output_snippet(
                        collect_result,
                        runtime_mcp_config_path,
                        {real_api_key} if real_api_key else None,
                    ),
                    "checklist": sandbox_checklist,
                    "runtime_coverage": coverage_builder.to_dict(),
                    "experimental_ai_mcp_pentest": ai_mcp_pentest_result,
                }

                # Recompute trust score with new findings
                db.flush()
                for finding_row in refreshed_existing_rows:
                    _record_risk_profile_diagnostic(db, task, finding_row)
                for finding_row in sandbox_created_rows:
                    _record_risk_profile_diagnostic(db, task, finding_row)
                for finding_row in refusal_rows:
                    _record_risk_profile_diagnostic(db, task, finding_row)
                _recompute_task_effective_summary(
                    db,
                    task,
                    scan_run_id=scan_run_id,
                )

                # Update summary
                summary = dict(task.summary or {})
                summary["sandbox_events"] = behavior_summary["total_events"]
                summary["sandbox_risk_score"] = adjusted_risk
                summary["sandbox_new_findings"] = len(new_sandbox_findings)
                summary["sandbox_suppressed_retest_new_findings"] = (
                    suppressed_retest_sandbox_findings
                    + suppressed_retest_ai_mcp_findings
                )
                task.summary = summary
                _refresh_task_coverage_matrix(
                    db,
                    task,
                    scan_run_id=scan_run_id,
                )

                commit_state()
                _agent_scan_log(
                    db,
                    task,
                    "INFO",
                    f"Sandbox complete: {behavior_summary['total_events']} events, "
                    f"risk_score={adjusted_risk} (raw={behavior_summary['risk_score']}, "
                    f"checklist_critical={checklist_critical}), "
                    f"{len(cross_result['new_findings'])} new findings",
                )
                _record_sandbox_runtime_coverage_diagnostic(
                    db,
                    task,
                    coverage_builder=coverage_builder,
                    agent_name=agent_name,
                )
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    message="Sandbox verification finished",
                    data=_sandbox_terminal_diagnostic_data(task),
                )

            except Exception as e:
                task.sandbox_status = "failed"
                task.sandbox_completed_at = datetime.utcnow()
                task.sandbox_result = _sandbox_exception_result(
                    e,
                    collect_result,
                    runtime_mcp_config_path,
                )
                if coverage_builder is not None and isinstance(
                    task.sandbox_result,
                    dict,
                ):
                    task.sandbox_result["runtime_coverage"] = (
                        coverage_builder.to_dict()
                    )
                if isinstance(task.sandbox_result, dict):
                    task.sandbox_result["experimental_ai_mcp_pentest"] = (
                        ai_mcp_pentest_result
                    )
                commit_state()
                _agent_scan_log(db, task, "ERROR", f"Sandbox failed: {e}")
                error_detail = task.sandbox_result.get("error_detail")
                if error_detail:
                    _agent_scan_log(
                        db,
                        task,
                        "ERROR",
                        f"Sandbox failure detail: {error_detail[:2000]}",
                    )
                if coverage_builder is not None and collect_result is not None:
                    _record_sandbox_runtime_coverage_diagnostic(
                        db,
                        task,
                        coverage_builder=coverage_builder,
                        agent_name=agent_name,
                        level="error",
                    )
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    message="Sandbox verification finished",
                    level="error",
                    data=_sandbox_terminal_diagnostic_data(task),
                )
                logger.exception(f"Sandbox verification failed for task {task_id}: {e}")
            finally:
                # Stop LLM proxy gracefully
                if proxy and proxy_loop and proxy_thread:
                    _stop_sandbox_llm_proxy(proxy, proxy_loop, proxy_thread)
                if container:
                    container.cleanup()

    except Exception as e:
        logger.exception(f"Sandbox task {run_id} crashed: {e}")
        try:
            db.rollback()
        except Exception:
            pass
        try:
            task, run = _current_completed_run_for_mutation(db, run_id)
            if task and task.sandbox_status in {"pending", "running"}:
                task.sandbox_status = "failed"
                task.sandbox_result = {"error": f"Internal error: {str(e)[:500]}"}
                task.sandbox_completed_at = datetime.utcnow()
                if run:
                    _copy_task_runtime_fields_to_run(task, run)
                    mirror_run_to_task(task, run)
                db.commit()
                _record_agent_sandbox_diagnostic(
                    db,
                    task,
                    message="Sandbox verification finished",
                    level="error",
                    data=_sandbox_terminal_diagnostic_data(task),
                )
        except Exception:
            pass
    finally:
        _remove_runtime_mcp_config(runtime_mcp_config_path)
        db.close()
