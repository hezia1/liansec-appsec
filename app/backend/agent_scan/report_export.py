"""Deterministic Markdown report export for Agent Scan tasks."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Iterable

from backend.agent_scan.models import AgentScanFinding, AgentScanTask
from backend.agent_scan.fp_memory import reportable_agent_scan_findings
from backend.agent_scan.target_metadata import target_view_from_snapshot
from backend.agent_scan.timezone import format_beijing_datetime


_SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}
_SENSITIVE_KEY_RE = re.compile(
    r"(secret|token|password|passwd|api[_-]?key|authorization|credential|"
    r"private[_-]?key|access[_-]?key|refresh[_-]?token)",
    re.IGNORECASE,
)
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(secret|token|password|passwd|api[_-]?key|authorization|"
    r"credential|access[_-]?key|refresh[_-]?token)\b\s*[:=]\s*"
    r"[\"']?([^\s,;`\"']+)"
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]+")
_COMMON_TOKEN_RE = re.compile(
    r"\b(?:sk|pk|ghp|gho|glpat|xox[baprs]|ya29|AKIA|ASIA)"
    r"[_-]?[A-Za-z0-9._~+/=-]{8,}\b"
)
_RAW_OMIT_KEYS = {
    "container_logs",
    "logs",
    "llm_output",
    "matched_text",
    "probe_output",
    "raw",
    "raw_json",
    "raw_logs",
    "raw_output",
    "resolved_config",
    "resolved_secret",
    "secret_bindings",
    "source_value",
    "stderr",
    "stdout",
    "template",
}


def build_agent_scan_report(
    task: AgentScanTask,
    findings: Iterable[AgentScanFinding],
) -> str:
    """Build a deterministic, redacted Markdown report for a completed task."""
    findings_list = sorted(
        reportable_agent_scan_findings(findings),
        key=lambda finding: (
            _SEVERITY_ORDER.get(_display_severity(finding).upper(), 99),
            finding.id or 0,
            finding.title or "",
        ),
    )
    secret_values = _collect_secret_values(task, findings_list)
    target_name = _target_name(task)
    source_hash = _source_hash(task)
    checklist = task.checklist if isinstance(task.checklist, dict) else {}

    lines: list[str] = [f"# Agent Scan Report - {_clean(target_name, secret_values)}", "", "## 本次审计", ""]
    files_read = checklist.get("rule_files_read")
    evaluated = checklist.get("rules_evaluated")
    if isinstance(files_read, int):
        static_scope = f"检查 {files_read} 个文件"
        if isinstance(evaluated, int):
            static_scope += f"，应用 {evaluated} 条规则"
        lines.append(f"- 静态规则 · {static_scope}")
    if task.scan_mode == "rules_only":
        lines.append("- 模型复核 · 未启用")
    if task.sandbox_enabled is False:
        lines.append("- 运行验证 · 未启用")
    lines.append(f"- 报告发现 · {len(findings_list)} 条")
    lines.extend(["", "## Scan Metadata", "", f"- Task ID: `{task.id}`"])
    run_id = getattr(task, "run_id", None)
    if run_id:
        lines.extend(
            [
                f"- Run ID: `{run_id}`",
                f"- Run Number: `{getattr(task, 'run_number', '-')}`",
                "- Requested Execution Mode: "
                f"`{_clean(getattr(task, 'requested_execution_mode', '-') or '-', secret_values)}`",
                "- Execution Mode: "
                f"`{_clean(getattr(task, 'execution_mode', '-') or '-', secret_values)}`",
                f"- Baseline Run ID: `{getattr(task, 'baseline_run_id', None) or '-'}`",
            ]
        )
    lines.extend(
        [
            f"- Target ID: `{task.target_id}`",
            f"- Target Type: `{_clean(task.target_type, secret_values)}`",
            f"- Target Name: `{_clean(target_name, secret_values)}`",
            f"- Source Type: `{_clean(_source_type(task), secret_values)}`",
            f"- Effective Source: `{_clean(_effective_source_label(task) or '-', secret_values)}`",
            f"- Git Ref: `{_clean(_git_ref(task) or '-', secret_values)}`",
            f"- Source Subdirectory: `{_clean(_source_subdir(task) or '-', secret_values)}`",
            f"- Source Hash: `{_clean(source_hash or '-', secret_values)}`",
            f"- Status: `{_clean(task.status, secret_values)}`",
            f"- Scan Mode: `{_clean(task.scan_mode, secret_values)}`",
            f"- Progress: `{task.progress or 0}`",
            f"- Created At: `{_format_dt(task.created_at)}`",
            f"- Started At: `{_format_dt(task.started_at)}`",
            f"- Completed At: `{_format_dt(task.completed_at)}`",
            f"- Duration: `{_format_duration(task.duration_ms)}`",
            f"- Trust Score: `{_format_number(task.trust_score)}`",
        ]
    )
    origin_name = _origin_name(task)
    if origin_name:
        lines.append(f"- Origin Name: `{_clean(origin_name, secret_values)}`")

    lines.extend(["", "## Summary", ""])
    summary = task.summary if isinstance(task.summary, dict) else {}
    if summary:
        for key in sorted(summary):
            lines.append(
                f"- {_clean(str(key), secret_values)}: "
                f"`{_clean(str(summary[key]), secret_values)}`"
            )
    else:
        lines.append("- No summary metrics were recorded.")

    lines.extend(["", "## Checklist", ""])
    lines.extend(_checklist_lines(checklist, secret_values))

    lines.extend(["", "## Findings", ""])
    lines.extend(_findings_lines(findings_list, secret_values))

    lines.extend(["", "## AI Verdict", ""])
    lines.extend(_ai_verdict_lines(findings_list, secret_values))

    lines.extend(["", "## Sandbox Summary", ""])
    lines.extend(_sandbox_lines(task, secret_values))

    preview = _mcp_config_preview(task)
    lines.extend(["", "## MCP Config Preview", ""])
    if preview:
        lines.append("```json")
        lines.append(_redacted_json(preview, secret_values))
        lines.append("```")
    else:
        lines.append("No MCP config preview is available.")

    return "\n".join(lines).rstrip() + "\n"


def _target_name(task: AgentScanTask) -> str:
    view = _target_view(task)
    return str(getattr(view, "name", None) or f"task-{task.id}")


def _source_type(task: AgentScanTask) -> str:
    view = _target_view(task)
    return str(getattr(view, "source_type", None) or "-")


def _source_hash(task: AgentScanTask) -> str | None:
    view = _target_view(task)
    if getattr(view, "source_hash", None):
        return str(view.source_hash)
    metadata_hash = _metadata_value(
        getattr(view, "metadata_json", None),
        ("source_binding", "source_hash"),
    )
    if metadata_hash:
        return str(metadata_hash)
    return None


def _git_ref(task: AgentScanTask) -> str | None:
    view = _target_view(task)
    git_ref = getattr(view, "git_ref", None)
    if git_ref:
        return str(git_ref)
    metadata_ref = _metadata_value(
        getattr(view, "metadata_json", None),
        ("source_binding", "git_ref"),
    )
    return str(metadata_ref) if metadata_ref else None


def _source_subdir(task: AgentScanTask) -> str | None:
    view = _target_view(task)
    source_subdir = getattr(view, "source_subdir", None)
    if source_subdir:
        return str(source_subdir)
    metadata_subdir = _metadata_value(
        getattr(view, "metadata_json", None),
        ("source_binding", "source_subdir"),
    )
    return str(metadata_subdir) if metadata_subdir else None


def _effective_source_label(task: AgentScanTask) -> str | None:
    view = _target_view(task)
    effective_source_label = getattr(view, "effective_source_label", None)
    if effective_source_label:
        return str(effective_source_label)
    metadata_label = _metadata_value(
        getattr(view, "metadata_json", None),
        ("source_binding", "effective_source_label"),
    )
    return str(metadata_label) if metadata_label else None


def _origin_name(task: AgentScanTask) -> str | None:
    view = _target_view(task)
    origin_name = _metadata_value(
        getattr(view, "metadata_json", None),
        ("source_binding", "origin_name"),
    )
    return str(origin_name) if origin_name else None


def _target_view(task: AgentScanTask):
    return target_view_from_snapshot(task, getattr(task, "target", None))


def _target_snapshot(task: AgentScanTask) -> dict[str, Any]:
    scan_config = task.scan_config if isinstance(task.scan_config, dict) else {}
    snapshot = scan_config.get("target_snapshot")
    return snapshot if isinstance(snapshot, dict) else {}


def _metadata_value(
    metadata: dict[str, Any] | None,
    path: tuple[str, ...],
) -> Any:
    current: Any = metadata if isinstance(metadata, dict) else {}
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _mcp_config_preview(task: AgentScanTask) -> dict[str, Any] | None:
    target_view = _target_view(task)
    metadata = getattr(target_view, "metadata_json", None)
    runtime_preview = _metadata_value(
        metadata,
        ("runtime", "attached_mcp_config", "redacted_config"),
    )
    if isinstance(runtime_preview, dict):
        return runtime_preview
    source_preview = _metadata_value(
        metadata,
        ("source_binding", "mcp_config_redacted"),
    )
    if isinstance(source_preview, dict):
        return source_preview
    target_preview = _metadata_value(metadata, ("mcp_config_redacted",))
    if isinstance(target_preview, dict):
        return target_preview
    return None


def _checklist_lines(
    checklist: dict[str, Any],
    secret_values: set[str],
) -> list[str]:
    lines = [
        f"- Total Rules: `{checklist.get('total_rules', '-')}`",
        f"- Rules Executed: `{checklist.get('rules_executed', '-')}`",
        f"- Rules Skipped: `{checklist.get('rules_skipped', '-')}`",
        f"- Coverage: `{checklist.get('coverage_pct', '-')}`",
        "",
        "| Category | Status | Matched | Rule Count |",
        "|---|---|---:|---:|",
    ]
    categories = checklist.get("categories")
    if checklist.get("not_run_reason"):
        lines.insert(4, "- Static checks skipped: " + _clean(checklist["not_run_reason"], secret_values))
    if "rule_files_read" in checklist:
        lines.insert(4, f"- Files read by static rules: `{checklist['rule_files_read']}`")
    if not isinstance(categories, list) or not categories:
        lines.append("| - | - | 0 | 0 |")
        return lines

    for category in categories:
        if not isinstance(category, dict):
            continue
        lines.append(
            "| "
            + " | ".join([
                _table_cell(category.get("name", "-"), secret_values),
                _table_cell(category.get("status", "-"), secret_values),
                _table_cell(category.get("matched", 0), secret_values),
                _table_cell(category.get("rule_count", 0), secret_values),
            ])
            + " |"
        )
    return lines


def _findings_lines(
    findings: list[AgentScanFinding],
    secret_values: set[str],
) -> list[str]:
    if not findings:
        return ["No findings were recorded."]

    lines: list[str] = []
    for index, finding in enumerate(findings, 1):
        display_severity = _display_severity(finding)
        lines.extend([
            (
                f"### {index}. [{_clean(display_severity, secret_values)}] "
                f"{_clean(finding.title, secret_values)}"
            ),
            "",
            f"- Finding ID: `{finding.id}`",
            f"- Source: `{_clean(finding.source, secret_values)}`",
            f"- Category: `{_clean(finding.category, secret_values)}`",
            f"- Rule ID: `{_clean(finding.rule_id or '-', secret_values)}`",
            f"- Risk Tag: `{_clean(finding.risk_tag or '-', secret_values)}`",
            f"- Location: `{_location(finding, secret_values)}`",
            f"- Status: `{_clean(finding.status or '-', secret_values)}`",
            (
                f"- Lifecycle Status: "
                f"`{_clean(finding.lifecycle_status or '-', secret_values)}`"
            ),
            (
                f"- Original Severity: "
                f"`{_clean(finding.original_severity or finding.severity, secret_values)}`"
            ),
            f"- Effective Severity: `{_clean(display_severity, secret_values)}`",
            f"- AI Verdict: `{_clean(finding.ai_verdict or '-', secret_values)}`",
            f"- AI Confidence: `{_format_number(finding.ai_confidence)}`",
            (
                f"- Sandbox Verified: "
                f"`{_format_bool(finding.sandbox_verified)}`"
            ),
        ])
        reason = _adjustment_reason(finding, secret_values)
        if reason:
            lines.append(f"- Adjustment Reason: `{reason}`")
        if finding.description:
            lines.extend([
                "",
                "Description:",
                _clean(finding.description, secret_values),
            ])
        if finding.recommendation:
            lines.extend([
                "",
                "Recommendation:",
                _clean(finding.recommendation, secret_values),
            ])
        if finding.ai_reason:
            lines.extend([
                "",
                "AI Reason:",
                _clean(finding.ai_reason, secret_values),
            ])
        lines.append("")
    return lines


def _display_severity(finding: AgentScanFinding) -> str:
    return finding.effective_severity or finding.severity or "INFO"


def _adjustment_reason(
    finding: AgentScanFinding,
    secret_values: set[str],
) -> str | None:
    adjustment = (
        finding.severity_adjustment
        if isinstance(finding.severity_adjustment, dict)
        else {}
    )
    rules = adjustment.get("rules")
    if isinstance(rules, list) and rules:
        reason = rules[0].get("reason")
        return _clean(reason, secret_values) if reason else None
    return None


def _ai_verdict_lines(
    findings: list[AgentScanFinding],
    secret_values: set[str],
) -> list[str]:
    counts = {"TP": 0, "FP": 0, "unknown": 0}
    for finding in findings:
        verdict = finding.ai_verdict if finding.ai_verdict in {"TP", "FP"} else "unknown"
        counts[verdict] += 1

    lines = [
        f"- True Positive: `{counts['TP']}`",
        f"- False Positive: `{counts['FP']}`",
        f"- Unknown: `{counts['unknown']}`",
    ]
    reasons = [
        finding
        for finding in findings
        if finding.ai_verdict or finding.ai_reason
    ]
    if reasons:
        lines.extend([
            "",
            "| Finding | Verdict | Confidence | Reason |",
            "|---:|---|---:|---|",
        ])
        for finding in reasons:
            lines.append(
                "| "
                + " | ".join([
                    _table_cell(finding.id, secret_values),
                    _table_cell(finding.ai_verdict or "-", secret_values),
                    _table_cell(_format_number(finding.ai_confidence), secret_values),
                    _table_cell(finding.ai_reason or "-", secret_values),
                ])
                + " |"
            )
    return lines


def _sandbox_lines(
    task: AgentScanTask,
    secret_values: set[str],
) -> list[str]:
    result = task.sandbox_result if isinstance(task.sandbox_result, dict) else {}
    status = task.sandbox_status or ("not_requested" if task.sandbox_enabled is False else "unrecorded")
    lines = [
        f"- Status: `{_clean(status, secret_values)}`",
        f"- Agent: `{_clean(task.sandbox_agent or '-', secret_values)}`",
    ]
    for key in [
        "total_events",
        "critical",
        "high",
        "medium",
        "risk_score",
        "new_findings",
        "verified_count",
        "duration_ms",
    ]:
        if key in result:
            lines.append(
                f"- {_title(key)}: `{_clean(str(result[key]), secret_values)}`"
            )

    checklist = result.get("checklist")
    if isinstance(checklist, dict):
        lines.extend([
            "",
            "- Sandbox Checklist:",
            f"  - Total Checks: `{checklist.get('total_checks', '-')}`",
            f"  - Passed: `{checklist.get('passed', '-')}`",
            f"  - Failed: `{checklist.get('failed', '-')}`",
        ])
    if result.get("error"):
        lines.extend(["", "Sandbox Error:", _clean(str(result["error"]), secret_values)])
    lines.extend(_experimental_ai_mcp_pentest_lines(result, secret_values))
    return lines


def _experimental_ai_mcp_pentest_lines(
    sandbox_result: dict[str, Any],
    secret_values: set[str],
) -> list[str]:
    ai_mcp = sandbox_result.get("experimental_ai_mcp_pentest")
    if not isinstance(ai_mcp, dict) or not ai_mcp.get("enabled"):
        return []

    summary = ai_mcp.get("summary")
    summary = summary if isinstance(summary, dict) else {}
    verdict_counts = summary.get("verdict_counts")
    verdict_counts = verdict_counts if isinstance(verdict_counts, dict) else {}

    lines = [
        "",
        "### AI MCP Pentest (Experimental)",
        "",
        f"- Accepted Results: `{_clean(summary.get('accepted_count', 0), secret_values)}`",
        f"- Rejected Results: `{_clean(summary.get('rejected_count', 0), secret_values)}`",
        "- Verdict Counts:",
    ]
    for verdict in [
        "verified",
        "blocked",
        "inconclusive",
        "failed",
        "not_tested",
    ]:
        lines.append(
            f"  - {_title(verdict)}: "
            f"`{_clean(verdict_counts.get(verdict, 0), secret_values)}`"
        )
    return lines


def _collect_secret_values(
    task: AgentScanTask,
    findings: list[AgentScanFinding],
) -> set[str]:
    values: set[str] = set()
    target = getattr(task, "target", None)
    _collect_from_obj(task.scan_config, values)
    _collect_from_obj(task.summary, values)
    _collect_from_obj(task.checklist, values)
    _collect_from_obj(task.sandbox_result, values)
    _collect_from_text(task.log_text or "", values)
    if target is not None:
        _collect_from_text(getattr(target, "source_value", "") or "", values)
        _collect_from_obj(getattr(target, "metadata_json", None), values)
    for finding in findings:
        _collect_from_obj(finding.raw_json, values, sensitive=True)
        _collect_from_obj(finding.sandbox_evidence, values, sensitive=True)
        for field in [finding.matched_text, finding.context]:
            if field:
                _add_secret_candidate(field, values)
                _collect_from_text(field, values)
        for field in [
            finding.source,
            finding.category,
            finding.rule_id,
            finding.title,
            finding.risk_tag,
            finding.file_path,
            finding.description,
            finding.recommendation,
            finding.ai_verdict,
            finding.ai_reason,
            finding.status,
        ]:
            _collect_from_text(field or "", values)
        _collect_from_obj(finding.target_types, values)
    return {value for value in values if len(value) >= 4}


def _add_secret_candidate(value: str, values: set[str]) -> None:
    text = value.strip()
    if not text:
        return
    values.add(text)
    stripped = text.strip("\"'`")
    if stripped and stripped != text:
        values.add(stripped)


def _collect_from_obj(
    value: Any,
    values: set[str],
    *,
    sensitive: bool = False,
) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            child_sensitive = sensitive or _is_sensitive_key(str(key))
            if str(key) in _RAW_OMIT_KEYS:
                _collect_from_obj(child, values, sensitive=True)
            else:
                _collect_from_obj(child, values, sensitive=child_sensitive)
        return
    if isinstance(value, list):
        for child in value:
            _collect_from_obj(child, values, sensitive=sensitive)
        return
    if isinstance(value, str):
        if sensitive:
            values.add(value)
            if ":" in value:
                values.add(value.rsplit(":", 1)[-1])
        _collect_from_text(value, values)


def _collect_from_text(text: str, values: set[str]) -> None:
    for match in _SECRET_ASSIGNMENT_RE.finditer(text):
        values.add(match.group(2))
    for match in _BEARER_RE.finditer(text):
        values.add(match.group(0).split(None, 1)[1])
    for match in _COMMON_TOKEN_RE.finditer(text):
        values.add(match.group(0))


def _is_sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_KEY_RE.search(key))


def _redacted_json(value: dict[str, Any], secret_values: set[str]) -> str:
    safe_value = _remove_raw_keys(value)
    text = json.dumps(safe_value, indent=2, sort_keys=True, ensure_ascii=False)
    return _clean(text, secret_values)


def _remove_raw_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _remove_raw_keys(child)
            for key, child in sorted(value.items(), key=lambda item: str(item[0]))
            if key not in _RAW_OMIT_KEYS
        }
    if isinstance(value, list):
        return [_remove_raw_keys(child) for child in value]
    return value


def _clean(value: Any, secret_values: set[str]) -> str:
    text = "" if value is None else str(value)
    for secret in sorted(secret_values, key=len, reverse=True):
        if secret:
            text = text.replace(secret, "[REDACTED]")
    text = _BEARER_RE.sub(r"\1[REDACTED]", text)
    text = _SECRET_ASSIGNMENT_RE.sub(
        lambda match: f"{match.group(1)}=[REDACTED]",
        text,
    )
    text = _COMMON_TOKEN_RE.sub("[REDACTED]", text)
    return text


def _table_cell(value: Any, secret_values: set[str]) -> str:
    text = _clean(value, secret_values)
    return text.replace("|", "\\|").replace("\n", " ")


def _location(finding: AgentScanFinding, secret_values: set[str]) -> str:
    path = _clean(finding.file_path or "-", secret_values)
    if finding.line_number:
        return f"{path}:{finding.line_number}"
    return path


def _format_dt(value: datetime | None) -> str:
    return format_beijing_datetime(value) or "-"


def _format_duration(value: int | None) -> str:
    if value is None:
        return "-"
    return f"{value / 1000:.1f}s"


def _format_number(value: float | int | None) -> str:
    if value is None:
        return "-"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _format_bool(value: bool | None) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    return "-"


def _title(key: str) -> str:
    return key.replace("_", " ").title()
