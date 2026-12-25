"""AI-powered agent scan using claude --print.

Two AI capabilities:
1. Independent AI audit — semantic analysis via builtin/custom audit skills
2. Rule finding denoise — AI reviews rule-engine findings to filter false positives
"""

import ast
import json
import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

BUILTIN_SKILLS_DIR = os.path.join(os.path.dirname(__file__), "builtin_skills")
AGENT_TOOL_FREE_FALLBACK_NAME = "agent_tool_free_context_pack"
AGENT_EMPTY_SUCCESS_BEFORE_FINDINGS_WRITE = "empty_success_before_findings_write"
AGENT_TOOL_CALL_PARSE_ERROR_TYPE = "tool_call_parse_error"
AGENT_FALLBACK_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".turbo",
    ".cache",
    "__pycache__",
    "target",
    "coverage",
    "output",
}
AGENT_FALLBACK_EXTENSIONS = {
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".md",
    ".mdx",
    ".txt",
    ".sh",
    ".go",
    ".rs",
    ".java",
    ".kt",
}
AGENT_FALLBACK_RISK_KEYWORDS = (
    "agent",
    "tool",
    "mcp",
    "prompt",
    "llm",
    "model",
    "rag",
    "retriev",
    "memory",
    "auth",
    "token",
    "secret",
    "credential",
    "exec",
    "shell",
    "command",
    "subprocess",
    "http",
    "client",
    "server",
    "config",
)

# Maps target_type → (bundled skill name, fallback builtin file)
SKILL_MAP = {
    "skill": ("agent-skill-audit", "agent_skill_audit.md"),
    "mcp": ("agent-mcp-audit", "agent_mcp_audit.md"),
    "plugin": ("agent-skill-audit", "agent_skill_audit.md"),
    "ai_agent": ("agent-ai-app-audit", "agent_ai_app_audit.md"),
}

BUILTIN_SKILL_FILES = {
    "agent-skill-audit": "agent_skill_audit.md",
    "agent-mcp-audit": "agent_mcp_audit.md",
    "agent-prompt-injection-audit": "agent_prompt_injection_audit.md",
    "agent-ai-app-audit": "agent_ai_app_audit.md",
}


# ── AI Independent Audit ─────────────────────────────────────────────


def run_ai_agent_scan(
    workspace_dir: str,
    target_type: str,
    artifact: dict,
    ai_skill_id: str | None = None,
    risk_profile_context: str | None = None,
    execution_mode: str = "rescan",
    baseline_findings: list[dict[str, Any]] | None = None,
    fp_memory_context: str | None = None,
) -> tuple[list[dict], dict]:
    """Run AI-powered semantic audit from the extracted workspace."""
    from backend.core.config import get_setting
    from backend.services.result_parser import collect_agent_findings
    from backend.services.scan_context import (
        AGENT_INCREMENTAL_OUTPUT_RULES,
        build_continuation_context,
    )

    # Load skill template
    if ai_skill_id:
        from backend.services.skill_registry import normalize_agent_skill_id
        normalized_skill_id = normalize_agent_skill_id(ai_skill_id)
        if normalized_skill_id in BUILTIN_SKILL_FILES:
            prompt_template = _load_bundled_or_builtin(
                normalized_skill_id,
                BUILTIN_SKILL_FILES[normalized_skill_id],
            )
        else:
            prompt_template = _load_custom_skill(normalized_skill_id)
    else:
        bundled_name, fallback_file = SKILL_MAP.get(
            target_type,
            ("agent-skill-audit", "agent_skill_audit.md"),
        )
        prompt_template = _load_bundled_or_builtin(bundled_name, fallback_file)

    files = _collect_context_files(workspace_dir, artifact)
    if not files:
        logger.info("AI scan: no files to analyze")
        return [], {"rounds_used": 0, "warning": None, "round_diagnostics": []}

    manifest_str = json.dumps(artifact.get("manifest", {}), indent=2)
    file_list = "\n".join(os.path.relpath(f, workspace_dir) for f in files[:200])
    base_prompt = (
        f"{prompt_template}\n\n"
        f"## Target Type: {target_type}\n\n"
        f"## Manifest:\n```json\n{manifest_str}\n```\n\n"
        f"## Source Workspace\n"
        f"The extracted target is available in the current working directory. "
        f"Use Read, Glob, and Grep to inspect files as needed. Use Write only "
        f"under ./output for durable findings/progress. Do not execute target code.\n\n"
        f"## File List (first {min(len(files), 200)} of {len(files)}):\n"
        f"```\n{file_list}\n```\n\n"
        f"Analyze this workspace for agent supply-chain security risks. Each finding "
        f"must use the same customer-report detail depth as SAST findings. "
        f"Required fields: title, severity (CRITICAL/HIGH/MEDIUM/LOW/INFO), "
        f"cwe_ids, file_path, line_start, line_end, vulnerable_code, "
        f"description, data_flow, reachability, recommendation, fix_strategy, "
        f"fix_code_example, category, and rule_id when applicable. "
        f"fix_code_example must be an object with language, before, after, and "
        f"notes when a concise code-level remediation is possible. "
        f"data_flow should summarize source -> agent/prompt/tool/RAG/memory -> sink. "
        f"reachability should explain what user input, retrieved content, tool "
        f"response, or configuration makes the issue exploitable. "
        f"For customer-facing report readability, write title, description, "
        f"data_flow, reachability, recommendation, fix_strategy, fix_code_example.notes, "
        f"fix_summary, and ai_reason in Simplified Chinese. "
        f"Keep severity, rule_id, risk_tag, file_path, line_number, matched_text, "
        f"line_start, line_end, cwe_ids, vulnerable_code, fix_code_example.before, "
        f"fix_code_example.after, and code evidence exact and untranslated. "
        f"You may include contextual_severity, contextual_severity_reason, and "
        f"risk_profile_signals for operator review. These fields are advisory; "
        f"deterministic platform policy decides effective severity. "
        f"Output schema is strict: write one JSON object per line to "
        f"./output/findings.jsonl; do not write null findings, nested wrapper "
        f"objects, markdown, comments, or template examples. String fields must "
        f"be strings; arrays such as coverage_item_ids must be arrays; omit "
        f"unknown optional fields instead of using null. "
        f"Write confirmed findings to ./output/findings.jsonl immediately; "
        f"final message JSON is only a fallback if file output cannot be read. "
        f"If clean, leave findings.jsonl empty and use [] only as the fallback "
        f"final JSON.\n"
        f"{AGENT_INCREMENTAL_OUTPUT_RULES}"
    )
    path_scope = artifact.get("path_scope") if isinstance(artifact, dict) else None
    if isinstance(path_scope, dict) and path_scope.get("enabled"):
        patterns = path_scope.get("patterns") or []
        base_prompt += (
            "\n\nPath scope exclusions:\n"
            + "\n".join(f"- {pattern}" for pattern in patterns)
            + "\nDo not report findings whose only evidence is inside these excluded paths. "
            "You may mention excluded files only when they explain a finding in "
            "non-excluded code.\n"
        )
    if execution_mode == "retest":
        retest_instruction = (
            "RETEST MODE: Verify only the baseline findings supplied in "
            "`baseline_findings`. Do not look for new vulnerabilities. Every "
            "returned finding must include `baseline_finding_id` and must use "
            "lifecycle_status "
            "one of still_open, fixed, needs_review, or not_reachable."
        )
        base_prompt += (
            "\n\n"
            f"{retest_instruction}\n"
            "```json\n"
            + json.dumps(
                {"baseline_findings": baseline_findings or []},
                ensure_ascii=False,
                indent=2,
            )
            + "\n```"
        )
    if execution_mode != "retest" and fp_memory_context:
        base_prompt += "\n\n" + fp_memory_context
    if risk_profile_context:
        base_prompt += "\n\n" + risk_profile_context

    default_timeout = "600" if len(files) > 30 else "240"
    timeout = int(get_setting("agent_scan_ai_timeout", default_timeout))
    max_turns = int(get_setting("agent_scan_max_turns", "50"))
    max_rounds = max(1, int(get_setting("agent_scan_max_rounds", "2")))

    all_findings: list[dict] = []
    rounds_used = 0
    warning = None
    round_diagnostics: list[dict] = []
    fallback_used = None

    for round_num in range(1, max_rounds + 1):
        prompt = base_prompt
        if round_num > 1:
            prompt += "\n\n" + build_continuation_context(
                round_num,
                all_findings,
                workspace_dir,
            )

        _reset_findings_file(workspace_dir)
        result = _call_claude_cli_with_workspace(
            prompt,
            workspace_dir,
            max_turns=max_turns,
            timeout=timeout,
            risk_profile_context=risk_profile_context,
        )
        rounds_used = round_num

        stdout = result.get("stdout", "")
        stderr = result.get("stderr", "")
        round_findings, _from_file = collect_agent_findings(
            workspace_dir,
            stdout,
        )
        hit_max_turns = _hit_max_turns(stdout, stderr)
        normalized_round_findings = []
        malformed_findings = 0
        malformed_previews = []
        for finding in round_findings:
            if isinstance(finding, dict):
                normalized_round_findings.append(_normalize_agent_ai_finding(finding))
            else:
                malformed_findings += 1
                if len(malformed_previews) < 5:
                    malformed_previews.append(_agent_ai_preview(finding, max_len=1000))

        round_diagnostic = {
            "round": round_num,
            "max_turns": max_turns,
            "max_rounds": max_rounds,
            "returncode": result.get("returncode"),
            "timeout": bool(result.get("timeout")),
            "hit_max_turns": hit_max_turns,
            "collected_findings": len(round_findings),
            "malformed_findings": malformed_findings,
            "parse_source": "jsonl" if _from_file else "final_json",
            "stdout_tail": _scrub_agent_ai_diagnostic_text(
                stdout,
                risk_profile_context=risk_profile_context,
                prompt=prompt,
            ),
            "stderr_tail": _scrub_agent_ai_diagnostic_text(
                stderr,
                risk_profile_context=risk_profile_context,
                prompt=prompt,
            ),
        }
        if malformed_previews:
            round_diagnostic["malformed_findings_preview"] = malformed_previews
        if result.get("error_type"):
            round_diagnostic["error_type"] = result.get("error_type")
        if result.get("error"):
            round_diagnostic["error"] = result.get("error")
        round_diagnostics.append(round_diagnostic)
        all_findings = _dedupe_agent_findings(all_findings + normalized_round_findings)

        fallback_reason = _agent_tool_free_fallback_reason(
            result,
            stdout=stdout,
            stderr=stderr,
            round_findings=normalized_round_findings,
        )
        if fallback_reason and _agent_tool_free_fallback_enabled():
            fallback_result = _run_agent_tool_free_fallback_round(
                workspace_dir=workspace_dir,
                artifact=artifact,
                target_type=target_type,
                files=files,
                previous_findings=all_findings,
                timeout=timeout,
                fallback_reason=fallback_reason,
                risk_profile_context=risk_profile_context,
            )
            fallback_stdout = fallback_result.get("stdout", "")
            fallback_stderr = fallback_result.get("stderr", "")
            fallback_findings, fallback_from_file = collect_agent_findings(
                workspace_dir,
                fallback_stdout,
            )
            normalized_fallback_findings = [
                _normalize_agent_ai_finding(finding)
                for finding in fallback_findings
                if isinstance(finding, dict)
            ]
            all_findings = _dedupe_agent_findings(
                all_findings + normalized_fallback_findings
            )
            fallback_used = AGENT_TOOL_FREE_FALLBACK_NAME
            fallback_diag = {
                "round": round_num,
                "max_turns": int(
                    get_setting("agent_scan_tool_free_fallback_max_turns", "1")
                ),
                "max_rounds": max_rounds,
                "returncode": fallback_result.get("returncode"),
                "timeout": bool(fallback_result.get("timeout")),
                "hit_max_turns": _hit_max_turns(
                    fallback_stdout,
                    fallback_stderr,
                ),
                "collected_findings": len(normalized_fallback_findings),
                "malformed_findings": max(
                    0,
                    len(fallback_findings) - len(normalized_fallback_findings),
                ),
                "parse_source": "jsonl" if fallback_from_file else "final_json",
                "stdout_tail": _scrub_agent_ai_diagnostic_text(
                    fallback_stdout,
                    risk_profile_context=risk_profile_context,
                    prompt=fallback_result.get("prompt"),
                ),
                "stderr_tail": _scrub_agent_ai_diagnostic_text(
                    fallback_stderr,
                    risk_profile_context=risk_profile_context,
                    prompt=fallback_result.get("prompt"),
                ),
                "fallback": True,
                "tool_free": True,
                "fallback_reason": fallback_reason,
                "fallback_used": AGENT_TOOL_FREE_FALLBACK_NAME,
                "context_pack": fallback_result.get("context_pack", {}),
                "platform_persisted_findings": len(all_findings),
            }
            if fallback_result.get("error_type"):
                fallback_diag["error_type"] = fallback_result.get("error_type")
            if fallback_result.get("error"):
                fallback_diag["error"] = fallback_result.get("error")
            round_diagnostics.append(fallback_diag)
            if normalized_fallback_findings:
                warning = (
                    "Agent AI scan completed with partial tool-free fallback "
                    f"after {fallback_reason}"
                )
                break

        if not hit_max_turns:
            break
        if round_num == max_rounds:
            warning = (
                "Agent AI scan hit max turns and stopped after "
                f"max rounds ({max_rounds})"
            )

    guardrail_findings = _detect_tls_disabled_auth_header_findings(
        workspace_dir,
        files,
    )
    all_findings = _dedupe_agent_findings(all_findings + guardrail_findings)

    logger.info(
        "AI audit found %s findings in %s rounds",
        len(all_findings),
        rounds_used,
    )
    return all_findings, {
        "rounds_used": rounds_used,
        "warning": warning,
        "round_diagnostics": round_diagnostics,
        "semantic_guardrail_findings": len(guardrail_findings),
        "fallback_used": fallback_used,
        "partial": bool(fallback_used),
    }


# ── AI Denoise (rule finding review) ─────────────────────────────────


FP_CONFIDENCE_THRESHOLD = 80  # FP with confidence >= this are filtered out
TP_MIN_CONFIDENCE_DEFAULT = 60


class AgentDenoiseFailed(RuntimeError):
    """Raised when AI denoise cannot produce a complete review."""


def _agent_scan_tp_min_confidence() -> int:
    from backend.core.config import get_setting

    try:
        return max(
            0,
            min(
                100,
                int(
                    str(
                        get_setting(
                            "agent_scan_tp_min_confidence",
                            str(TP_MIN_CONFIDENCE_DEFAULT),
                        )
                        or TP_MIN_CONFIDENCE_DEFAULT
                    ).strip()
                ),
            ),
        )
    except (TypeError, ValueError):
        return TP_MIN_CONFIDENCE_DEFAULT


def denoise_agent_findings(
    rule_findings: list[dict],
    code_context: str,
    target_type: str,
    workspace_dir: str | None = None,
    artifact: dict | None = None,
    risk_profile_context: str | None = None,
    return_metadata: bool = False,
    fp_memory_context: str | None = None,
) -> tuple[list[dict], int] | tuple[list[dict], int, dict]:
    """AI reviews rule-engine findings and filters false positives.

    Returns (kept_findings, filtered_count):
    - TP findings with confidence >= agent_scan_tp_min_confidence: kept
    - TP findings below agent_scan_tp_min_confidence: filtered out
    - FP findings with confidence >= 80%: filtered out
    - FP findings with confidence < 80%: kept (to prevent missed detections)
    - Incomplete AI review raises AgentDenoiseFailed so callers can suppress
      noisy rule findings instead of reporting conservative defaults.

    All kept findings get ai_verdict, ai_confidence, and ai_reason fields.
    """
    if not rule_findings:
        return [], 0

    # Build summary for AI review (batch all findings)
    findings_summary = []
    for i, f in enumerate(rule_findings):
        findings_summary.append({
            "index": i,
            "rule_id": f.get("rule_id", ""),
            "category": f.get("category", ""),
            "severity": f.get("severity", ""),
            "description": _agent_ai_text(f.get("description"), max_len=200),
            "file_path": _agent_ai_text(f.get("file_path")),
            "line_number": f.get("line_number"),
            "matched_text": _agent_ai_text(f.get("matched_text"), max_len=100),
            "context": _agent_ai_text(f.get("context"), max_len=300),
        })

    findings_json = json.dumps(findings_summary, indent=2)

    source_type = (artifact or {}).get("source_type")
    use_workspace_tools = bool(workspace_dir) and source_type != "source_code"
    source_context = (
        _workspace_context_for_prompt(workspace_dir, artifact or {})
        if use_workspace_tools
        else f"**代码上下文**:\n```\n{code_context[:15000]}\n```"
    )

    prompt = (
        f"你是 AI Agent 供应链安全审计专家。以下是规则引擎对一个 {target_type} 的静态扫描结果。\n\n"
        f"请对每个 finding 进行判断：\n"
        f"- **TP (True Positive)**: 确实是安全风险\n"
        f"- **FP (False Positive)**: 误报，例如：\n"
        f"  - 出现在注释、文档、示例代码中\n"
        f"  - 被安全地使用（如 subprocess 用于合法目的）\n"
        f"  - 正则匹配到了不相关的内容\n\n"
        f"**重要**：对 CRITICAL 和 HIGH 级别的 finding 保持保守，除非非常确定是误报，否则倾向判为 TP。\n\n"
        f"{source_context}\n\n"
        f"**规则扫描结果**:\n```json\n{findings_json}\n```\n\n"
        f"输出 JSON 数组，每个元素包含：\n"
        f"- index: finding 序号\n"
        f"- verdict: \"TP\" 或 \"FP\"\n"
        f"- confidence: 0-100 的整数，表示你对该判断的置信度\n"
        f"- reason: 英文简短说明\n\n"
        f"仅输出 JSON 数组，不要有其他文字。"
    )
    if fp_memory_context:
        prompt += "\n\n" + fp_memory_context
    if risk_profile_context:
        prompt += "\n\n" + risk_profile_context

    logger.info(
        "AI denoise: reviewing %s findings (%s chars context)",
        len(rule_findings),
        len(code_context),
    )
    # Large projects need more time — scale timeout with finding count
    default_timeout = "600" if len(rule_findings) > 30 else "240"
    stdout = _call_claude_cli(
        prompt,
        timeout_key="agent_scan_denoise_timeout",
        default_timeout=default_timeout,
        cwd=workspace_dir if use_workspace_tools else None,
        workspace_dir=workspace_dir if use_workspace_tools else None,
        allow_workspace_tools=use_workspace_tools,
        risk_profile_context=risk_profile_context,
    )
    if not stdout:
        logger.warning("AI denoise: claude CLI returned empty")
        raise AgentDenoiseFailed("AI denoise unavailable")

    verdicts = _parse_denoise_response(stdout)
    if not verdicts:
        logger.warning("AI denoise returned no parseable verdicts")
        raise AgentDenoiseFailed("AI denoise parse unavailable")

    # Build verdict map
    verdict_map: dict[int, dict] = {}
    for v in verdicts:
        if not isinstance(v, dict):
            continue
        idx = _agent_ai_index(v.get("index"))
        if idx is not None:
            verdict_map[idx] = v

    missing_indexes = [
        i for i in range(len(rule_findings)) if i not in verdict_map
    ]
    if missing_indexes:
        logger.warning(
            "AI denoise did not review every finding; missing indexes=%s",
            missing_indexes[:20],
        )
        raise AgentDenoiseFailed("AI denoise did not review every finding")

    # Filter low-confidence TP and high-confidence FP findings.
    kept = []
    fp_filtered_count = 0
    tp_low_confidence_suppressed_count = 0
    tp_min_confidence = _agent_scan_tp_min_confidence()
    for i, f in enumerate(rule_findings):
        v = verdict_map.get(i)
        verdict = _agent_ai_verdict_or_none(v.get("verdict"))
        confidence = _agent_ai_confidence_or_none(v.get("confidence"))
        if verdict is None or confidence is None:
            logger.warning(
                "AI denoise returned malformed verdict for index=%s",
                i,
            )
            raise AgentDenoiseFailed(
                "AI denoise returned malformed verdict"
            )
        reason = _agent_ai_text(v.get("reason"), max_len=500)

        f["ai_verdict"] = verdict
        f["ai_confidence"] = confidence
        f["ai_reason"] = reason

        if verdict == "FP" and confidence >= FP_CONFIDENCE_THRESHOLD:
            fp_filtered_count += 1
            logger.debug(
                "AI denoise: filtered FP #%s %s (confidence=%s) — %s",
                i,
                f.get("rule_id"),
                confidence,
                reason,
            )
        elif verdict == "TP" and confidence < tp_min_confidence:
            tp_low_confidence_suppressed_count += 1
            logger.debug(
                "AI denoise: filtered low-confidence TP #%s %s "
                "(confidence=%s, threshold=%s) — %s",
                i,
                f.get("rule_id"),
                confidence,
                tp_min_confidence,
                reason,
            )
        else:
            kept.append(f)

    filtered_count = fp_filtered_count + tp_low_confidence_suppressed_count
    metadata = {
        "filtered_count": filtered_count,
        "fp_filtered_count": fp_filtered_count,
        "tp_low_confidence_suppressed_count": (
            tp_low_confidence_suppressed_count
        ),
        "tp_min_confidence": tp_min_confidence,
    }
    logger.info(
        "AI denoise: %s findings filtered, %s findings kept "
        "(fp_threshold=%s%%, tp_min_confidence=%s%%)",
        filtered_count,
        len(kept),
        FP_CONFIDENCE_THRESHOLD,
        tp_min_confidence,
    )
    if return_metadata:
        return kept, filtered_count, metadata
    return kept, filtered_count


# ── Shared Helpers ────────────────────────────────────────────────────


def _agent_ai_text(value: Any, *, default: str = "", max_len: int | None = None) -> str:
    if value is None:
        text = default
    elif isinstance(value, str):
        text = value
    elif isinstance(value, (dict, list, tuple, set)):
        try:
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        except TypeError:
            text = str(value)
    else:
        text = str(value)
    if max_len is not None:
        text = text[:max_len]
    return text


def _agent_ai_preview(value: Any, *, max_len: int = 1000) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    except TypeError:
        text = str(value)
    return text[:max_len]


def _agent_ai_index(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 0 else None


def _agent_ai_confidence(value: Any) -> int:
    parsed = _agent_ai_confidence_or_none(value)
    return 50 if parsed is None else parsed


def _agent_ai_confidence_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    else:
        import re

        match = re.search(r"\d+(?:\.\d+)?", str(value))
        if not match:
            return None
        number = float(match.group())
    if 0 < number <= 1:
        number *= 100
    return max(0, min(100, int(round(number))))


def _agent_ai_verdict(value: Any) -> str:
    return _agent_ai_verdict_or_none(value) or "TP"


def _agent_ai_verdict_or_none(value: Any) -> str | None:
    text = _agent_ai_text(value).strip().upper()
    if text in {"FP", "FALSE_POSITIVE", "FALSE POSITIVE", "FALSE-POSITIVE"}:
        return "FP"
    if text in {"TP", "TRUE_POSITIVE", "TRUE POSITIVE", "TRUE-POSITIVE"}:
        return "TP"
    return None


def _collect_context_files(workspace_dir: str, artifact: dict) -> list[str]:
    from backend.agent_scan.artifact import ArtifactExtractor

    extractor = ArtifactExtractor()
    files = extractor.collect_files(workspace_dir)
    entry_file = artifact.get("entry_file")
    if entry_file and os.path.isfile(entry_file) and entry_file not in files:
        files.append(entry_file)
    return files


def _workspace_context_for_prompt(workspace_dir: str, artifact: dict) -> str:
    files = _collect_context_files(workspace_dir, artifact)
    file_list = "\n".join(os.path.relpath(f, workspace_dir) for f in files[:200])
    return (
        "**代码目录**:\n"
        "目标已解压到当前工作目录。请使用 Read、Glob、Grep 按需读取真实文件；不要执行目标代码。\n\n"
        f"**文件列表**（前 {min(len(files), 200)} / 共 {len(files)} 个）:\n"
        f"```\n{file_list}\n```"
    )


def _reset_findings_file(workspace_dir: str) -> None:
    """Reset Agent AI incremental output files inside the local workspace."""
    workspace_root = os.path.realpath(workspace_dir)
    output_path = os.path.join(workspace_root, "output")
    if os.path.islink(output_path):
        raise ValueError(f"Refusing to reset symlinked output directory: {output_path}")

    output_dir = os.path.realpath(output_path)
    if not output_dir.startswith(workspace_root + os.sep):
        raise ValueError("Unsafe output directory outside workspace")
    os.makedirs(output_dir, exist_ok=True)

    jsonl_path = os.path.realpath(os.path.join(output_dir, "findings.jsonl"))
    json_path = os.path.realpath(os.path.join(output_dir, "findings.json"))
    for path in (jsonl_path, json_path):
        if not path.startswith(output_dir + os.sep):
            raise ValueError("Unsafe findings path outside output directory")
        if os.path.islink(path):
            raise ValueError(f"Refusing to reset symlinked findings file: {path}")

    with open(jsonl_path, "w", encoding="utf-8"):
        pass
    with open(json_path, "w", encoding="utf-8") as f:
        f.write("[]\n")


def _call_claude_cli_with_workspace(
    prompt: str,
    workspace_dir: str,
    max_turns: int,
    timeout: int,
    risk_profile_context: str | None = None,
) -> dict:
    """Call claude --print with workspace tools enabled for Agent AI audit."""
    from backend.core.config import (
        get_claude_env,
        get_claude_model_args,
        get_claude_runtime_summary,
    )

    cmd = [
        "claude", "--print",
        "--output-format", "text",
        "--max-turns", str(max_turns),
        "--allowedTools", "Read,Grep,Glob,Write",
        "--add-dir", workspace_dir,
    ]
    cmd.extend(get_claude_model_args())
    env = get_claude_env()
    logger.info("Agent Scan Claude CLI runtime: %s", get_claude_runtime_summary())

    try:
        result = subprocess.run(
            cmd,
            input=prompt,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            cwd=workspace_dir,
        )
        if result.returncode != 0:
            safe_stdout = _scrub_agent_ai_diagnostic_text(
                result.stdout or "",
                risk_profile_context=risk_profile_context,
                prompt=prompt,
                max_chars=200,
            )
            safe_stderr = _scrub_agent_ai_diagnostic_text(
                result.stderr or "",
                risk_profile_context=risk_profile_context,
                prompt=prompt,
                max_chars=200,
            )
            logger.warning(
                "Claude workspace CLI rc=%s, stdout(%s): %s, stderr: %s",
                result.returncode,
                len(result.stdout or ""),
                safe_stdout,
                safe_stderr,
            )
        return {
            "stdout": result.stdout or "",
            "stderr": result.stderr or "",
            "returncode": result.returncode,
            "timeout": False,
        }
    except subprocess.TimeoutExpired as exc:
        logger.warning("Claude workspace CLI timed out after %ss", timeout)
        return {
            "stdout": _ensure_text(exc.stdout),
            "stderr": _ensure_text(exc.stderr),
            "returncode": None,
            "timeout": True,
        }
    except FileNotFoundError:
        logger.warning("claude CLI not found")
        return {
            "stdout": "",
            "stderr": "claude CLI not found",
            "returncode": None,
            "timeout": False,
            "error_type": "FileNotFoundError",
            "error": "claude CLI not found",
        }
    except Exception as exc:
        logger.warning("Claude workspace CLI call failed", exc_info=True)
        return {
            "stdout": "",
            "stderr": "",
            "returncode": None,
            "timeout": False,
            "error_type": exc.__class__.__name__,
            "error": str(exc),
        }


def _ensure_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _scrub_agent_ai_diagnostic_text(
    text: Any,
    *,
    risk_profile_context: str | None = None,
    prompt: str | None = None,
    max_chars: int = 4000,
) -> str:
    scrubbed = _ensure_text(text)
    fragments: list[tuple[str, str]] = []
    if prompt:
        prompt_text = str(prompt)
        fragments.append((prompt_text, "[redacted prompt body]"))
        stripped_prompt = prompt_text.strip()
        if stripped_prompt and stripped_prompt != prompt_text:
            fragments.append((stripped_prompt, "[redacted prompt body]"))
        for fragment in _prompt_scrub_fragments(prompt_text):
            fragments.append((fragment, "[redacted prompt body]"))
    if risk_profile_context:
        context_text = str(risk_profile_context)
        fragments.append((context_text, "[redacted risk profile context]"))
        stripped_context = context_text.strip()
        if stripped_context and stripped_context != context_text:
            fragments.append(
                (stripped_context, "[redacted risk profile context]")
            )
        for fragment in _risk_profile_context_scrub_fragments(context_text):
            fragments.append((fragment, "[redacted risk profile context]"))
    seen: set[tuple[str, str]] = set()
    for fragment, replacement in sorted(
        fragments,
        key=lambda item: len(item[0]),
        reverse=True,
    ):
        if fragment:
            marker = (fragment, replacement)
            if marker in seen:
                continue
            seen.add(marker)
    ordered_fragments = sorted(
        seen,
        key=lambda item: len(item[0]),
        reverse=True,
    )
    changed = True
    while changed:
        changed = False
        for fragment, replacement in ordered_fragments:
            if fragment in scrubbed:
                updated = scrubbed.replace(fragment, replacement)
                if updated != scrubbed:
                    scrubbed = updated
                    changed = True
    if max_chars > 0 and len(scrubbed) > max_chars:
        scrubbed = scrubbed[-max_chars:]
    return scrubbed


def _risk_profile_context_scrub_fragments(risk_profile_context: str) -> list[str]:
    fragments: list[str] = []
    for raw_line in str(risk_profile_context or "").splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        label, _, value = line.partition(":")
        normalized_label = label.strip(" -\t").lower()
        value = value.strip()
        if not value:
            continue
        if "customer context" not in normalized_label:
            continue
        fragments.extend(
            _bounded_scrub_fragments(
                raw_line.strip(),
                line.strip(" -\t"),
                value,
            )
        )
    return fragments


def _prompt_scrub_fragments(prompt: str) -> list[str]:
    fragments: list[str] = []
    max_fragments = 128
    for raw_line in str(prompt or "").splitlines():
        line = raw_line.strip()
        if len(line) < 24:
            continue
        lowered = line.lower()
        if lowered.startswith("risk profile:") or "customer context:" in lowered:
            continue
        fragments.append(line)
        if len(fragments) >= max_fragments:
            break
    return fragments


def _bounded_scrub_fragments(*values: str) -> list[str]:
    """Extract bounded high-signal scrub phrases without O(n^2) n-gram explosion."""
    fragments: list[str] = []
    max_fragments = 128
    for value in values:
        text = str(value or "").strip()
        if len(text) < 12:
            continue
        fragments.append(text)
        for clause in re.split(r"[|;,\.\!\?\n]+", text):
            clause = clause.strip()
            if len(clause) >= 16 and " " in clause:
                fragments.append(clause)
            if len(fragments) >= max_fragments:
                return fragments
        words = [word for word in text.split() if word]
        if len(words) >= 2 and len(words) <= 24:
            max_window = min(len(words), 6)
            for window_size in range(max_window, 2, -1):
                for start in range(0, len(words) - window_size + 1):
                    phrase = " ".join(words[start : start + window_size]).strip()
                    if len(phrase) >= 16:
                        fragments.append(phrase)
                        if len(fragments) >= max_fragments:
                            return fragments
    return fragments


def _hit_max_turns(stdout: str, stderr: str) -> bool:
    text = f"{stdout}\n{stderr}".lower()
    return "max turns" in text or "max_turns" in text


def _agent_tool_free_fallback_enabled() -> bool:
    from backend.core.config import get_setting

    value = str(
        get_setting("agent_scan_tool_free_fallback_enabled", "true")
    ).lower()
    return value in {"1", "true", "yes", "on"}


def _agent_tool_free_fallback_reason(
    result: dict,
    *,
    stdout: str,
    stderr: str,
    round_findings: list[dict],
) -> str | None:
    if round_findings:
        return None
    if _is_agent_tool_call_parse_failure(result):
        return AGENT_TOOL_CALL_PARSE_ERROR_TYPE
    if (
        result.get("returncode") == 0
        and not result.get("timeout")
        and _looks_like_agent_unfinished_findings_write(f"{stdout}\n{stderr}")
    ):
        return AGENT_EMPTY_SUCCESS_BEFORE_FINDINGS_WRITE
    return None


def _is_agent_tool_call_parse_failure(result: dict) -> bool:
    text = " ".join(
        str(result.get(key) or "")
        for key in ("stdout", "stderr", "error")
    ).lower()
    return (
        "tool call could not be parsed" in text
        or (
            "model tool call" in text
            and "could not be parsed" in text
        )
        or (
            "tool use" in text
            and "could not be parsed" in text
        )
    )


def _looks_like_agent_unfinished_findings_write(text: str) -> bool:
    normalized = " ".join((text or "").strip().lower().split())
    if "finding" not in normalized and "漏洞" not in normalized:
        return False
    unfinished_markers = (
        "下面我来写",
        "接下来我会写",
        "接下来写",
        "准备写",
        "开始写",
        "我会输出",
        "我将输出",
        "下面输出",
        "now write",
        "now create",
        "now emit",
        "i will write",
        "i'll write",
        "i am going to write",
        "let me write",
        "going to output",
    )
    return any(marker in normalized for marker in unfinished_markers)


def _run_agent_tool_free_fallback_round(
    *,
    workspace_dir: str,
    artifact: dict,
    target_type: str,
    files: list[str],
    previous_findings: list[dict],
    timeout: int,
    fallback_reason: str,
    risk_profile_context: str | None = None,
) -> dict:
    """Retry Agent AI audit from a platform-built context pack without tools."""
    from backend.core.config import (
        get_claude_env,
        get_claude_model_args,
        get_claude_runtime_summary,
        get_setting,
    )

    fallback_timeout = int(
        get_setting("agent_scan_tool_free_fallback_timeout", "300")
    )
    safe_timeout = max(1.0, min(float(timeout), float(fallback_timeout)))
    max_turns = int(get_setting("agent_scan_tool_free_fallback_max_turns", "1"))
    prompt, context_meta = _build_agent_tool_free_fallback_prompt(
        workspace_dir=workspace_dir,
        artifact=artifact,
        target_type=target_type,
        files=files,
        previous_findings=previous_findings,
        fallback_reason=fallback_reason,
        risk_profile_context=risk_profile_context,
    )
    cmd = [
        "claude",
        "--print",
        "--output-format",
        "text",
        "--max-turns",
        str(max_turns),
        "--disallowedTools",
        "Skill,Read,Grep,Glob,Bash,Write,Edit,WebFetch,WebSearch",
    ]
    cmd.extend(get_claude_model_args())

    env = get_claude_env()
    logger.warning(
        "Retrying Agent AI with tool-free fallback: runtime=%s context=%s",
        get_claude_runtime_summary(),
        context_meta,
    )
    try:
        result = subprocess.run(
            cmd,
            input=prompt,
            capture_output=True,
            text=True,
            timeout=safe_timeout,
            env=env,
            cwd=workspace_dir,
        )
        return {
            "stdout": result.stdout or "",
            "stderr": result.stderr or "",
            "returncode": result.returncode,
            "timeout": False,
            "context_pack": context_meta,
            "prompt": prompt,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "stdout": _ensure_text(exc.stdout),
            "stderr": _ensure_text(exc.stderr),
            "returncode": None,
            "timeout": True,
            "context_pack": context_meta,
            "prompt": prompt,
        }
    except FileNotFoundError:
        return {
            "stdout": "",
            "stderr": "claude CLI not found",
            "returncode": None,
            "timeout": False,
            "error_type": "FileNotFoundError",
            "error": "claude CLI not found",
            "context_pack": context_meta,
            "prompt": prompt,
        }
    except Exception as exc:
        logger.warning("Agent AI tool-free fallback failed", exc_info=True)
        return {
            "stdout": "",
            "stderr": "",
            "returncode": None,
            "timeout": False,
            "error_type": exc.__class__.__name__,
            "error": str(exc),
            "context_pack": context_meta,
            "prompt": prompt,
        }


def _build_agent_tool_free_fallback_prompt(
    *,
    workspace_dir: str,
    artifact: dict,
    target_type: str,
    files: list[str],
    previous_findings: list[dict],
    fallback_reason: str,
    risk_profile_context: str | None = None,
) -> tuple[str, dict]:
    from backend.core.config import get_setting

    max_chars = int(
        get_setting("agent_scan_tool_free_fallback_context_chars", "120000")
    )
    file_chars = int(
        get_setting("agent_scan_tool_free_fallback_file_chars", "12000")
    )
    max_files = int(
        get_setting("agent_scan_tool_free_fallback_max_files", "20")
    )
    context_meta: dict = {
        "reason": fallback_reason,
        "target_type": target_type,
        "max_chars": max_chars,
        "max_files": max_files,
        "file_char_limit": file_chars,
        "included_files": [],
        "truncated": False,
    }
    manifest_str = json.dumps(
        artifact.get("manifest", {}),
        ensure_ascii=False,
        indent=2,
    )
    parts = [
        "你正在执行 LianSec Agent Scan AI tool-free fallback。",
        f"原因：上一轮 Agent AI 审计未能写入 findings（{fallback_reason}）。",
        "本轮不能调用任何工具，只能基于下面的平台上下文包做部分静态审计。",
        f"目标类型: {target_type}",
        "",
        "## Manifest",
        "```json",
        manifest_str,
        "```",
        "",
        "输出要求：只输出 JSON 数组，不要 Markdown、代码块或解释文字。",
        "每个 finding 必须包含 title, severity, cwe_ids, file_path, "
        "line_start, line_end, vulnerable_code, description, data_flow, "
        "reachability, recommendation, fix_strategy, fix_code_example, "
        "category, rule_id。",
        "fix_code_example 必须是对象，包含 language, before, after, notes。",
        "只报告上下文中可验证的问题，不要编造文件或行号。",
        "",
    ]
    if risk_profile_context:
        parts.extend(["## Risk Profile", risk_profile_context, ""])
    parts.extend(
        [
            "风险配置是运营上下文，仅供参考。",
            "保留平台原始 severity 语义，不要仅因客户上下文直接下调 canonical severity。",
            "你可以建议 contextual_severity、contextual_severity_reason 和 risk_profile_signals，"
            "但 deterministic platform policy 才决定 effective severity。",
            "",
        ]
    )
    previous = _preview_agent_previous_findings(previous_findings)
    if previous:
        parts.extend(["## Findings Already Collected", previous, ""])
        context_meta["previous_findings"] = len(previous_findings)

    file_tree, selected_files = _build_agent_fallback_file_context(
        workspace_dir,
        files,
        max_files=max_files,
        file_chars=file_chars,
    )
    if file_tree:
        parts.extend(["## File Tree / Selected Scope", file_tree, ""])
    if selected_files:
        parts.append("## Selected File Contents")
        for rel_path, content, was_truncated in selected_files:
            context_meta["included_files"].append(rel_path)
            if was_truncated:
                context_meta["truncated"] = True
            parts.extend([
                f"### {rel_path}",
                "```",
                content,
                "```",
                "",
            ])

    prompt = "\n".join(parts)
    if len(prompt) > max_chars:
        context_meta["truncated"] = True
        prompt = prompt[:max_chars] + (
            "\n\n[context truncated by agent_scan_tool_free_fallback_context_chars]"
        )
    context_meta["prompt_chars"] = len(prompt)
    context_meta["included_file_count"] = len(context_meta["included_files"])
    return prompt, context_meta


def _preview_agent_previous_findings(findings: list[dict]) -> str:
    if not findings:
        return ""
    preview = []
    for item in findings[:20]:
        preview.append({
            "title": item.get("title"),
            "severity": item.get("severity"),
            "file": item.get("file_path") or item.get("file"),
            "line": item.get("line_number") or item.get("line_start"),
        })
    return json.dumps(preview, ensure_ascii=False, indent=2)


def _build_agent_fallback_file_context(
    workspace_dir: str,
    files: list[str],
    *,
    max_files: int,
    file_chars: int,
) -> tuple[str, list[tuple[str, str, bool]]]:
    workspace_root = Path(workspace_dir).resolve()
    candidates = _agent_fallback_candidate_files(workspace_root, files)
    tree_lines = [rel for rel, _ in candidates[:200]]
    selected = []
    for rel_path, path in candidates[:max_files]:
        content = _read_agent_fallback_file(path, file_chars)
        if content is None:
            continue
        selected.append((rel_path, content[0], content[1]))
    return "\n".join(tree_lines), selected


def _agent_fallback_candidate_files(
    workspace_root: Path,
    files: list[str],
) -> list[tuple[str, Path]]:
    candidates: list[tuple[str, Path]] = []
    seen: set[Path] = set()
    for raw_path in files:
        try:
            path = Path(raw_path).resolve()
            path.relative_to(workspace_root)
        except (OSError, ValueError):
            continue
        if path in seen or not path.is_file() or not _is_agent_fallback_source_file(path):
            continue
        seen.add(path)
        candidates.append((path.relative_to(workspace_root).as_posix(), path))
    candidates.sort(key=lambda item: (-_agent_fallback_file_score(item[0]), item[0]))
    return candidates


def _is_agent_fallback_source_file(path: Path) -> bool:
    if any(part in AGENT_FALLBACK_SKIP_DIRS for part in path.parts):
        return False
    name = path.name
    if name == ".env":
        return False
    if name.startswith(".") and name != ".env.example":
        return False
    if name == ".env.example":
        return True
    if name in {"Dockerfile", "Makefile", "Jenkinsfile"}:
        return True
    return path.suffix.lower() in AGENT_FALLBACK_EXTENSIONS


def _agent_fallback_file_score(rel_path: str) -> int:
    lowered = rel_path.lower()
    score = 0
    for keyword in AGENT_FALLBACK_RISK_KEYWORDS:
        if keyword in lowered:
            score += 3
    if "/test" in lowered or lowered.startswith("test"):
        score -= 5
    return score


def _read_agent_fallback_file(path: Path, limit: int) -> tuple[str, bool] | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    text = data.decode("utf-8", errors="replace")
    truncated = len(text) > limit
    if truncated:
        text = text[:limit] + "\n[truncated]"
    return text, truncated


def _detect_tls_disabled_auth_header_findings(
    workspace_dir: str,
    files: list[str],
) -> list[dict]:
    """Find auth-bearing urllib requests sent with disabled TLS verification.

    This runs in the AI audit stage as a deterministic semantic guardrail for
    common multi-line Python dataflow that LLM-only review can miss.
    """
    findings: list[dict] = []
    for file_path in files:
        if not file_path.endswith(".py"):
            continue
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as f:
                source = f.read()
            tree = ast.parse(source, filename=file_path)
        except (OSError, SyntaxError, ValueError):
            continue
        rel_path = os.path.relpath(file_path, workspace_dir)
        findings.extend(
            _detect_tls_disabled_auth_header_findings_in_tree(
                tree,
                source,
                rel_path,
            )
        )
    return findings


def _detect_tls_disabled_auth_header_findings_in_tree(
    tree: ast.AST,
    source: str,
    rel_path: str,
) -> list[dict]:
    source_lines = source.splitlines()
    module_nodes = list(_walk_agent_ai_scope(tree))
    module_disabled_contexts = _collect_tls_disabled_contexts(module_nodes)
    findings = _detect_tls_disabled_auth_header_findings_in_scope(
        module_nodes,
        source_lines,
        rel_path,
        inherited_disabled_contexts=set(),
    )
    for scope in _iter_agent_ai_child_scopes(tree):
        findings.extend(
            _detect_tls_disabled_auth_header_findings_in_scope(
                list(_walk_agent_ai_scope(scope)),
                source_lines,
                rel_path,
                inherited_disabled_contexts=module_disabled_contexts,
            )
        )
    return _dedupe_agent_findings(findings)


def _walk_agent_ai_scope(node: ast.AST):
    yield node
    for child in ast.iter_child_nodes(node):
        if child is not node and isinstance(
            child,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        ):
            continue
        yield from _walk_agent_ai_scope(child)


def _iter_agent_ai_child_scopes(node: ast.AST):
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield child
            yield from _iter_agent_ai_child_scopes(child)
        elif isinstance(child, ast.ClassDef):
            yield from _iter_agent_ai_child_scopes(child)
        else:
            yield from _iter_agent_ai_child_scopes(child)


def _collect_tls_disabled_contexts(nodes: list[ast.AST]) -> set[str]:
    disabled_contexts: set[str] = set()
    for node in nodes:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if (
                isinstance(target, ast.Attribute)
                and target.attr == "verify_mode"
                and isinstance(target.value, ast.Name)
                and _is_ssl_cert_none(node.value)
            ):
                disabled_contexts.add(target.value.id)
            if (
                isinstance(target, ast.Name)
                and _is_unverified_ssl_context_call(node.value)
            ):
                disabled_contexts.add(target.id)
    return disabled_contexts


def _detect_tls_disabled_auth_header_findings_in_scope(
    nodes: list[ast.AST],
    source_lines: list[str],
    rel_path: str,
    *,
    inherited_disabled_contexts: set[str],
) -> list[dict]:
    disabled_contexts = set(inherited_disabled_contexts)
    disabled_contexts.update(_collect_tls_disabled_contexts(nodes))
    request_auth_lines: dict[str, list[int]] = {}
    request_auth_text: dict[str, list[str]] = {}
    findings: list[dict] = []
    seen: set[tuple[str, int, str]] = set()

    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and _is_request_call(node.value):
                    auth_texts = _auth_header_texts_from_request_call(node.value)
                    if auth_texts:
                        request_auth_lines.setdefault(target.id, []).append(
                            getattr(node, "lineno", 1)
                        )
                        request_auth_text.setdefault(target.id, []).extend(auth_texts)

        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"add_header", "add_unredirected_header"}
            and isinstance(node.func.value, ast.Name)
            and len(node.args) >= 2
            and _is_auth_header_pair(node.args[0], node.args[1])
        ):
            request_name = node.func.value.id
            request_auth_lines.setdefault(request_name, []).append(
                getattr(node, "lineno", 1)
            )
            request_auth_text.setdefault(request_name, []).append(
                _safe_unparse(node)
            )

    for node in nodes:
        if not isinstance(node, ast.Call) or not _is_urlopen_call(node):
            continue
        request_name = _urlopen_request_name(node)
        context_name = _urlopen_context_name(node)
        if (
            not request_name
            or request_name not in request_auth_lines
            or context_name not in disabled_contexts
        ):
            continue
        line_number = getattr(node, "lineno", 1)
        key = (rel_path, line_number, request_name)
        if key in seen:
            continue
        seen.add(key)
        header_evidence = request_auth_text.get(request_name) or []
        finding = {
            "title": "Authentication token sent with TLS certificate verification disabled",
            "severity": "HIGH",
            "category": "AI Semantic Analysis",
            "rule_id": "AI_TLS_DISABLED_AUTH_HEADER",
            "risk_tag": "TLS_DISABLED_AUTH_HEADER",
            "source": "ai",
            "file_path": rel_path,
            "line_number": line_number,
            "matched_text": _bounded_evidence(
                header_evidence + [_source_line(source_lines, line_number)]
            ),
            "description": (
                "The request adds an authentication header and then sends it "
                "through urllib.urlopen with an SSL context whose certificate "
                "verification is disabled. A network attacker can intercept or "
                "reuse the token."
            ),
            "data_flow": [
                "caller-supplied token",
                "Authorization header on urllib.request.Request",
                "urllib.request.urlopen(..., context=ctx)",
                "SSL context with certificate verification disabled",
            ],
            "reachability": (
                "Reachable when the helper is called with an authentication "
                "token and a URL controlled by deployment configuration or user "
                "workflow while ctx.verify_mode is ssl.CERT_NONE."
            ),
            "recommendation": (
                "Do not set verify_mode to ssl.CERT_NONE for authenticated "
                "requests. Use the default verified SSL context or a configured "
                "enterprise CA bundle, and keep hostname verification enabled."
            ),
            "fix_strategy": (
                "Remove the insecure SSL context for authenticated requests, "
                "keep certificate and hostname verification enabled, and use an "
                "enterprise CA bundle only when a private CA is required."
            ),
            "fix_code_example": {
                "language": "python",
                "before": "urllib.request.urlopen(req, timeout=15, context=ctx)",
                "after": "urllib.request.urlopen(req, timeout=15)",
                "notes": (
                    "If a private CA is required, create a verified context with "
                    "cafile or capath instead of disabling verification."
                ),
            },
            "cwe_id": "CWE-295",
            "cwe_ids": ["CWE-295"],
            "coverage_item_ids": ["SKILL_SECRET_EXFILTRATION"],
            "target_types": ["skill", "mcp", "plugin", "ai_agent"],
            "ai_verdict": "TP",
            "ai_confidence": 95,
        }
        findings.append(finding)
    return findings


def _is_request_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and _call_name(node.func) in {
        "Request",
        "urllib.request.Request",
    }


def _is_urlopen_call(node: ast.Call) -> bool:
    return _call_name(node.func) in {"urlopen", "urllib.request.urlopen"}


def _urlopen_request_name(node: ast.Call) -> str | None:
    if node.args and isinstance(node.args[0], ast.Name):
        return node.args[0].id
    return None


def _urlopen_context_name(node: ast.Call) -> str | None:
    for keyword in node.keywords:
        if keyword.arg == "context" and isinstance(keyword.value, ast.Name):
            return keyword.value.id
    return None


def _call_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        prefix = _call_name(func.value)
        return f"{prefix}.{func.attr}" if prefix else func.attr
    return ""


def _is_ssl_cert_none(node: ast.AST) -> bool:
    return _call_name(node) in {"ssl.CERT_NONE", "CERT_NONE"}


def _is_unverified_ssl_context_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and _call_name(node.func) in {
        "ssl._create_unverified_context",
        "_create_unverified_context",
    }


def _auth_header_texts_from_request_call(node: ast.Call) -> list[str]:
    for keyword in node.keywords:
        if keyword.arg != "headers":
            continue
        return _auth_header_texts_from_headers_node(keyword.value)
    return []


def _auth_header_texts_from_headers_node(node: ast.AST) -> list[str]:
    if not isinstance(node, ast.Dict):
        return []
    texts: list[str] = []
    for key, value in zip(node.keys, node.values):
        if key is not None and _is_auth_header_pair(key, value):
            texts.append(_safe_unparse(ast.Dict(keys=[key], values=[value])))
    return texts


def _is_auth_header_pair(name_node: ast.AST, value_node: ast.AST) -> bool:
    name = _literal_text(name_node).lower()
    value_text = _safe_unparse(value_node).lower()
    return _is_sensitive_header_name(name) or _looks_like_token_value(value_text)


def _is_sensitive_header_name(name: str) -> bool:
    normalized = name.replace("_", "-")
    return normalized in {
        "authorization",
        "private-token",
        "x-api-key",
        "x-auth-token",
        "api-key",
        "cookie",
    } or normalized.endswith("-token")


def _looks_like_token_value(text: str) -> bool:
    return any(
        token in text
        for token in (
            "bearer",
            " token",
            "token",
            "api_key",
            "apikey",
            "secret",
            "credential",
        )
    )


def _literal_text(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return _safe_unparse(node)


def _safe_unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _source_line(lines: list[str], line_number: int) -> str:
    if 1 <= line_number <= len(lines):
        return lines[line_number - 1].strip()
    return ""


def _bounded_evidence(items: list[str]) -> str:
    text = "\n".join(item for item in items if item)
    return text[:1000]


def _stable_value(value: Any):
    if isinstance(value, dict):
        return tuple((k, _stable_value(value[k])) for k in sorted(value))
    if isinstance(value, list):
        return tuple(_stable_value(item) for item in value)
    return value


def _dedupe_agent_findings(findings: list[dict]) -> list[dict]:
    deduped = []
    seen = set()
    for finding in findings:
        key = (
            _stable_value(finding.get("title")),
            _stable_value(finding.get("file_path") or finding.get("file")),
            _stable_value(finding.get("line_number") or finding.get("line")),
            _stable_value(finding.get("category")),
            _stable_value(finding.get("rule_id")),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


def _normalize_agent_ai_finding(finding: dict) -> dict:
    if not isinstance(finding, dict):
        return {
            "source": "ai",
            "category": "AI Semantic Analysis",
            "risk_tag": "AI_SEMANTIC",
            "target_types": ["skill", "mcp", "plugin", "ai_agent"],
            "ai_verdict": "TP",
            "ai_confidence": 85,
            "title": "Malformed AI finding",
            "raw_json": {"malformed_finding": _agent_ai_text(finding)},
        }
    normalized = dict(finding)
    normalized.setdefault("source", "ai")
    normalized.setdefault("category", "AI Semantic Analysis")
    normalized.setdefault("risk_tag", "AI_SEMANTIC")
    normalized.setdefault("target_types", ["skill", "mcp", "plugin", "ai_agent"])
    normalized.setdefault("ai_verdict", "TP")
    normalized.setdefault("ai_confidence", 85)
    if normalized.get("evidence") and not normalized.get("matched_text"):
        normalized["matched_text"] = normalized["evidence"]
    return normalized


def _call_claude_cli(
    prompt: str,
    timeout_key: str = "agent_scan_ai_timeout",
    default_timeout: str = "120",
    cwd: str | None = None,
    workspace_dir: str | None = None,
    allow_workspace_tools: bool = False,
    risk_profile_context: str | None = None,
) -> str:
    """Call claude --print and return stdout. Returns empty string on failure."""
    from backend.core.config import (
        get_setting,
        get_claude_env,
        get_claude_model_args,
        get_claude_runtime_summary,
    )

    timeout = int(get_setting(timeout_key, default_timeout))
    cmd = [
        "claude", "--print",
        "--output-format", "text",
        "--max-turns", str(int(get_setting("agent_scan_max_turns", "50"))),
    ]
    if allow_workspace_tools:
        cmd.extend(["--allowedTools", "Read,Grep,Glob"])
        if workspace_dir:
            cmd.extend(["--add-dir", workspace_dir])
    cmd.extend(get_claude_model_args())
    env = get_claude_env()
    logger.info("Agent Scan Claude CLI runtime: %s", get_claude_runtime_summary())

    try:
        result = subprocess.run(
            cmd,
            input=prompt,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            cwd=cwd,
        )
        if result.returncode != 0 and not result.stdout.strip():
            safe_stderr = _scrub_agent_ai_diagnostic_text(
                result.stderr or "",
                risk_profile_context=risk_profile_context,
                prompt=prompt,
                max_chars=300,
            )
            logger.warning(
                "Claude CLI failed (rc=%s): stderr=%s",
                result.returncode,
                safe_stderr,
            )
            return ""
        if result.returncode != 0:
            safe_stdout = _scrub_agent_ai_diagnostic_text(
                result.stdout or "",
                risk_profile_context=risk_profile_context,
                prompt=prompt,
                max_chars=200,
            )
            safe_stderr = _scrub_agent_ai_diagnostic_text(
                result.stderr or "",
                risk_profile_context=risk_profile_context,
                prompt=prompt,
                max_chars=200,
            )
            logger.warning(
                "Claude CLI rc=%s, stdout(%s): %s, stderr: %s",
                result.returncode,
                len(result.stdout),
                safe_stdout,
                safe_stderr,
            )
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        logger.warning(f"Claude CLI timed out after {timeout}s")
        return ""
    except FileNotFoundError:
        logger.warning("claude CLI not found")
        return ""
    except Exception:
        logger.warning("Claude CLI call failed", exc_info=True)
        return ""


def _parse_denoise_response(text: str) -> list[dict]:
    """Parse AI denoise response with 3-level fallback (same as SCA denoise)."""
    import re

    # Try 1: Direct JSON parse
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return data
    except json.JSONDecodeError:
        pass

    # Try 2: Extract from ```json block
    match = re.search(r"```json\s*\n(.*?)\n\s*```", text, re.DOTALL)
    if match:
        try:
            data = json.loads(match.group(1))
            if isinstance(data, list):
                return data
        except json.JSONDecodeError:
            pass

    # Try 3: Find array by bracket matching
    start = text.find("[")
    end = text.rfind("]")
    if start >= 0 and end > start:
        try:
            data = json.loads(text[start:end + 1])
            if isinstance(data, list):
                return data
        except json.JSONDecodeError:
            pass

    logger.warning(f"Failed to parse AI denoise response: {text[:200]}")
    return []


def _load_bundled_or_builtin(bundled_name: str, fallback_file: str) -> str:
    """Load skill from bundled-skills (SKILLS_DIR) first, fallback to builtin_skills."""
    from backend.core.config import config as app_config
    # Try bundled skill in SKILLS_DIR (deployed via entrypoint)
    bundled_path = os.path.join(app_config.SKILLS_DIR, bundled_name, "SKILL.md")
    if os.path.isfile(bundled_path):
        with open(bundled_path) as f:
            return f.read()
    # Fallback to inline builtin
    builtin_path = os.path.join(BUILTIN_SKILLS_DIR, fallback_file)
    if os.path.isfile(builtin_path):
        with open(builtin_path) as f:
            return f.read()
    return (
        "Analyze the current workspace for security vulnerabilities. "
        "Write confirmed findings to ./output/findings.jsonl; final-message JSON "
        "is only a fallback."
    )


def _load_custom_skill(skill_id: str) -> str:
    """Load a custom skill template by ID."""
    from backend.core.config import config as app_config
    skill_path = os.path.join(app_config.SKILLS_DIR, skill_id, "SKILL.md")
    if os.path.isfile(skill_path):
        with open(skill_path) as f:
            return f.read()
    return (
        "Analyze the current workspace for security vulnerabilities. "
        "Write confirmed findings to ./output/findings.jsonl; final-message JSON "
        "is only a fallback."
    )
