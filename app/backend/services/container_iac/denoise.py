from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any, Callable

from backend.core.config import get_setting
from backend.core.redact import redact_text
from backend.services.container_iac.skill_review import (
    _call_claude_container_iac,
    _fingerprint_hint,
    _redact_prompt_text,
    _redact_prompt_value,
    _repair_review_output,
    parse_container_iac_review_output,
)


DENOISE_SKILL_NAME = "container-iac-tool-result-review"
DENOISE_SOURCE = "ciac_ai_denoise"
HIGH_PRIORITY_SUPPRESSION_BLOCKED_REASON = (
    "high_priority_requires_exception_evidence"
)


@dataclass
class ContainerIacDenoiseResult:
    findings: list[dict] = field(default_factory=list)
    ai_review: dict = field(default_factory=dict)
    partial_reasons: list[str] = field(default_factory=list)


def denoise_container_iac_findings(
    findings: list[dict],
    targets: list[dict],
    project_context: dict,
    ai_caller: Callable[[str, str], str] | None = None,
    repair_caller: Callable[[str, str], str] | None = None,
    runtime_event_recorder=None,
) -> ContainerIacDenoiseResult:
    """Annotate deterministic Container/IaC findings with AI denoise verdicts."""
    current_findings = copy.deepcopy(findings or [])
    ai_review = _empty_ai_review(
        status="skipped" if not current_findings else "running"
    )
    partial_reasons: list[str] = []
    if not current_findings:
        return ContainerIacDenoiseResult(
            findings=current_findings,
            ai_review=ai_review,
            partial_reasons=partial_reasons,
        )

    caller = ai_caller or _call_claude_container_iac
    prompt = _build_denoise_prompt(
        findings=current_findings,
        targets=targets or [],
        project_context=project_context or {},
    )
    try:
        output = caller(prompt, DENOISE_SKILL_NAME)
    except Exception as exc:
        reason = f"ai_denoise_call_failed:{redact_text(str(exc))}"
        partial_reasons.append(reason)
        ai_review.update({"status": "failed", "failure_reason": reason})
        return ContainerIacDenoiseResult(
            findings=current_findings,
            ai_review=ai_review,
            partial_reasons=partial_reasons,
        )

    parsed = parse_container_iac_review_output(output)
    if not parsed.ok:
        _record_runtime_event(
            runtime_event_recorder,
            "container_iac_ai_denoise_repair_started",
            {
                "skill_name": DENOISE_SKILL_NAME,
                "status": "running",
                "errors": list(parsed.errors),
                "schema_errors": list(parsed.errors),
            },
        )
        parsed = _repair_review_output(
            output,
            parsed,
            DENOISE_SKILL_NAME,
            repair_caller=repair_caller,
        )
        _record_runtime_event(
            runtime_event_recorder,
            "container_iac_ai_denoise_repair_completed",
            {
                "skill_name": DENOISE_SKILL_NAME,
                "status": "completed" if parsed.ok else "failed",
                "errors": list(parsed.errors),
                "schema_errors": list(parsed.errors),
            },
        )

    if not parsed.ok:
        reason = f"ai_denoise_parse_failed:{'; '.join(parsed.errors)}"
        partial_reasons.append(reason)
        ai_review.update({"status": "fallback", "failure_reason": reason})
        return ContainerIacDenoiseResult(
            findings=current_findings,
            ai_review=ai_review,
            partial_reasons=partial_reasons,
        )

    threshold = _confidence_threshold()
    reviewed_count = _apply_denoise_review(
        current_findings,
        parsed.data,
        confidence_threshold=threshold,
        ai_review=ai_review,
        partial_reasons=partial_reasons,
    )
    ai_review.update(
        {
            "status": "completed",
            "reviewed_findings": reviewed_count,
            "confidence_threshold": threshold,
            "source": parsed.source,
            "skill_name": DENOISE_SKILL_NAME,
        }
    )
    return ContainerIacDenoiseResult(
        findings=current_findings,
        ai_review=ai_review,
        partial_reasons=partial_reasons,
    )


def _apply_denoise_review(
    findings: list[dict],
    review: dict,
    *,
    confidence_threshold: int,
    ai_review: dict,
    partial_reasons: list[str],
) -> int:
    by_hint: dict[str, list[dict]] = {}
    for finding in findings:
        by_hint.setdefault(_fingerprint_hint(finding), []).append(finding)
    reviewed_count = 0
    review_items = [
        *(review.get("findings") or []),
        *(review.get("suppressed") or []),
    ]
    for ai_item in review_items:
        if not isinstance(ai_item, dict):
            continue
        hint = str(
            ai_item.get("match")
            or ai_item.get("fingerprint_hint")
            or ai_item.get("id")
            or ""
        ).strip()
        matches = by_hint.get(hint) or []
        if not matches:
            continue
        if len(matches) > 1:
            reason = f"ai_denoise_ambiguous_duplicate_hint:{hint}"
            if reason not in partial_reasons:
                partial_reasons.append(reason)
            continue
        finding = matches[0]
        reviewed_count += 1
        status = _final_status(
            finding=finding,
            ai_item=ai_item,
            confidence_threshold=confidence_threshold,
        )
        if status["suppression_blocked_reason"]:
            ai_review["suppression_blocked"] += 1
        _annotate_finding(
            finding,
            ai_item,
            hint=hint,
            status=status["status"],
            confidence=status["confidence"],
            suppression_blocked_reason=status["suppression_blocked_reason"],
        )
        ai_review[status["status"]] = ai_review.get(status["status"], 0) + 1
    return reviewed_count


def _final_status(
    *,
    finding: dict,
    ai_item: dict,
    confidence_threshold: int,
) -> dict:
    proposed_status = str(ai_item.get("status") or "needs_review").strip()
    confidence = _confidence(ai_item)
    suppression_blocked_reason = ""
    if proposed_status == "suppressed" and confidence < confidence_threshold:
        proposed_status = "needs_review"
    if proposed_status == "suppressed" and _is_high_priority(finding, ai_item):
        evidence = ai_item.get("exception_evidence")
        has_evidence = isinstance(evidence, list) and any(
            str(item).strip() for item in evidence
        )
        if not has_evidence:
            proposed_status = "needs_review"
            suppression_blocked_reason = HIGH_PRIORITY_SUPPRESSION_BLOCKED_REASON
    return {
        "status": proposed_status,
        "confidence": confidence,
        "suppression_blocked_reason": suppression_blocked_reason,
    }


def _annotate_finding(
    finding: dict,
    ai_item: dict,
    *,
    hint: str,
    status: str,
    confidence: int,
    suppression_blocked_reason: str,
) -> None:
    reason = str(ai_item.get("reason") or "")
    recommendation = str(ai_item.get("recommendation") or "")
    raw = _raw_dict_preserving_original(finding.get("raw_json"))
    denoise_annotation = {
        "source": DENOISE_SOURCE,
        "status": status,
        "ai_confidence": confidence,
        "reason": reason,
        "recommendation": recommendation,
        "match": hint,
    }
    if suppression_blocked_reason:
        denoise_annotation["suppression_blocked_reason"] = suppression_blocked_reason
        raw["suppression_blocked_reason"] = suppression_blocked_reason
    raw["container_iac_ai"] = denoise_annotation
    raw["ai_verdict"] = status
    raw["ai_confidence"] = confidence
    raw["ai_reason"] = reason
    raw["ai_source"] = DENOISE_SOURCE
    raw["suppressed_by_ai"] = status == "suppressed"
    finding["raw_json"] = json.dumps(raw, sort_keys=True)


def _build_denoise_prompt(
    *,
    findings: list[dict],
    targets: list[dict],
    project_context: dict,
) -> str:
    scoped_findings, omitted_count = _scope_denoise_findings(findings)
    schema = {
        "findings": [
            {
                "fingerprint_hint": "source|rule_id|file_path|resource",
                "status": "confirmed|suppressed|needs_review",
                "priority": "P0|P1|P2|P3|P4",
                "ai_confidence": 0,
                "reason": "short rationale",
                "recommendation": "fix guidance or exception rationale",
                "exception_evidence": ["specific evidence justifying suppression"],
            }
        ],
        "semantic_findings": [],
        "suppressed": [],
        "summary": {"recommended_block": False},
    }
    safe_findings = _redact_prompt_text(
        json.dumps(scoped_findings, sort_keys=True, default=str)
    )
    safe_targets = json.dumps(
        _redact_prompt_value(targets or []),
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    )
    safe_context = _redact_prompt_text(
        json.dumps(project_context or {}, sort_keys=True, default=str)
    )
    return "\n".join(
        [
            "Run Container/IaC tool result denoise.",
            "Return strict JSON only. Do not remove tool findings.",
            "Only suppress findings when the evidence clearly proves a false positive.",
            "P0/P1 or CRITICAL/HIGH findings require non-empty exception_evidence "
            "before suppression.",
            "Use fingerprint_hint values formed as source|rule_id|file_path|resource.",
            "Required schema:",
            json.dumps(schema, sort_keys=True),
            "Project context:",
            safe_context,
            "Prompt scope:",
            json.dumps(
                {
                    "input_findings_count": len(
                        [finding for finding in findings if isinstance(finding, dict)]
                    ),
                    "included_findings_count": len(scoped_findings),
                    "omitted_findings_count": omitted_count,
                },
                sort_keys=True,
            ),
            "Tool findings:",
            safe_findings,
            "Targets:",
            safe_targets,
        ]
    )


def _scope_denoise_findings(findings: list[dict]) -> tuple[list[dict], int]:
    candidates = [
        finding for finding in (findings or []) if isinstance(finding, dict)
    ]
    candidates = sorted(candidates, key=_finding_priority_sort_key)
    try:
        limit = int(get_setting("container_iac_ai_prompt_findings_limit", "25"))
    except (TypeError, ValueError):
        limit = 25
    limit = max(1, limit)
    scoped = [_denoise_prompt_finding(finding) for finding in candidates[:limit]]
    return scoped, max(0, len(candidates) - limit)


def _denoise_prompt_finding(finding: dict) -> dict:
    raw_summary = _summarize_raw_json_for_prompt(finding.get("raw_json"))
    return {
        "fingerprint_hint": _fingerprint_hint(finding),
        "source": finding.get("source"),
        "rule_id": finding.get("rule_id") or raw_summary.get("rule_id"),
        "title": finding.get("title"),
        "description": finding.get("description"),
        "severity": finding.get("severity"),
        "priority": finding.get("priority"),
        "file_path": finding.get("file_path"),
        "line_number": finding.get("line_number"),
        "resource": finding.get("resource") or raw_summary.get("resource"),
        "recommendation": finding.get("recommendation"),
        "raw_json_summary": raw_summary,
    }


def _summarize_raw_json_for_prompt(value: Any) -> dict:
    parsed = _parse_raw_json_value(value)
    if isinstance(parsed, dict):
        selected = {
            key: parsed.get(key)
            for key in (
                "rule_id",
                "RuleID",
                "ruleId",
                "resource",
                "Resource",
                "file_path",
                "kind",
                "domain",
                "image_digest",
                "package_name",
                "package_version",
            )
            if key in parsed
        }
        cause_metadata = parsed.get("CauseMetadata")
        if isinstance(cause_metadata, dict) and "Resource" in cause_metadata:
            selected["CauseMetadata.Resource"] = cause_metadata.get("Resource")
        return _redact_prompt_value(
            {
                "type": "object",
                "keys": sorted(str(key) for key in parsed.keys())[:30],
                "rule_id": (
                    parsed.get("rule_id")
                    or parsed.get("RuleID")
                    or parsed.get("ruleId")
                ),
                "resource": (
                    parsed.get("resource")
                    or parsed.get("Resource")
                    or selected.get("CauseMetadata.Resource")
                ),
                "selected": selected,
            }
        )
    if isinstance(parsed, list):
        first = parsed[0] if parsed else None
        first_keys = (
            sorted(str(key) for key in first.keys())[:30]
            if isinstance(first, dict)
            else []
        )
        return {"type": "list", "length": len(parsed), "first_item_keys": first_keys}
    if isinstance(parsed, str):
        return {
            "type": "string",
            "length": len(parsed),
            "preview": redact_text(parsed[:200]),
        }
    if parsed is None:
        return {"type": "null"}
    return {"type": type(parsed).__name__, "preview": redact_text(str(parsed)[:200])}


def _parse_raw_json_value(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (TypeError, json.JSONDecodeError):
            return value
    return copy.deepcopy(value)


def _raw_dict_preserving_original(value: Any) -> dict:
    if isinstance(value, dict):
        return copy.deepcopy(value)
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, json.JSONDecodeError):
            return {"original_raw_json": value}
        if isinstance(parsed, dict):
            return copy.deepcopy(parsed)
        return {"original_raw_payload": parsed}
    if value is None:
        return {}
    return {"original_raw_payload": copy.deepcopy(value)}


def _finding_priority_sort_key(finding: dict) -> tuple[int, str]:
    severity_rank = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "INFO": 4,
    }
    priority_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}
    priority = str(finding.get("priority") or "").upper()
    severity = str(finding.get("severity") or "").upper()
    return (
        min(priority_rank.get(priority, 5), severity_rank.get(severity, 5)),
        str(finding.get("title") or finding.get("rule_id") or ""),
    )


def _confidence(ai_item: dict) -> int:
    value = ai_item.get("ai_confidence", ai_item.get("confidence", 0))
    try:
        confidence = int(value)
    except (TypeError, ValueError):
        return 0
    return max(0, min(100, confidence))


def _confidence_threshold() -> int:
    try:
        threshold = int(
            get_setting("container_iac_ai_denoise_confidence_threshold", "80")
        )
    except (TypeError, ValueError):
        threshold = 80
    return max(0, min(100, threshold))


def _is_high_priority(finding: dict, ai_item: dict | None = None) -> bool:
    priority = str(finding.get("priority") or "").upper()
    ai_priority = str((ai_item or {}).get("priority") or "").upper()
    severity = str(finding.get("severity") or "").upper()
    return (
        priority in {"P0", "P1"}
        or ai_priority in {"P0", "P1"}
        or severity in {"CRITICAL", "HIGH"}
    )


def _empty_ai_review(*, status: str) -> dict:
    return {
        "status": status,
        "confirmed": 0,
        "suppressed": 0,
        "needs_review": 0,
        "suppression_blocked": 0,
        "recommended_block": False,
    }


def _record_runtime_event(
    runtime_event_recorder,
    event_name: str,
    payload: dict,
) -> None:
    if runtime_event_recorder is None:
        return
    try:
        runtime_event_recorder(event_name, payload)
    except Exception:
        return
