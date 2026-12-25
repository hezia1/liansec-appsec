from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from backend.core.config import get_claude_env, get_claude_model_args, get_setting
from backend.core.redact import redact_text
from backend.services.container_iac.models import SOURCE_CIAC_AI_SEMANTIC

ALLOWED_STATUSES = {"confirmed", "suppressed", "needs_review"}
ALLOWED_PRIORITIES = {"P0", "P1", "P2", "P3", "P4"}
STATUS_ALIASES = {
    "true_positive": "confirmed",
    "tp": "confirmed",
    "valid": "confirmed",
    "false_positive": "suppressed",
    "fp": "suppressed",
    "ignore": "suppressed",
    "needs-human-review": "needs_review",
    "review": "needs_review",
}
PRIORITY_ALIASES = {
    "critical": "P0",
    "blocker": "P0",
    "high": "P1",
    "medium": "P2",
    "low": "P3",
    "info": "P4",
}
REQUIRED_ROOT_KEYS = {"findings", "semantic_findings", "suppressed", "summary"}
REPAIR_OUTPUT_LIMIT = 12000
REPAIR_ERRORS_LIMIT = 4000
EVENT_STRING_LIMIT = 500
EVENT_LIST_LIMIT = 20
SAFE_SKILL_NAME_RE = re.compile(r"[^A-Za-z0-9_.@+-]")


@dataclass
class ParsedReview:
    ok: bool
    data: dict
    errors: list[str]
    source: str


@dataclass
class ContainerIacReviewResult:
    findings: list[dict] = field(default_factory=list)
    semantic_findings: list[dict] = field(default_factory=list)
    selected_skills: list[dict] = field(default_factory=list)
    skill_status: dict[str, dict] = field(default_factory=dict)
    ai_review: dict = field(default_factory=dict)
    partial_reasons: list[str] = field(default_factory=list)


def parse_container_iac_review_output(text: str) -> ParsedReview:
    """Parse and validate a Container/IaC AI review JSON object."""
    last_errors: list[str] = ["empty review output"]
    for source, candidate in _candidate_json_objects(text):
        try:
            parsed = json.loads(candidate)
        except (TypeError, json.JSONDecodeError) as exc:
            last_errors = [f"{source}: json_decode: {exc}"]
            continue
        review, errors = _validate_review(parsed)
        if errors:
            return ParsedReview(
                ok=False,
                data=review if isinstance(review, dict) else {},
                errors=errors,
                source=source,
            )
        return ParsedReview(ok=True, data=review, errors=[], source=source)
    return ParsedReview(ok=False, data={}, errors=last_errors, source="none")


def run_container_iac_skill_review(
    *,
    findings: list[dict],
    selected_skills: list[dict] | None = None,
    targets: list[dict] | None = None,
    project_context: dict | None = None,
    ai_caller: Callable[[str, str], str] | None = None,
    repair_caller: Callable[[str, str], str] | None = None,
    target_excerpts: list[str] | None = None,
    runtime_event_recorder=None,
) -> ContainerIacReviewResult:
    """Run selected Container/IaC review skills and return annotated findings."""
    skills = list(selected_skills or [])
    review_targets = list(targets or [])
    if not review_targets and target_excerpts:
        review_targets = [{"excerpt": excerpt} for excerpt in target_excerpts]
    current_findings = copy.deepcopy(findings or [])
    semantic_findings: list[dict] = []
    skill_status: dict[str, dict] = {}
    partial_reasons: list[str] = []
    ai_review = {
        "recommended_block": False,
        "skills_reviewed": 0,
        "reviewed_findings": 0,
        "semantic_findings": 0,
    }
    caller = ai_caller or _call_claude_container_iac

    if not skills:
        partial_reasons.append("container_iac_no_review_skill_selected")
        return ContainerIacReviewResult(
            findings=current_findings,
            semantic_findings=[],
            selected_skills=[],
            skill_status={},
            ai_review=ai_review,
            partial_reasons=partial_reasons,
        )

    for skill in skills:
        raw_skill_name = str(skill.get("skill_name") or skill.get("name") or "").strip()
        skill_name = _sanitize_skill_name(raw_skill_name)
        if not skill_name:
            partial_reasons.append("container_iac_review_skill_missing_name")
            continue
        scoped_findings, omitted_count = _scope_review_findings(
            current_findings,
            skill_name,
        )
        scoped_targets = _scope_review_targets(review_targets, skill_name)
        prompt = _build_review_prompt(
            findings=current_findings,
            targets=review_targets,
            project_context=project_context or {},
            skill_name=skill_name,
            scoped_findings=scoped_findings,
            omitted_count=omitted_count,
            scoped_targets=scoped_targets,
        )
        event_payload = _skill_review_event_payload(
            skill=skill,
            skill_name=skill_name,
            target_count=len(scoped_targets),
            included_finding_count=len(scoped_findings),
            omitted_finding_count=omitted_count,
            prompt=prompt,
        )
        _record_runtime_event(
            runtime_event_recorder,
            "container_iac_skill_review_selected",
            event_payload,
        )
        started_at = time.monotonic()
        _record_runtime_event(
            runtime_event_recorder,
            "container_iac_skill_review_started",
            {**event_payload, "status": "running"},
        )
        _record_runtime_event(
            runtime_event_recorder,
            "container_iac_skill_review_prompt_scoped",
            event_payload,
        )
        try:
            output = caller(prompt, skill_name)
        except subprocess.TimeoutExpired as exc:
            reason = f"ai_review_timeout:{skill_name}:{_safe_failure_reason(str(exc))}"
            partial_reasons.append(reason)
            skill_status[skill_name] = _fallback_status(reason)
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_skill_review_timeout",
                {
                    **event_payload,
                    "status": "timeout",
                    "failure_reason": _safe_failure_reason(reason),
                    "duration_ms": _duration_ms(started_at),
                },
            )
            continue
        except Exception as exc:
            reason = f"ai_review_call_failed:{skill_name}:{redact_text(str(exc))}"
            partial_reasons.append(reason)
            skill_status[skill_name] = _fallback_status(reason)
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_skill_review_failed",
                {
                    **event_payload,
                    "status": "failed",
                    "failure_reason": _safe_failure_reason(reason),
                    "duration_ms": _duration_ms(started_at),
                },
            )
            continue

        parsed = parse_container_iac_review_output(output)
        if not parsed.ok:
            repair_started_at = time.monotonic()
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_skill_review_repair_started",
                {
                    **event_payload,
                    "status": "running",
                    "validation_errors": _safe_error_list(parsed.errors),
                    "schema_errors": _safe_error_list(parsed.errors),
                },
            )
            parsed = _repair_review_output(
                output,
                parsed,
                skill_name,
                repair_caller=repair_caller,
            )
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_skill_review_repair_completed",
                {
                    **event_payload,
                    "status": "completed" if parsed.ok else "failed",
                    "validation_errors": _safe_error_list(parsed.errors),
                    "schema_errors": _safe_error_list(parsed.errors),
                    "duration_ms": _duration_ms(repair_started_at),
                },
            )
        if not parsed.ok:
            reason = f"ai_review_parse_failed:{skill_name}:{'; '.join(parsed.errors)}"
            partial_reasons.append(reason)
            skill_status[skill_name] = _fallback_status(reason)
            _record_runtime_event(
                runtime_event_recorder,
                "container_iac_skill_review_failed",
                {
                    **event_payload,
                    "status": "failed",
                    "failure_reason": _safe_failure_reason(reason),
                    "duration_ms": _duration_ms(started_at),
                },
            )
            continue

        current_findings, new_semantic = apply_container_iac_review(
            current_findings,
            parsed.data,
            skill_name,
        )
        semantic_findings.extend(new_semantic)
        summary = parsed.data.get("summary") or {}
        ai_review["recommended_block"] = bool(
            ai_review["recommended_block"] or summary.get("recommended_block") is True
        )
        ai_review["skills_reviewed"] += 1
        ai_review["reviewed_findings"] += len(parsed.data.get("findings") or [])
        ai_review["semantic_findings"] += len(new_semantic)
        ai_review["summaries"] = [
            *(ai_review.get("summaries") or []),
            {
                "summary": summary,
                "source": parsed.source,
                "skill_name": skill_name,
            },
        ]
        skill_status[skill_name] = {
            "status": "completed",
            "fallback": False,
            "reviewed_findings": len(parsed.data.get("findings") or []),
            "semantic_findings": len(new_semantic),
        }
        _record_runtime_event(
            runtime_event_recorder,
            "container_iac_skill_review_completed",
            {
                **event_payload,
                "status": "completed",
                "reviewed_findings": len(parsed.data.get("findings") or []),
                "semantic_findings": len(new_semantic),
                "annotated_finding_count": len(parsed.data.get("findings") or []),
                "semantic_finding_count": len(new_semantic),
                "suppressed_count": len(parsed.data.get("suppressed") or []),
                "recommended_block": summary.get("recommended_block") is True,
                "parse_source": parsed.source,
                "duration_ms": _duration_ms(started_at),
            },
        )

    return ContainerIacReviewResult(
        findings=current_findings,
        semantic_findings=semantic_findings,
        selected_skills=skills,
        skill_status=skill_status,
        ai_review=ai_review,
        partial_reasons=partial_reasons,
    )


def apply_container_iac_review(
    findings: list[dict],
    review: dict,
    skill_name: str,
) -> tuple[list[dict], list[dict]]:
    """Apply validated AI review annotations to deterministic tool findings."""
    annotated = copy.deepcopy(findings or [])
    by_hint = {_fingerprint_hint(finding): finding for finding in annotated}
    review_items = [
        *(review.get("findings") or []),
        *(review.get("suppressed") or []),
    ]
    for ai_finding in review_items:
        hint = str(
            ai_finding.get("match")
            or ai_finding.get("fingerprint_hint")
            or ai_finding.get("id")
            or ""
        ).strip()
        finding = by_hint.get(hint)
        if not finding:
            continue
        priority = ai_finding.get("priority")
        if priority in ALLOWED_PRIORITIES:
            finding["priority"] = priority
        raw = _raw_dict(finding.get("raw_json"))
        block_pr = bool(
            ai_finding.get("block_pr")
            if "block_pr" in ai_finding
            else priority in {"P0", "P1"}
        )
        raw["container_iac_ai"] = {
            "status": ai_finding.get("status"),
            "priority": priority,
            "reason": ai_finding.get("reason") or "",
            "recommendation": ai_finding.get("recommendation") or "",
            "skill_name": skill_name,
            "match": hint,
        }
        raw["block_pr"] = block_pr
        finding["block_pr"] = block_pr
        status = str(ai_finding.get("status") or "")
        if status in ALLOWED_STATUSES:
            raw["ai_verdict"] = status
            raw["ai_reason"] = ai_finding.get("reason") or ""
            raw["ai_source"] = SOURCE_CIAC_AI_SEMANTIC
            raw["suppressed_by_ai"] = status == "suppressed"
        finding["raw_json"] = json.dumps(raw, sort_keys=True)

    semantic = [
        _normalize_semantic_finding(item, skill_name)
        for item in review.get("semantic_findings") or []
        if isinstance(item, dict)
    ]
    return annotated, semantic


def _call_claude_container_iac(prompt: str, skill_name: str) -> str:
    safe_skill_name = _sanitize_skill_name(skill_name)
    max_turns = str(int(get_setting("container_iac_ai_max_turns", "20")))
    timeout = int(get_setting("container_iac_ai_timeout", "900"))
    cmd = [
        "claude",
        "--print",
        "--allowedTools",
        "Skill",
        "--max-turns",
        max_turns,
        *get_claude_model_args(),
    ]
    result = subprocess.run(
        cmd,
        input=f"/{safe_skill_name}\n\n{prompt}",
        capture_output=True,
        text=True,
        timeout=timeout,
        env=get_claude_env(),
        check=False,
    )
    if result.returncode != 0:
        error = redact_text((result.stderr or result.stdout or "").strip())
        raise RuntimeError(error or f"claude exited with {result.returncode}")
    return result.stdout or ""


def _candidate_json_objects(text: str):
    value = (text or "").strip()
    if value:
        yield "direct", value
    for match in re.finditer(
        r"```(?:json|JSON)\s*(?P<body>.*?)```",
        text or "",
        flags=re.DOTALL,
    ):
        body = match.group("body").strip()
        if body:
            yield "fenced_json", body
    start = (text or "").find("{")
    end = (text or "").rfind("}")
    if 0 <= start < end:
        yield "prose_json", (text or "")[start : end + 1].strip()


def _validate_review(value: Any) -> tuple[dict, list[str]]:
    if not isinstance(value, dict):
        return {}, ["review root must be a JSON object"]

    review = copy.deepcopy(value)
    errors: list[str] = []
    missing_keys = sorted(REQUIRED_ROOT_KEYS - set(review))
    for key in missing_keys:
        errors.append(f"{key} is required")
    for key in ("findings", "semantic_findings", "suppressed"):
        if key not in review:
            review[key] = []
        if not isinstance(review[key], list):
            errors.append(f"{key} must be a list")
            review[key] = []
    if "summary" not in review:
        review["summary"] = {}
    if not isinstance(review["summary"], dict):
        errors.append("summary must be an object")
        review["summary"] = {}
    elif "recommended_block" not in review["summary"]:
        errors.append("summary.recommended_block is required")
    elif not isinstance(review["summary"]["recommended_block"], bool):
        errors.append("summary.recommended_block must be a boolean")

    for key in ("findings", "suppressed"):
        for index, item in enumerate(review[key]):
            if not isinstance(item, dict):
                errors.append(f"{key}[{index}] must be an object")
                continue
            if not str(item.get("fingerprint_hint") or "").strip():
                errors.append(f"{key}[{index}].fingerprint_hint is required")
            _coerce_status(item, f"{key}[{index}]", errors)
            _coerce_priority(item, f"{key}[{index}]", errors)
    for index, item in enumerate(review["semantic_findings"]):
        if not isinstance(item, dict):
            errors.append(f"semantic_findings[{index}] must be an object")
            continue
        for field_name in ("title", "description", "file_path"):
            if not str(item.get(field_name) or "").strip():
                errors.append(f"semantic_findings[{index}].{field_name} is required")
        evidence = _clean_semantic_evidence(item.get("evidence"))
        resource = str(item.get("resource") or "").strip()
        file_path = str(item.get("file_path") or "").strip()
        if not evidence:
            if not resource:
                errors.append(
                    f"semantic_findings[{index}].evidence_or_resource is required"
                )
            elif not _is_concrete_semantic_resource(resource, file_path):
                errors.append(
                    f"semantic_findings[{index}]."
                    "evidence_or_concrete_resource is required"
                )
        _coerce_priority(item, f"semantic_findings[{index}]", errors)
    return review, errors


def _repair_review_output(
    malformed_output: str,
    parsed_failure: ParsedReview,
    skill_name: str,
    *,
    repair_caller: Callable[[str, str], str] | None = None,
) -> ParsedReview:
    if repair_caller is None:
        repair_caller = _call_claude_container_iac
    error_text = _bounded_text(
        json.dumps(parsed_failure.errors, ensure_ascii=False),
        REPAIR_ERRORS_LIMIT,
    )
    malformed_text = _bounded_text(
        _redact_prompt_text(malformed_output or ""),
        REPAIR_OUTPUT_LIMIT,
    )
    prompt = "\n".join(
        [
            "Repair this malformed Container/IaC review output into strict JSON.",
            "Return only a JSON object with keys: findings, semantic_findings, "
            "suppressed, summary.",
            "Allowed finding statuses: confirmed, suppressed, needs_review.",
            "Allowed priorities: P0, P1, P2, P3, P4.",
            f"Validation errors: {error_text}",
            "Malformed output:",
            malformed_text,
        ]
    )
    try:
        repaired = repair_caller(prompt, skill_name)
    except Exception as exc:
        return ParsedReview(
            ok=False,
            data={},
            errors=[*parsed_failure.errors, f"repair_failed: {redact_text(str(exc))}"],
            source=parsed_failure.source,
        )
    reparsed = parse_container_iac_review_output(repaired)
    if reparsed.ok:
        return reparsed
    return ParsedReview(
        ok=False,
        data=reparsed.data,
        errors=[*parsed_failure.errors, *reparsed.errors],
        source=reparsed.source,
    )


def _build_review_prompt(
    *,
    findings: list[dict],
    targets: list[dict],
    project_context: dict,
    skill_name: str,
    scoped_findings: list[dict] | None = None,
    omitted_count: int | None = None,
    scoped_targets: list[dict] | None = None,
) -> str:
    safe_skill_name = _sanitize_skill_name(skill_name)
    if scoped_findings is None or omitted_count is None:
        scoped_findings, omitted_count = _scope_review_findings(
            findings or [],
            safe_skill_name,
        )
    if scoped_targets is None:
        scoped_targets = _scope_review_targets(targets or [], safe_skill_name)
    safe_findings = _redact_prompt_text(
        json.dumps(scoped_findings, sort_keys=True, default=str)
    )
    safe_targets = json.dumps(
        _redact_prompt_value(scoped_targets),
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    )
    safe_context = _redact_prompt_text(
        json.dumps(project_context or {}, sort_keys=True, default=str)
    )
    schema = {
        "findings": [
            {
                "match": "source|rule_id|file_path|resource",
                "fingerprint_hint": "source|rule_id|file_path|resource",
                "status": "confirmed|suppressed|needs_review",
                "priority": "P0|P1|P2|P3|P4",
                "reason": "short rationale",
                "recommendation": "fix guidance",
                "block_pr": True,
            }
        ],
        "semantic_findings": [
            {
                "title": "independent semantic risk title",
                "description": "why the source configuration is risky",
                "file_path": "relative/path",
                "line_number": 1,
                "resource": "specific resource or instruction",
                "priority": "P0|P1|P2|P3|P4",
                "category": "network|identity|secrets|runtime|supply_chain|policy",
                "evidence": ["short source excerpt or concrete fact"],
                "recommendation": "fix guidance",
            }
        ],
        "suppressed": [],
        "summary": {"recommended_block": False},
    }
    return "\n".join(
        [
            f"Run Container/IaC review skill: {safe_skill_name}",
            "Return strict JSON only. Do not include markdown fences or prose.",
            "Use fingerprint_hint values formed as source|rule_id|file_path|resource.",
            "This review has two independent lanes:",
            "1. Tool finding review: annotate existing Tool findings in findings or "
            "suppressed. Do not invent tool fingerprint_hints.",
            "2. Independent semantic audit: inspect Target source excerpts using the "
            "named skill. Add separate semantic_findings for source-level risks, "
            "unsafe patterns, policy violations, missing controls, risky interactions, "
            "or project-specific concerns that are not merely a verbatim duplicate of "
            "one tool finding. These become source=ciac_ai_semantic findings.",
            "Do not leave semantic_findings empty when target source excerpts contain "
            "a concrete risk that a skilled Container/IaC reviewer would report even "
            "without tool output.",
            "Required schema:",
            json.dumps(schema, sort_keys=True),
            "Project context:",
            safe_context,
            "Prompt scope:",
            json.dumps(
                {
                    "input_findings_count": len(findings or []),
                    "included_findings_count": len(scoped_findings),
                    "omitted_findings_count": omitted_count,
                },
                sort_keys=True,
            ),
            "Tool findings for denoise/correlation:",
            safe_findings,
            "Target source excerpts for independent semantic audit:",
            safe_targets,
        ]
    )


def _fallback_status(failure_reason: str) -> dict:
    return {
        "status": "fallback",
        "fallback": True,
        "failure_reason": failure_reason,
    }


def _record_runtime_event(runtime_event_recorder, event_name: str, payload: dict) -> None:
    if runtime_event_recorder is None:
        return
    try:
        runtime_event_recorder(event_name, _json_safe_event_payload(payload))
    except Exception:
        return


def _skill_review_event_payload(
    *,
    skill: dict,
    skill_name: str,
    target_count: int,
    included_finding_count: int,
    omitted_finding_count: int,
    prompt: str,
) -> dict:
    payload = {
        "skill_name": skill_name,
        "domains": _skill_domains(skill, skill_name),
        "selection_reason": str(
            skill.get("selection_reason") or skill.get("reason") or ""
        ),
        "selection_source": str(
            skill.get("selection_source")
            or skill.get("source")
            or skill.get("origin")
            or "policy"
        ),
        "target_count": int(target_count),
        "included_finding_count": int(included_finding_count),
        "omitted_finding_count": int(omitted_finding_count),
        "prompt_bytes": len((prompt or "").encode("utf-8")),
    }
    skill_id = skill.get("skill_id", skill.get("id"))
    if skill_id not in (None, ""):
        payload["skill_id"] = skill_id
    return payload


def _skill_domains(skill: dict, skill_name: str) -> list[str]:
    raw_domains = (
        skill.get("domains")
        or skill.get("container_iac_domains")
        or skill.get("domain")
        or []
    )
    if isinstance(raw_domains, str):
        stripped = raw_domains.strip()
        if stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
            except (TypeError, ValueError):
                parsed = []
            raw_domains = parsed if isinstance(parsed, list) else []
        elif stripped:
            raw_domains = [item.strip() for item in stripped.split(",")]
        else:
            raw_domains = []
    domains = [
        str(domain).strip().lower()
        for domain in raw_domains
        if str(domain or "").strip()
    ]
    return domains or sorted(_domains_for_skill(skill_name))


def _json_safe_event_payload(payload: dict) -> dict:
    redacted = _redact_prompt_value(payload or {})
    bounded = _bound_event_payload_value(redacted)
    return json.loads(json.dumps(bounded, sort_keys=True, default=str))


def _safe_error_list(errors: list[str]) -> list[str]:
    return [_safe_failure_reason(error) for error in (errors or [])[:EVENT_LIST_LIMIT]]


def _safe_failure_reason(value: str) -> str:
    return redact_text(str(value or ""))[:500]


def _bound_event_payload_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key)[:EVENT_STRING_LIMIT]: _bound_event_payload_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _bound_event_payload_value(item)
            for item in value[:EVENT_LIST_LIMIT]
        ]
    if isinstance(value, tuple):
        return [
            _bound_event_payload_value(item)
            for item in value[:EVENT_LIST_LIMIT]
        ]
    if isinstance(value, str):
        return value[:EVENT_STRING_LIMIT]
    return value


def _duration_ms(started_at: float) -> int:
    return max(0, int((time.monotonic() - started_at) * 1000))


def _fingerprint_hint(finding: dict) -> str:
    raw = _raw_dict(finding.get("raw_json"))
    source = finding.get("source") or raw.get("source") or ""
    rule_id = (
        raw.get("rule_id")
        or raw.get("RuleID")
        or raw.get("ruleId")
        or finding.get("rule_id")
        or finding.get("cwe_id")
        or ""
    )
    cause_metadata = raw.get("CauseMetadata")
    cause_resource = (
        cause_metadata.get("Resource") if isinstance(cause_metadata, dict) else ""
    )
    resource = (
        finding.get("resource")
        or raw.get("resource")
        or raw.get("Resource")
        or cause_resource
        or ""
    )
    return "|".join(
        [
            str(source or ""),
            str(rule_id or ""),
            str(finding.get("file_path") or raw.get("file_path") or ""),
            str(resource or ""),
        ]
    )


def _scope_review_findings(
    findings: list[dict],
    skill_name: str,
) -> tuple[list[dict], int]:
    domains = _domains_for_skill(skill_name)
    scoped = [
        finding for finding in findings if _finding_matches_domains(finding, domains)
    ]
    if not scoped:
        scoped = list(findings or [])
    scoped = sorted(scoped, key=_finding_priority_sort_key)
    limit = max(1, int(get_setting("container_iac_ai_prompt_findings_limit", "25")))
    return scoped[:limit], max(0, len(scoped) - limit)


def _scope_review_targets(targets: list[dict], skill_name: str) -> list[dict]:
    domains = _domains_for_skill(skill_name)
    scoped = [
        target for target in targets if str(target.get("kind") or "").lower() in domains
    ]
    return scoped or list(targets or [])


def _domains_for_skill(skill_name: str) -> set[str]:
    name = (skill_name or "").lower()
    if "docker" in name:
        return {"dockerfile", "compose", "dockerignore"}
    if "kubernetes" in name:
        return {"kubernetes", "helm", "kustomize"}
    if "terraform" in name:
        return {"terraform", "cloudformation"}
    return {
        "dockerfile",
        "compose",
        "dockerignore",
        "kubernetes",
        "helm",
        "kustomize",
        "terraform",
        "cloudformation",
        "cicd",
    }


def _finding_matches_domains(finding: dict, domains: set[str]) -> bool:
    path = str(finding.get("file_path") or "").lower()
    raw = _raw_dict(finding.get("raw_json"))
    kind = str(
        finding.get("kind")
        or finding.get("domain")
        or raw.get("kind")
        or raw.get("domain")
        or ""
    ).lower()
    if kind in domains:
        return True
    if {"dockerfile", "compose", "dockerignore"} & domains:
        if path.endswith("dockerfile") or "dockerfile" in path:
            return True
        if path.endswith(
            (".dockerignore", "docker-compose.yml", "docker-compose.yaml")
        ):
            return True
    if {"kubernetes", "helm", "kustomize"} & domains:
        if any(
            token in path
            for token in ("/k8s/", "/kubernetes/", "/deploy/", "/helm/", "/manifests/")
        ):
            return True
    if {"terraform", "cloudformation"} & domains:
        if path.endswith(".tf") or "cloudformation" in path:
            return True
    return False


def _finding_priority_sort_key(finding: dict) -> tuple[int, str]:
    severity_rank = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "INFO": 4,
    }
    severity = str(finding.get("severity") or "").upper()
    return (
        severity_rank.get(severity, 5),
        str(finding.get("title") or finding.get("rule_id") or ""),
    )


def _raw_dict(value: Any) -> dict:
    if isinstance(value, dict):
        return copy.deepcopy(value)
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, json.JSONDecodeError):
            return {}
        if isinstance(parsed, dict):
            return copy.deepcopy(parsed)
    return {}


def _normalize_semantic_finding(item: dict, skill_name: str) -> dict:
    priority = _normalize_priority(str(item.get("priority") or "P2"))
    if priority not in ALLOWED_PRIORITIES:
        priority = "P2"
    title = str(item.get("title") or "Container/IaC semantic finding")
    file_path = str(item.get("file_path") or "")
    domain = str(item.get("domain") or _domain_from_skill(skill_name))
    category = str(item.get("category") or item.get("rule_id") or title)
    evidence = _clean_semantic_evidence(item.get("evidence"))
    resource = str(item.get("resource") or item.get("fingerprint_hint") or file_path)
    fingerprint_hint = _semantic_fingerprint_hint(
        skill_name=skill_name,
        domain=domain,
        category=category,
        title=title,
        file_path=file_path,
        resource=resource,
    )
    rule_id = str(
        item.get("rule_id")
        or _semantic_rule_id(
            skill_name=skill_name,
            domain=domain,
            category=category,
            title=title,
            file_path=file_path,
            resource=resource,
        )
    )
    raw = _raw_dict(item.get("raw_json"))
    raw.update(
        {
            "skill_name": skill_name,
            "domain": domain,
            "category": category,
            "rule_id": rule_id,
            "resource": resource,
            "fingerprint_hint": fingerprint_hint,
            "source": SOURCE_CIAC_AI_SEMANTIC,
            "container_iac_ai": True,
            "semantic_evidence": evidence,
        }
    )
    return {
        "source": SOURCE_CIAC_AI_SEMANTIC,
        "title": title,
        "description": str(item.get("description") or ""),
        "recommendation": str(item.get("recommendation") or ""),
        "file_path": file_path,
        "resource": resource,
        "line_number": _line_number(item.get("line_number")),
        "priority": priority,
        "severity": _severity_from_priority(priority),
        "raw_json": json.dumps(raw, sort_keys=True),
    }


def _clean_semantic_evidence(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    evidence: list[str] = []
    for item in value:
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if cleaned:
            evidence.append(cleaned)
    return evidence


def _is_concrete_semantic_resource(resource: str, file_path: str) -> bool:
    value = str(resource or "").strip()
    if not value:
        return False
    normalized_value = _normalize_semantic_resource_token(value)
    normalized_file = _normalize_semantic_resource_token(file_path)
    if normalized_value == normalized_file:
        return False
    if _looks_like_semantic_file_resource(normalized_value):
        return False
    if normalized_value in {
        "generic",
        "resource",
        "unknown",
        "none",
        "n/a",
        "na",
        "configuration",
        "config",
        "file",
        "this-file",
        "this_file",
    }:
        return False
    if re.match(r"^[A-Za-z][A-Za-z0-9_.-]*\/[A-Za-z0-9_.:-]+$", value):
        return True
    terraform_address_re = (
        r"^(?:module\.[A-Za-z0-9_-]+\.)*"
        r"[A-Za-z0-9]+_[A-Za-z0-9_]+\.[A-Za-z0-9_-]+$"
    )
    if re.match(terraform_address_re, value):
        return True
    if value.startswith("arn:"):
        return True
    return False


def _normalize_semantic_resource_token(value: str) -> str:
    token = str(value or "").strip().replace("\\", "/").strip("/").lower()
    token = re.sub(r":\d+(?::\d+)?$", "", token)
    return token


def _looks_like_semantic_file_resource(value: str) -> bool:
    token = str(value or "").strip().lower()
    return token.endswith(
        (
            ".tf",
            ".tfvars",
            ".hcl",
            ".yaml",
            ".yml",
            ".json",
            ".toml",
            ".dockerfile",
            "/dockerfile",
        )
    )


def _semantic_rule_id(
    *,
    skill_name: str,
    domain: str,
    category: str,
    title: str,
    file_path: str,
    resource: str,
) -> str:
    base = "|".join([skill_name, domain, category, title, file_path, resource])
    digest = hashlib.sha256(base.encode("utf-8")).hexdigest()[:12]
    return f"CIAC-AI-{digest}"


def _semantic_fingerprint_hint(
    *,
    skill_name: str,
    domain: str,
    category: str,
    title: str,
    file_path: str,
    resource: str,
) -> str:
    base = "|".join([skill_name, domain, category, title, file_path, resource])
    digest = hashlib.sha256(base.encode("utf-8")).hexdigest()[:12]
    return "|".join(
        [
            SOURCE_CIAC_AI_SEMANTIC,
            skill_name,
            domain,
            category,
            file_path,
            resource,
            digest,
        ]
    )


def _redact_prompt_text(value: str) -> str:
    redacted = redact_text(value or "")
    redacted = re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
        redacted,
        flags=re.DOTALL,
    )
    redacted = re.sub(
        r"\bghp_[A-Za-z0-9_]{20,}\b",
        "[REDACTED_GITHUB_TOKEN]",
        redacted,
    )
    redacted = re.sub(
        r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
        "[REDACTED_GITHUB_TOKEN]",
        redacted,
    )
    redacted = re.sub(
        r'(?i)(aws_secret_access_key\s*=\s*")[^"]*(")',
        r"\1[REDACTED_AWS_SECRET_ACCESS_KEY]\2",
        redacted,
    )
    redacted = re.sub(
        r"(?i)(aws_secret_access_key\s*=\s*')[^']*(')",
        r"\1[REDACTED_AWS_SECRET_ACCESS_KEY]\2",
        redacted,
    )
    redacted = re.sub(
        r"(?i)(aws_secret_access_key\s*=\s*)[^\s\"',;]+",
        r"\1[REDACTED_AWS_SECRET_ACCESS_KEY]",
        redacted,
    )
    redacted = re.sub(
        r"\bAKIA[0-9A-Z]{16}\b",
        "[REDACTED_AWS_ACCESS_KEY]",
        redacted,
    )
    redacted = re.sub(
        r"\bASIA[0-9A-Z]{16}\b",
        "[REDACTED_AWS_ACCESS_KEY]",
        redacted,
    )
    redacted = re.sub(
        r"(?i)(secret[_-]?access[_-]?key\s*[=:]\s*)[^\s\"',;]+",
        r"\1[REDACTED_SECRET_ACCESS_KEY]",
        redacted,
    )
    return redacted


def _redact_prompt_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _redact_prompt_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_prompt_value(item) for item in value]
    if isinstance(value, str):
        return _redact_prompt_text(value)
    return value


def _bounded_text(value: str, limit: int) -> str:
    text = value or ""
    if len(text) <= limit:
        return text
    return f"{text[:limit]}...[TRUNCATED {len(text) - limit} chars]"


def _sanitize_skill_name(value: str) -> str:
    name = str(value or "").strip()
    if not name:
        return ""
    return SAFE_SKILL_NAME_RE.sub("_", name)


def _coerce_status(item: dict, location: str, errors: list[str]) -> None:
    status = str(item.get("status") or "").strip()
    normalized = STATUS_ALIASES.get(status.lower(), status)
    if normalized not in ALLOWED_STATUSES:
        errors.append(f"{location}.status must be one of {sorted(ALLOWED_STATUSES)}")
        return
    item["status"] = normalized


def _coerce_priority(item: dict, location: str, errors: list[str]) -> None:
    if "priority" not in item:
        item["priority"] = "P2"
        return
    priority = _normalize_priority(str(item.get("priority") or ""))
    if priority not in ALLOWED_PRIORITIES:
        errors.append(
            f"{location}.priority must be one of {sorted(ALLOWED_PRIORITIES)}"
        )
        return
    item["priority"] = priority


def _normalize_priority(value: str) -> str:
    stripped = value.strip()
    return PRIORITY_ALIASES.get(stripped.lower(), stripped.upper())


def _severity_from_priority(priority: str) -> str:
    if priority in {"P0", "P1"}:
        return "HIGH"
    if priority == "P2":
        return "MEDIUM"
    if priority == "P3":
        return "LOW"
    return "INFO"


def _line_number(value: Any) -> int | None:
    if value in (None, ""):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _domain_from_skill(skill_name: str) -> str:
    for domain in ("docker", "kubernetes", "terraform", "cicd"):
        if domain in skill_name:
            return domain
    return "container_iac"
