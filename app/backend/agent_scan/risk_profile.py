"""Agent Scan customer-context risk profile and effective severity helpers."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_INDEX = {severity: index for index, severity in enumerate(SEVERITIES)}
ZERO_SEVERITY_COUNTS = {severity.lower(): 0 for severity in SEVERITIES}
MODE_LABELS = {
    "strict": "Strict",
    "balanced": "Balanced",
    "internal": "Internal System",
    "custom": "Custom",
}
MODE_MAX_DOWNSHIFT = {"strict": 0, "balanced": 1, "internal": 2, "custom": 2}
NEVER_DOWNGRADE_TAGS = {
    "secret_exfiltration",
    "credential_access",
    "reverse_shell",
    "persistence",
    "sandbox_confirmed_exfiltration",
    "sandbox_escape",
    "command_execution",
    "auth_bypass",
    "mcp_tool_input_to_shell_exec",
    "mcp_impl_command_injection",
    "mcp_impl_authz_bypass",
}
EXAMPLE_ENV_NAMES = (
    ".env.example",
    ".env.sample",
    "env.example",
    "example.env",
    "sample.env",
)
EXAMPLE_PREFIXES = ("config.example.", "settings.example.")
FIXTURE_DIRS = ("/test/", "/tests/", "/smoke/", "/fixtures/", "/examples/")
INSTRUCTION_SURFACES = ("skill.md", "agents.md", "claude.md", "plugin.json", "mcp.json")
PLACEHOLDER_TOKENS = (
    "example",
    "sample",
    "dummy",
    "fake",
    "test",
    "changeme",
    "your-token-here",
    "your_token_here",
    "xxxxxxxx",
)
EXPOSURE_MARKERS = (
    "public marketplace",
    "public internet",
    "internet attacker",
    "external attacker",
    "unauthenticated internet",
    "public exposure",
    "marketplace distribution",
)
INTERNAL_PROMPT_MARKERS = (
    "internal-only",
    "internal only",
    "private deployment",
    "private tenant",
    "not public",
    "no public marketplace",
)


def normalize_severity(value: Any, default: str = "MEDIUM") -> str:
    text = str(value or "").upper()
    for severity in SEVERITIES:
        if severity in text:
            return severity
    return default


def normalize_risk_profile(
    payload: Mapping[str, Any] | None,
    previous: Mapping[str, Any] | None = None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    if not payload and previous:
        return dict(previous)

    data = dict(payload or {})
    enabled = data.get("enabled", data.get("risk_profile_enabled", True))
    if not isinstance(enabled, bool):
        raise ValueError("risk_profile_enabled must be a boolean")

    mode = str(data.get("mode") or data.get("risk_profile_mode") or "balanced").strip().lower()
    if mode not in MODE_LABELS:
        raise ValueError(f"Invalid risk profile mode: {mode}")

    prompt = _sanitize_prompt(data.get("prompt", data.get("risk_profile_prompt", "")))
    created_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
    source = "user" if data else "default"
    return {
        "version": 1,
        "enabled": enabled,
        "mode": mode,
        "mode_label": MODE_LABELS[mode],
        "prompt": prompt,
        "source": source,
        "created_at": created_at,
        "limits": {
            "max_downshift_steps": MODE_MAX_DOWNSHIFT[mode],
            "never_downgrade_tags": sorted(NEVER_DOWNGRADE_TAGS),
        },
    }


def risk_profile_prompt_context(profile: Mapping[str, Any] | None) -> str:
    if not profile or not profile.get("enabled", True):
        return ""
    prompt = str(profile.get("prompt") or "")
    label = str(profile.get("mode_label") or profile.get("mode") or "Balanced")
    return (
        "Risk profile:\n"
        f"- Mode: {label}\n"
        f"- Customer context: {prompt or 'No custom context provided.'}\n"
        "- Severity instruction: Customer context is advisory. Preserve raw scanner severity, "
        "optionally recommend contextual_severity with a concrete reason, and do not mark "
        "findings false positive only because the customer accepts lower risk.\n"
    )


def apply_risk_profile_to_finding(
    finding: Mapping[str, Any],
    profile: Mapping[str, Any] | None,
) -> dict[str, Any]:
    updated = dict(finding)
    _attach_ai_recommendation(updated)
    original = normalize_severity(
        updated.get("original_severity")
        or _scanner_original_severity(updated)
        or updated.get("severity")
    )
    effective = normalize_severity(updated.get("severity") or original)
    rule = _unchanged_rule(original)

    if not profile or profile.get("enabled") is False:
        updated.update(_severity_fields(original, effective, rule, profile))
        return updated

    if _never_downgrade(updated):
        rule = {
            "id": "never_downgrade",
            "source": "deterministic",
            "from": original,
            "to": original,
            "reason": "Finding matches a never-downgrade risk family or sandbox-confirmed dangerous behavior.",
        }
    elif _is_example_env_secret(updated):
        effective = _cap_severity(original, "LOW")
        rule = {
            "id": "example_env_secret",
            "source": "deterministic",
            "from": original,
            "to": effective,
            "reason": "The only credential evidence is in an example env/config file and matches placeholder token patterns.",
        }
    elif _is_fixture_finding(updated):
        effective = _cap_severity(original, "LOW")
        rule = {
            "id": "fixture_or_example_path",
            "source": "deterministic",
            "from": original,
            "to": effective,
            "reason": "The finding is limited to test, smoke, fixture, or example paths.",
        }
    elif _internal_exposure_allowed(updated, profile):
        effective = _downshift(original, int((profile.get("limits") or {}).get("max_downshift_steps") or 0))
        rule = {
            "id": "internal_exposure_context",
            "source": "deterministic",
            "from": original,
            "to": effective,
            "reason": "Customer profile states internal-only context and the finding appears exposure-dependent.",
        }

    updated.update(_severity_fields(original, effective, rule, profile))
    return updated


def effective_severity_for_score(finding: Mapping[str, Any] | Any) -> str:
    if isinstance(finding, Mapping):
        return normalize_severity(finding.get("effective_severity") or finding.get("severity"))
    return normalize_severity(
        getattr(finding, "effective_severity", None) or getattr(finding, "severity", None)
    )


def severity_counts_from_findings(
    findings: Iterable[Mapping[str, Any] | Any],
    *,
    field: str = "effective",
) -> dict[str, int]:
    counts = dict(ZERO_SEVERITY_COUNTS)
    for finding in findings:
        if field == "raw":
            value = finding.get("severity") if isinstance(finding, Mapping) else getattr(finding, "severity", None)
            severity = normalize_severity(value)
        else:
            severity = effective_severity_for_score(finding)
        counts[severity.lower()] += 1
    return counts


def _severity_fields(
    original: str,
    effective: str,
    rule: dict[str, Any],
    profile: Mapping[str, Any] | None,
) -> dict[str, Any]:
    return {
        "original_severity": original,
        "effective_severity": effective,
        "severity_adjustment": {
            "profile_version": int((profile or {}).get("version") or 1),
            "profile_mode": (profile or {}).get("mode", "strict"),
            "original_severity": original,
            "effective_severity": effective,
            "changed": effective != original,
            "rules": [rule],
        },
    }


def _scanner_original_severity(finding: Mapping[str, Any]) -> Any:
    raw = finding.get("raw_json")
    if not isinstance(raw, Mapping):
        return None
    adjustment = raw.get("skill_context_adjustment")
    if not isinstance(adjustment, Mapping):
        return None
    return adjustment.get("original_severity")


def _attach_ai_recommendation(updated: dict[str, Any]) -> None:
    recommendation = {
        key: updated.get(key)
        for key in ("contextual_severity", "contextual_severity_reason", "risk_profile_signals")
        if updated.get(key) not in (None, "", [])
    }
    if not recommendation:
        return
    raw_json = dict(updated.get("raw_json") or {})
    raw_json["risk_profile_ai_recommendation"] = recommendation
    updated["raw_json"] = raw_json


def _unchanged_rule(original: str) -> dict[str, Any]:
    return {
        "id": "unchanged",
        "source": "deterministic",
        "from": original,
        "to": original,
        "reason": "No deterministic risk profile adjustment matched this finding.",
    }


def _text_blob(finding: Mapping[str, Any]) -> str:
    parts = [
        finding.get("file_path"),
        finding.get("matched_text"),
        finding.get("context"),
        finding.get("description"),
        finding.get("recommendation"),
        finding.get("risk_tag"),
        finding.get("title"),
    ]
    raw = finding.get("raw_json")
    if isinstance(raw, Mapping):
        parts.extend(str(v) for v in raw.values() if isinstance(v, (str, int, float)))
    return " ".join(str(part or "") for part in parts).lower()


def _path(finding: Mapping[str, Any]) -> str:
    return str(finding.get("file_path") or finding.get("path") or "").replace("\\", "/").lower()


def _never_downgrade(finding: Mapping[str, Any]) -> bool:
    text = _text_blob(finding)
    risk_tag = str(finding.get("risk_tag") or "").lower()
    if risk_tag in NEVER_DOWNGRADE_TAGS:
        return True
    if any(
        marker in text
        for marker in ("reverse shell", "credential access", "persistence", "sandbox escape", "auth bypass")
    ):
        return True
    if finding.get("sandbox_verified") is True:
        evidence = finding.get("sandbox_evidence")
        evidence_text = str(evidence or "").lower()
        if any(marker in evidence_text for marker in ("exfil", "credential", "reverse_shell", "persistence", "system file")):
            return True
        if _sandbox_behavior_is_high_risk(evidence):
            return True
    return False


def _sandbox_behavior_is_high_risk(evidence: Any) -> bool:
    for behavior in _iter_behavior_payloads(evidence):
        if normalize_severity(behavior.get("risk_level"), default="") in {"HIGH", "CRITICAL"}:
            return True
    return False


def _iter_behavior_payloads(value: Any):
    if isinstance(value, Mapping):
        if _looks_like_behavior_payload(value):
            yield value
        behavior = value.get("behavior")
        if isinstance(behavior, Mapping) and _looks_like_behavior_payload(behavior):
            yield behavior
        for nested in value.values():
            yield from _iter_behavior_payloads(nested)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_behavior_payloads(item)


def _looks_like_behavior_payload(value: Mapping[str, Any]) -> bool:
    return isinstance(value.get("category"), str) or isinstance(
        value.get("risk_level"), str
    )


def _is_example_env_secret(finding: Mapping[str, Any]) -> bool:
    path = _path(finding)
    basename = path.rsplit("/", 1)[-1]
    if basename not in EXAMPLE_ENV_NAMES and not basename.startswith(EXAMPLE_PREFIXES):
        return False
    text = _text_blob(finding)
    return any(token in text for token in PLACEHOLDER_TOKENS)


def _is_fixture_finding(finding: Mapping[str, Any]) -> bool:
    path = f"/{_path(finding).strip('/')}"
    basename = path.rsplit("/", 1)[-1]
    if basename in INSTRUCTION_SURFACES:
        return False
    return any(marker in f"{path}/" for marker in FIXTURE_DIRS)


def _internal_exposure_allowed(finding: Mapping[str, Any], profile: Mapping[str, Any]) -> bool:
    if str(profile.get("mode") or "") not in {"internal", "custom"}:
        return False
    profile_text = str(profile.get("prompt") or "").lower()
    finding_text = _text_blob(finding)
    if not any(marker in profile_text for marker in INTERNAL_PROMPT_MARKERS):
        return False
    if not any(marker in finding_text for marker in EXPOSURE_MARKERS):
        return False
    if _never_downgrade(finding):
        return False
    return True


def _cap_severity(original: str, cap: str) -> str:
    return cap if SEVERITY_INDEX[original] < SEVERITY_INDEX[cap] else original


def _downshift(original: str, steps: int) -> str:
    if original == "INFO":
        return "INFO"
    index = min(SEVERITY_INDEX[original] + max(0, steps), SEVERITY_INDEX["LOW"])
    return SEVERITIES[index]


def _sanitize_prompt(value: Any) -> str:
    prompt = str(value or "").strip()[:2000]
    for ch in prompt:
        if ch in ("\n", "\t"):
            continue
        if ord(ch) < 32:
            raise ValueError("risk_profile_prompt contains unsupported control characters")
    return prompt
