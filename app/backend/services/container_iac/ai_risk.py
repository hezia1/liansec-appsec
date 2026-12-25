from __future__ import annotations

import json
from typing import Any


_HIGH_IMPACT_TERMS = (
    "privileged",
    "hostnetwork",
    "hostpid",
    "runasuser",
    "root user",
    "runasuser: 0",
    "run_as_user: 0",
    "cap_sys_admin",
    "sys_admin",
)


def annotate_container_iac_findings(
    findings: list[dict],
    *,
    enable_ai: bool = False,
    context: dict | None = None,
) -> list[dict]:
    """Annotate Container/IaC findings with deterministic risk metadata."""
    _ = context
    annotated = []
    risk_source = "ai_unavailable_fallback" if enable_ai else "deterministic_fallback"
    for finding in findings:
        item = dict(finding)
        fallback_priority, impact = _fallback_priority(item)
        priority = str(item.get("priority") or fallback_priority).upper()
        item["priority"] = priority

        raw = _raw_json_dict(item.get("raw_json"))
        raw.update(
            {
                "ai_priority": priority,
                "deployment_impact": impact,
                "ai_risk_source": risk_source,
                "block_pr": priority in {"P0", "P1"},
            }
        )
        item["raw_json"] = json.dumps(raw, sort_keys=True)
        annotated.append(item)
    return annotated


def _fallback_priority(finding: dict) -> tuple[str, str]:
    searchable = _searchable_text(finding)
    if any(term in searchable for term in _HIGH_IMPACT_TERMS):
        return "P1", "high"

    severity = str(finding.get("severity") or "").upper()
    if severity in {"CRITICAL", "HIGH"}:
        return "P2", "medium"
    if severity == "MEDIUM":
        return "P2", "watch"
    return "P3", "watch"


def _searchable_text(finding: dict) -> str:
    values: list[str] = []
    for key in ("title", "description", "recommendation", "severity", "source"):
        value = finding.get(key)
        if value is not None:
            values.append(str(value))
    raw = _raw_json_dict(finding.get("raw_json"))
    if raw:
        values.append(json.dumps(raw, sort_keys=True))
    return " ".join(values).lower()


def _raw_json_dict(value: Any) -> dict:
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, json.JSONDecodeError):
            return {}
        if isinstance(parsed, dict):
            return dict(parsed)
    return {}
