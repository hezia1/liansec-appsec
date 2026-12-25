from __future__ import annotations

import re
from typing import Any

from backend.core.config import get_setting
from backend.services.bounty_ai import run_bounty_ai_json


class BountyRuleValidationError(ValueError):
    pass


SEVERITY_ORDER = ["Extreme", "Critical", "High", "Medium", "Low"]
_SEVERITY_LOOKUP = {name.lower(): name for name in SEVERITY_ORDER}

DEFAULT_REPLY_TEMPLATES = {
    "valid": (
        "Thank you for the report. We verified the issue and recommend "
        "{severity} severity with a {currency} {amount} bounty."
    ),
    "duplicate": (
        "Thank you for the report. We identified this as a duplicate of "
        "{original_reference}."
    ),
    "false_positive": (
        "Thank you for the report. We could not reproduce the issue because "
        "{reason}."
    ),
    "out_of_scope": (
        "Thank you for the report. This appears to be out of scope because "
        "{reason}."
    ),
    "needs_info": (
        "Thank you for the report. We need more information to complete "
        "verification: {reason}."
    ),
    "unsupported": (
        "Thank you for the report. We could not safely verify this "
        "automatically: {reason}."
    ),
}


def parse_rule_policy(source_text: str, timeout: int | None = None) -> dict[str, Any]:
    fallback_rules = _try_build_fallback_rule_draft(source_text)
    if fallback_rules and _has_band_criteria(fallback_rules):
        return fallback_rules

    ai_payload = run_bounty_ai_json(
        _build_rule_parse_prompt(source_text),
        timeout=timeout if timeout is not None else _rule_parse_timeout(),
        purpose="bounty_rule_parse",
    )
    if ai_payload:
        try:
            return _augment_band_details_from_source(
                normalize_structured_rules(ai_payload),
                source_text,
            )
        except BountyRuleValidationError:
            pass
    if fallback_rules:
        return fallback_rules
    return build_fallback_rule_draft(source_text)


def _try_build_fallback_rule_draft(source_text: str) -> dict[str, Any] | None:
    try:
        return build_fallback_rule_draft(source_text)
    except BountyRuleValidationError:
        return None


def _has_band_criteria(rules: dict[str, Any]) -> bool:
    return any(
        bool(band.get("criteria") or band.get("examples"))
        for band in rules.get("severity_bands") or []
        if isinstance(band, dict)
    )


def build_fallback_rule_draft(source_text: str) -> dict[str, Any]:
    bands: list[dict[str, Any]] = []
    for name in SEVERITY_ORDER:
        pattern = rf"{name}\s+Risk:\s*USD\s*([\d,]+)\s*[–-]\s*([\d,]+)"
        match = re.search(pattern, source_text, re.IGNORECASE)
        if match:
            bands.append(
                {
                    "name": name,
                    "min": _money(match.group(1)),
                    "max": _money(match.group(2)),
                    "description": _extract_section_summary(source_text, f"{name} Risk"),
                    "criteria": _extract_band_criteria(source_text, f"{name} Risk"),
                    "examples": _extract_band_examples(source_text, f"{name} Risk"),
                }
            )

    return _augment_band_details_from_source(
        normalize_structured_rules(
            {
                "currency": "USD",
                "severity_bands": bands,
                "out_of_scope": _extract_out_of_scope(source_text),
                "eligibility_requirements": _extract_bullets_after(
                    source_text,
                    "Eligibility and Coordinated Disclosure",
                ),
                "reply_templates": DEFAULT_REPLY_TEMPLATES,
                "dedup": {"candidate_limit": 10, "ai_enabled": True},
            }
        ),
        source_text,
    )


def _factor_value(value: Any, label: str) -> float:
    """评估因子：默认 1.0，范围 [0.0, 1.0]。0 表示降酬为零并触发忽略处置。"""
    if value is None or value == "":
        return 1.0
    try:
        factor = float(str(value).replace(",", "").strip())
    except (TypeError, ValueError) as exc:
        raise BountyRuleValidationError(
            f"invalid factor for {label}"
        ) from exc
    if factor < 0 or factor > 1:
        raise BountyRuleValidationError(
            f"factor for {label} must be between 0.0 and 1.0"
        )
    return factor


def _normalize_asset_tiers(value: Any) -> list[dict[str, Any]]:
    tiers = value or []
    if not isinstance(tiers, list):
        raise BountyRuleValidationError("asset_tiers must be a list")
    normalized: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for tier in tiers:
        if not isinstance(tier, dict):
            raise BountyRuleValidationError("asset_tiers entries must be objects")
        name = str(tier.get("name") or "").strip()
        if not name:
            raise BountyRuleValidationError("asset_tiers entries must have a name")
        if name in seen_names:
            raise BountyRuleValidationError(f"duplicate asset tier name: {name}")
        seen_names.add(name)
        patterns = _normalize_string_list(tier.get("patterns") or [])
        if not patterns:
            raise BountyRuleValidationError(
                f"asset tier {name} must have at least one host pattern"
            )
        normalized.append(
            {
                "name": name,
                "patterns": patterns,
                "factor": _factor_value(tier.get("factor"), f"asset tier {name}"),
            }
        )
    return normalized


def normalize_structured_rules(payload: dict[str, Any]) -> dict[str, Any]:
    currency = str(payload.get("currency") or "USD").upper()
    bands = payload.get("severity_bands") or []
    if not isinstance(bands, list) or not bands:
        raise BountyRuleValidationError("severity_bands must contain at least one band")

    normalized_bands = []
    for band in bands:
        if not isinstance(band, dict):
            raise BountyRuleValidationError("severity_bands entries must be objects")
        name = _normalize_severity_name(band.get("name"))
        min_value = _numeric_value(band.get("min"), name, "min")
        max_value = _numeric_value(band.get("max"), name, "max")
        if min_value < 0 or max_value < min_value:
            raise BountyRuleValidationError(f"invalid range for {name}")
        normalized_bands.append(
            {
                "name": name,
                "min": min_value,
                "max": max_value,
                "description": str(band.get("description") or name),
                "criteria": _normalize_string_list(band.get("criteria") or []),
                "examples": _normalize_string_list(band.get("examples") or []),
                "factor": _factor_value(band.get("factor"), f"band {name}"),
            }
        )

    normalized_bands.sort(key=lambda item: SEVERITY_ORDER.index(item["name"]))
    templates = {
        **DEFAULT_REPLY_TEMPLATES,
        **_normalize_string_map(payload.get("reply_templates") or {}),
    }
    dedup = payload.get("dedup") or {}
    if not isinstance(dedup, dict):
        dedup = {}
    candidate_limit = _candidate_limit(dedup.get("candidate_limit"))

    return {
        "currency": currency,
        "severity_bands": normalized_bands,
        "business_levels": _normalize_business_levels(payload.get("business_levels")),
        "asset_tiers": _normalize_asset_tiers(payload.get("asset_tiers")),
        "out_of_scope": _normalize_string_list(payload.get("out_of_scope") or []),
        "eligibility_requirements": _normalize_string_list(
            payload.get("eligibility_requirements") or []
        ),
        "reply_templates": templates,
        "dedup": {
            "candidate_limit": candidate_limit,
            "ai_enabled": _bool_value(dedup.get("ai_enabled"), default=True),
        },
    }


def _business_factor_value(value: Any, label: str) -> float:
    """业务系数：默认 1，>=0 无上限（核心 10 / 一般 4 / 边缘 1 / 拒绝 0）。"""
    if value is None or value == "":
        return 1.0
    try:
        factor = float(str(value).replace(",", "").strip())
    except (TypeError, ValueError) as exc:
        raise BountyRuleValidationError(f"invalid factor for {label}") from exc
    if factor < 0:
        raise BountyRuleValidationError(f"invalid factor for {label}")
    return factor


def _normalize_business_levels(value: Any) -> list[dict[str, Any]]:
    """业务等级层：{key,label,factor,definition,reject_rules[]}，宽松归一。"""
    if not isinstance(value, list):
        return []
    normalized = []
    for item in value:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()
        if not key:
            continue
        level: dict[str, Any] = {
            "key": key,
            "factor": _business_factor_value(item.get("factor"), f"business {key}"),
        }
        if item.get("label") is not None:
            level["label"] = str(item.get("label"))
        if item.get("definition") is not None:
            level["definition"] = str(item.get("definition"))
        normalized.append(level)
    return normalized


def _money(value: str) -> int:
    return int(value.replace(",", "").strip())


def _normalize_severity_name(value: Any) -> str:
    name = str(value or "").strip()
    normalized = _SEVERITY_LOOKUP.get(name.lower())
    if not normalized:
        raise BountyRuleValidationError(f"unsupported severity band: {name}")
    return normalized


def _numeric_value(value: Any, name: str, field: str) -> float:
    try:
        return float(str(value).replace(",", ""))
    except (TypeError, ValueError) as exc:
        raise BountyRuleValidationError(f"invalid {field} value for {name}") from exc


def _candidate_limit(value: Any) -> int:
    try:
        candidate_limit = 10 if value is None or value == "" else int(value)
    except (TypeError, ValueError):
        candidate_limit = 10
    return min(max(candidate_limit, 1), 50)


def _bool_value(value: Any, *, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if not normalized:
            return default
        if normalized in {"false", "0", "no", "off"}:
            return False
        if normalized in {"true", "1", "yes", "on"}:
            return True
    return bool(value)


def _normalize_string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item).strip() for item in value if str(item).strip()]


def _normalize_string_map(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(key): str(item) for key, item in value.items()}


def _extract_section_summary(text: str, heading: str) -> str:
    idx = text.lower().find(heading.lower())
    if idx < 0:
        return heading
    snippet = text[idx: idx + 600]
    lines = [line.strip() for line in snippet.splitlines() if line.strip()]
    return " ".join(lines[:3])[:500]


def _augment_band_details_from_source(
    rules: dict[str, Any],
    source_text: str,
) -> dict[str, Any]:
    for band in rules.get("severity_bands") or []:
        if not isinstance(band, dict):
            continue
        heading = f"{band.get('name') or ''} Risk"
        if not band.get("criteria"):
            band["criteria"] = _extract_band_criteria(source_text, heading)
        if not band.get("examples"):
            band["examples"] = _extract_band_examples(source_text, heading)
    return rules


def _extract_band_criteria(text: str, heading: str) -> list[str]:
    lines = _extract_severity_section_lines(text, heading)
    criteria: list[str] = []
    for line in lines:
        lowered = line.lower()
        if lowered.startswith(("example", "examples", "reward", "bounty", "usd ")):
            continue
        if "usd " in lowered and any(word in lowered for word in ("risk", "reward")):
            continue
        criteria.append(line[:500])
        if len(criteria) >= 30:
            break
    return criteria


def _extract_band_examples(text: str, heading: str) -> list[str]:
    lines = _extract_severity_section_lines(text, heading)
    examples: list[str] = []
    in_examples = False
    for line in lines:
        lowered = line.lower()
        if lowered.startswith(("example", "examples")):
            in_examples = True
            continue
        if in_examples:
            examples.append(line[:500])
        if len(examples) >= 12:
            break
    return examples


def _extract_severity_section_lines(text: str, heading: str) -> list[str]:
    idx = _find_severity_heading_index(text, heading)
    if idx < 0:
        return []

    next_headings = {
        f"{name.lower()} risk"
        for name in SEVERITY_ORDER
        if f"{name.lower()} risk" != heading.lower()
    }
    next_headings.update(
        {
            "out-of-scope vulnerabilities",
            "eligibility and coordinated disclosure",
            "scope",
            "rules",
        }
    )

    snippet = text[idx: idx + 5000]
    lines: list[str] = []
    for raw_line in snippet.splitlines()[1:]:
        cleaned = raw_line.strip(" -•\t")
        if not cleaned:
            if lines:
                continue
            continue
        lowered = cleaned.lower().rstrip(":")
        if lowered in next_headings or any(
            lowered.startswith(f"{name.lower()} risk:")
            for name in SEVERITY_ORDER
            if f"{name.lower()} risk" != heading.lower()
        ):
            break
        if len(cleaned) > 8:
            lines.append(cleaned[:500])
        if len(lines) >= 40:
            break
    return lines


def _find_severity_heading_index(text: str, heading: str) -> int:
    standards_idx = text.lower().find("vulnerability severity classification standards")
    search_start = standards_idx if standards_idx >= 0 else 0
    standalone = re.search(
        rf"(?im)^\s*{re.escape(heading)}\s*$",
        text[search_start:],
    )
    if standalone:
        return search_start + standalone.start()
    return text.lower().find(heading.lower())


def _rule_parse_timeout() -> int:
    try:
        return int(get_setting("bounty_rule_parse_ai_timeout", "15"))
    except (TypeError, ValueError):
        return 15


def _extract_out_of_scope(text: str) -> list[str]:
    return _extract_bullets_after(text, "Out-of-Scope Vulnerabilities")


def _extract_bullets_after(text: str, heading: str) -> list[str]:
    idx = text.lower().find(heading.lower())
    if idx < 0:
        return []

    next_headings = {
        "vulnerability severity levels and reward standards",
        "out-of-scope vulnerabilities",
        "eligibility and coordinated disclosure",
    }
    snippet = text[idx: idx + 2500]
    lines = []
    for line in snippet.splitlines()[1:]:
        cleaned = line.strip(" -•\t")
        if not cleaned:
            continue
        if cleaned.lower() in next_headings:
            break
        if cleaned.endswith(":") and len(lines) > 3:
            break
        if len(cleaned) > 8:
            lines.append(cleaned[:500])
        if len(lines) >= 30:
            break
    return lines


def _build_rule_parse_prompt(source_text: str) -> str:
    return f"""You are converting a bug bounty program policy into strict JSON.

Return one JSON object with:
- currency
- severity_bands: list of name/min/max/description/criteria/examples/factor for Extreme, Critical, High, Medium, Low
  - criteria MUST capture the policy's own impact conditions for that severity,
    such as what types of vulnerabilities, assets, exploitability, account/fund
    impact, data exposure, or business impact qualify for the band.
  - examples MUST capture explicit examples from the policy text, if present.
  - factor: optional decimal 0.0-1.0. Extract ONLY when the policy explicitly
    reduces or excludes rewards for a severity band (e.g., low-severity findings
    receive no reward → factor 0.0). Default 1.0 — omit when the policy has no
    such clause.
- asset_tiers: list of name/patterns/factor for asset-based reward tiers.
  - Extract ONLY when the policy distinguishes asset environments with different
    reward treatment (e.g., production pays full, test/UAT pays 30%, test
    environments not rewarded → factor 0.0).
  - patterns: glob-style host patterns covering the tier's assets (e.g.,
    "*-uat.*", "*.mcd.cn"). Derive them from hostnames/domains mentioned in
    the policy or its asset scope section.
  - factor: decimal 0.0-1.0 mirroring the policy clause (0.0 = not rewarded).
  - Empty list when the policy has no asset-based tiering.
- out_of_scope: list of policy exclusions
- eligibility_requirements: list of eligibility rules
- reply_templates: valid, duplicate, false_positive, out_of_scope, needs_info, unsupported
- dedup: candidate_limit integer and ai_enabled boolean

Do not invent reward ranges that are not present. Use null only when policy text has no value.
Do not invent severity criteria or examples. If a band only has a reward range,
set criteria/examples to empty lists.

Policy text:
{source_text[:50000]}
"""
