from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import re
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from string import Formatter
from types import SimpleNamespace
from typing import Any

from sqlalchemy.orm import Session

from backend.core.config import get_setting
from backend.db.models import (
    BountyEvaluation,
    BountyScoringRuleVersion,
    SRCReportFinding,
)
from backend.services.bounty_ai import run_bounty_ai_json
from backend.services.bounty_dedup import (
    DuplicateJudgement,
    _normalized_url_parts,
    find_candidate_profiles,
    judge_duplicate_candidates,
    upsert_dedup_profile,
)
from backend.services.bounty_rules import DEFAULT_REPLY_TEMPLATES, SEVERITY_ORDER


logger = logging.getLogger(__name__)
MONEY_QUANT = Decimal("0.01")
PROMPT_VERSION = "bounty-evaluation-v4"

# AI 判定的业务等级：core(核心) / general(一般) / edge(边缘)；reject=资产不在白名单不予接受。
BUSINESS_LEVELS = ("core", "general", "edge")
BUSINESS_REJECT = "reject"
BUSINESS_FACTOR = {
    "core": Decimal("10"),
    "general": Decimal("4"),
    "edge": Decimal("1"),
    "reject": Decimal("0"),
}

_SEVERITY_LOOKUP = {name.lower(): name for name in SEVERITY_ORDER}
_LOW_IMPACT_DISCLOSURE_CAP = "Low"
_LOW_IMPACT_DISCLOSURE_REASON = (
    "Severity capped to Low because the verified impact is limited to "
    "internal network/address disclosure without credentials, PII, account "
    "access, fund movement, code execution, or another direct exploit path."
)
_LOW_IMPACT_DISCLOSURE_PATTERNS = [
    "internal ip",
    "private ip",
    "rfc1918",
    "internal address",
    "internal network",
    "internal network topology",
    "internal topology",
    "private address",
    "internal host",
    "intranet host",
    "intranet address",
    "network topology",
    "service name",
    "service names",
    "environment routing",
    "routing detail",
    "routing details",
]
_LOW_IMPACT_DISCLOSURE_REGEXES = [
    r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
    r"\b192\.168\.\d{1,3}\.\d{1,3}\b",
    r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b",
]
_HIGH_IMPACT_DISCLOSURE_TERMS = [
    "account takeover",
    "admin access",
    "api key",
    "authorization token",
    "credential",
    "customer data",
    "database password",
    "fund",
    "jwt",
    "password",
    "payment",
    "personal data",
    "pii",
    "private key",
    "remote code execution",
    "secret",
    "session cookie",
    "session token",
    "token",
    "withdraw",
]
_DEFAULT_TEMPLATES = {
    **DEFAULT_REPLY_TEMPLATES,
    "valid": (
        "Verified {severity} issue. Recommended bounty: "
        "{currency} {amount}."
    ),
    "duplicate": "Duplicate of {original_reference}: {reason}",
    "false_positive": "No bounty: {reason}",
    "needs_info": "Need more information: {reason}",
    "unsupported": "Unsupported verification: {reason}",
}


def normalize_src_verification_result(finding: SRCReportFinding) -> str:
    verify_result = _clean_token(finding.verify_result)
    periodic_result = _clean_token(finding.periodic_result)

    if verify_result in {"已阻断", "blocked", "不确定", "uncertain"}:
        return verify_result
    if periodic_result in {"有效", "valid", "误报", "false_positive", "不支持", "unsupported", "错误", "error"}:
        return periodic_result
    if verify_result in {"已复现", "reproduced"}:
        return "有效"
    if verify_result in {"验证失败", "failed"}:
        return "误报"
    if verify_result in {"任务异常", "task_error", "错误", "error"}:
        return "错误"
    if verify_result in {"验证中", "running", "待验证", "pending"}:
        return "pending"
    return "pending"


def is_bounty_evaluable_finding(finding: SRCReportFinding) -> bool:
    """Return true only after verification has confirmed the vulnerability."""
    return normalize_src_verification_result(finding) in {"有效", "valid"}


def filter_bounty_evaluable_findings(
    findings: list[SRCReportFinding],
) -> list[SRCReportFinding]:
    return [finding for finding in findings if is_bounty_evaluable_finding(finding)]


def clear_unverified_bounty_links(
    db: Session,
    findings: list[SRCReportFinding],
) -> int:
    cleared = 0
    for finding in findings:
        if is_bounty_evaluable_finding(finding):
            continue
        if (
            finding.latest_bounty_evaluation_id is not None
            or finding.bounty_amount is not None
        ):
            cleared += 1
        finding.latest_bounty_evaluation_id = None
        finding.bounty_amount = None
    if cleared:
        db.flush()
    return cleared


def clear_bounty_for_non_evaluable_finding(
    db: Session,
    finding: SRCReportFinding,
) -> bool:
    """Clear bounty fields for a single finding unless it is confirmed valid."""
    cleared = clear_unverified_bounty_links(db, [finding])
    return cleared > 0


def evaluate_finding(
    db: Session,
    finding: SRCReportFinding,
    rule_version: BountyScoringRuleVersion,
    duplicate_judgement: DuplicateJudgement | None,
    profile_hash: str | None,
    *,
    inherit_operator_override: bool = True,
    force_recompute: bool = False,
) -> BountyEvaluation:
    rules = _load_rules(rule_version)
    verification_result = normalize_src_verification_result(finding)
    input_hash = _input_hash(
        finding=finding,
        rule_version=rule_version,
        verification_result=verification_result,
        duplicate_judgement=duplicate_judgement,
        profile_hash=profile_hash,
    )
    latest_prior = (
        db.query(BountyEvaluation)
        .filter(BountyEvaluation.finding_id == finding.id)
        .order_by(BountyEvaluation.id.desc())
        .first()
    )
    existing = (
        db.query(BountyEvaluation)
        .filter(
            BountyEvaluation.finding_id == finding.id,
            BountyEvaluation.rule_version_id == rule_version.id,
            BountyEvaluation.input_hash == input_hash,
        )
        .first()
    )
    # 幂等缓存仅供管线自动调用复用；手动“重新评估”必须强制重算，
    # 否则输入未变时按钮会原样返回旧结果（空操作）。
    if existing is not None and not force_recompute:
        _sync_finding_from_evaluation(finding, existing)
        db.flush()
        return existing

    evaluation = BountyEvaluation(
        finding_id=finding.id,
        rule_version_id=rule_version.id,
        status="completed",
        input_hash=input_hash,
        prompt_version=PROMPT_VERSION,
        evaluated_at=datetime.utcnow(),
    )
    _apply_duplicate_fields(evaluation, duplicate_judgement)

    if verification_result in {"有效", "valid"} and _is_same_vulnerability(
        duplicate_judgement
    ):
        _mark_duplicate(evaluation, rules, duplicate_judgement)
    elif verification_result in {"有效", "valid"}:
        _score_valid_finding(evaluation, finding, rules)
    elif verification_result in {"误报", "false_positive"}:
        _mark_false_positive(evaluation, rules, finding)
    elif verification_result in {"已阻断", "blocked", "不确定", "uncertain", "pending"}:
        _mark_needs_more_info(evaluation, rules, verification_result)
    elif verification_result in {"不支持", "unsupported", "错误", "error"}:
        _mark_unsupported(evaluation, rules, verification_result)
    else:
        _mark_needs_more_info(evaluation, rules, verification_result)

    # 重新评估对 operator 人工结论的处理：
    # 默认继承（终审值不被 AI 重评冲掉）；但当调用方要求“重评=按当前规则
    # 重算”（如手动单条重评）时不继承，让新建议值可见。
    if (
        inherit_operator_override
        and latest_prior is not None
        and latest_prior.final_eligibility_result
    ):
        for field in (
            "final_eligibility_result",
            "final_severity",
            "final_bounty_amount",
            "final_operator_reply",
            "override_reason",
            "overridden_by",
            "overridden_at",
        ):
            setattr(evaluation, field, getattr(latest_prior, field))

    db.add(evaluation)
    db.flush()
    _sync_finding_from_evaluation(finding, evaluation)
    db.flush()
    return evaluation


def evaluate_src_findings_for_rule(
    db: Session,
    findings: list[SRCReportFinding],
    rule_version_id: int | None,
    candidate_limit: int | None = None,
    *,
    inherit_operator_override: bool = True,
    force_recompute: bool = False,
) -> list[BountyEvaluation]:
    """Evaluate SRC findings with rule-based scoring and deduplication.

    The supplied rule version is the report/task fallback. A finding-level
    ``bounty_rule_version_id`` takes precedence when present.
    """
    evaluations: list[BountyEvaluation] = []
    if not findings:
        return evaluations

    clear_unverified_bounty_links(db, findings)
    findings = filter_bounty_evaluable_findings(findings)
    if not findings:
        return evaluations

    rule_versions: dict[int, BountyScoringRuleVersion] = {}

    for finding in findings:
        effective_rule_version_id = (
            finding.bounty_rule_version_id or rule_version_id
        )
        if effective_rule_version_id is None:
            continue

        rule_version = rule_versions.get(effective_rule_version_id)
        if rule_version is None:
            rule_version = (
                db.query(BountyScoringRuleVersion)
                .filter_by(id=effective_rule_version_id, status="active")
                .first()
            )
            if rule_version is None:
                logger.warning(
                    "Skipping bounty evaluation for finding %s: "
                    "rule version %s missing or inactive",
                    finding.id,
                    effective_rule_version_id,
                )
                continue
            rule_versions[effective_rule_version_id] = rule_version

        try:
            dedup_config = _dedup_config(rule_version, candidate_limit)
            profile = upsert_dedup_profile(db, finding)
            db.flush()
            candidates = find_candidate_profiles(
                db,
                profile,
                dedup_config["candidate_limit"],
            )
            judgement = judge_duplicate_candidates(
                db,
                finding,
                profile,
                candidates,
                # AI 语义判重已前移到解析后去重（host+URL 候选兜底）；
                # 评估阶段只做结构化判定，不重复消耗 AI。
                ai_enabled=False,
            )
            evaluations.append(
                evaluate_finding(
                    db,
                    finding,
                    rule_version,
                    judgement,
                    profile.profile_hash,
                    inherit_operator_override=inherit_operator_override,
                    force_recompute=force_recompute,
                )
            )
        except Exception as exc:
            logger.warning(
                "Bounty evaluation skipped for finding %s: %s",
                finding.id,
                exc,
                exc_info=True,
            )

    return evaluations


def override_evaluation(
    db: Session,
    evaluation: BountyEvaluation,
    user: Any,
    final_severity: str | None,
    final_bounty_amount: Decimal | int | str | None,
    final_eligibility_result: str | None,
    final_operator_reply: str | None,
    reason: str | None,
) -> BountyEvaluation:
    evaluation.status = "overridden"
    evaluation.final_severity = final_severity
    evaluation.final_bounty_amount = _money_or_none(final_bounty_amount)
    evaluation.final_eligibility_result = final_eligibility_result
    evaluation.final_operator_reply = final_operator_reply
    evaluation.override_reason = reason
    evaluation.overridden_by = _user_id(user)
    evaluation.overridden_at = datetime.utcnow()
    db.add(evaluation)
    db.flush()
    return evaluation


def _dedup_config(
    rule_version: BountyScoringRuleVersion,
    candidate_limit: int | None,
) -> dict[str, Any]:
    rules = _raw_rules(rule_version)
    dedup = rules.get("dedup") if isinstance(rules.get("dedup"), dict) else {}
    limit = (
        candidate_limit
        if candidate_limit is not None
        else dedup.get(
            "candidate_limit",
            rule_version.default_dedup_candidate_limit or 10,
        )
    )
    ai_enabled = dedup.get(
        "ai_enabled",
        rule_version.default_dedup_ai_enabled,
    )
    return {
        "candidate_limit": _clamp_candidate_limit(limit),
        "ai_enabled": bool(ai_enabled),
    }


def _load_rules(rule_version: BountyScoringRuleVersion) -> dict[str, Any]:
    loaded = _raw_rules(rule_version)
    return {
        "currency": str(loaded.get("currency") or "USD").upper(),
        "severity_bands": _normalize_bands(loaded.get("severity_bands")),
        "business_levels": _load_business_levels(loaded.get("business_levels")),
        "asset_tiers": _load_asset_tiers(loaded.get("asset_tiers")),
        "reply_templates": _normalize_templates(loaded.get("reply_templates")),
    }


def _load_business_levels(value: Any) -> list[dict[str, Any]]:
    """宽松加载 business_levels：跳过非法条目而不是整体失败。"""
    if not isinstance(value, list):
        return []
    levels: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()
        if not key:
            continue
        try:
            factor = Decimal(str(item.get("factor", 1)))
        except (TypeError, ValueError, ArithmeticError):
            continue
        if not factor.is_finite() or factor < 0:
            continue
        levels.append(
            {
                "key": key,
                "factor": factor,
                "label": str(item.get("label") or "").strip(),
                "definition": str(item.get("definition") or "").strip(),
            }
        )
    return levels


def _raw_rules(rule_version: BountyScoringRuleVersion) -> dict[str, Any]:
    raw_rules = rule_version.structured_rules_json
    if isinstance(raw_rules, str):
        try:
            loaded = json.loads(raw_rules)
        except json.JSONDecodeError:
            loaded = {}
    elif isinstance(raw_rules, dict):
        loaded = raw_rules
    else:
        loaded = {}
    if not isinstance(loaded, dict):
        return {}
    return loaded


def _normalize_bands(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []

    bands = []
    for item in value:
        if not isinstance(item, dict):
            continue
        name = _canonical_severity(item.get("name"))
        min_value = _money_or_none(item.get("min"))
        max_value = _money_or_none(item.get("max"))
        if not name or min_value is None or max_value is None:
            continue
        if not min_value.is_finite() or not max_value.is_finite():
            continue
        if min_value < Decimal("0") or max_value < min_value:
            continue
        bands.append(
            {
                "name": name,
                "min": min_value,
                "max": max_value,
                "description": str(item.get("description") or name),
                "criteria": _normalize_string_list(item.get("criteria")),
                "examples": _normalize_string_list(item.get("examples")),
                "factor": _factor_or_default(item.get("factor")),
            }
        )
    return sorted(
        bands,
        key=lambda band: SEVERITY_ORDER.index(band["name"]),
    )


def _factor_or_default(value: Any) -> Decimal:
    """宽松加载评估因子：非法/缺失按 1.0 处理，范围钳制到 [0, 1]。"""
    try:
        factor = Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError, ArithmeticError):
        return Decimal("1.0")
    if not factor.is_finite():
        return Decimal("1.0")
    if factor < 0:
        return Decimal("0")
    if factor > 1:
        return Decimal("1.0")
    return factor


def _load_asset_tiers(value: Any) -> list[dict[str, Any]]:
    """宽松加载 asset_tiers：跳过结构不合法的条目而不是整体失败。"""
    if not isinstance(value, list):
        return []
    tiers: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        patterns = _normalize_string_list(item.get("patterns"))
        if not name or not patterns:
            continue
        tiers.append(
            {
                "name": name,
                "patterns": [pattern.lower() for pattern in patterns],
                "factor": _factor_or_default(item.get("factor")),
            }
        )
    return tiers


def _ensure_scheme_url(value: str | None) -> str:
    """无协议的 host:port 目标补 https://，保证 urlparse 能提取 host。"""
    s = str(value or "").strip()
    if not s or "://" in s or s.startswith("/"):
        return s
    return "https://" + s


def _resolve_asset_tier(
    finding: SRCReportFinding,
    tiers: list[dict[str, Any]],
) -> tuple[str | None, Decimal]:
    """按 tier 顺序匹配 finding 目标 host，返回 (tier 名, 因子)。

    匹配用与去重同一套 URL 归一化（host 提取、协议补全），首个命中的
    tier 生效（列表顺序即优先级）；无 tier 配置或未命中返回 (None, 1.0)。
    """
    if not tiers:
        return None, Decimal("1.0")
    probe = SimpleNamespace(
        target_url=_ensure_scheme_url(finding.target_url),
        affected_endpoint=_ensure_scheme_url(finding.affected_endpoint),
    )
    host, _path, _params = _normalized_url_parts(probe)
    if not host:
        return None, Decimal("1.0")
    for tier in tiers:
        for pattern in tier["patterns"]:
            if fnmatch.fnmatch(host, pattern):
                return tier["name"], tier["factor"]
    return None, Decimal("1.0")


def _normalize_templates(value: Any) -> dict[str, str]:
    templates = dict(_DEFAULT_TEMPLATES)
    if isinstance(value, dict):
        for key, template in value.items():
            templates[str(key)] = str(template)
    return templates


def _input_hash(
    *,
    finding: SRCReportFinding,
    rule_version: BountyScoringRuleVersion,
    verification_result: str,
    duplicate_judgement: DuplicateJudgement | None,
    profile_hash: str | None,
) -> str:
    payload = {
        "finding_id": finding.id,
        "rule_version_id": rule_version.id,
        "prompt_version": PROMPT_VERSION,
        "rules_hash": _sha256(rule_version.structured_rules_json or ""),
        "verification_result": verification_result,
        "raw_verify_result": finding.verify_result,
        "raw_periodic_result": finding.periodic_result,
        "profile_hash": profile_hash or "",
        "duplicate": {
            "duplicate_result": getattr(
                duplicate_judgement,
                "duplicate_result",
                None,
            ),
            "confidence": getattr(duplicate_judgement, "confidence", None),
            "reason": getattr(duplicate_judgement, "reason", None),
            "original_finding_id": getattr(
                duplicate_judgement,
                "original_finding_id",
                None,
            ),
        },
        "finding": {
            "title": finding.title,
            "severity": finding.severity,
            "vuln_type": finding.vuln_type,
            "target_url": finding.target_url,
            "affected_endpoint": finding.affected_endpoint,
            "description": finding.description,
            "suggested_steps": finding.suggested_steps,
            "request_example": finding.request_example,
        },
    }
    return _sha256(json.dumps(payload, sort_keys=True, default=str))


def _apply_duplicate_fields(
    evaluation: BountyEvaluation,
    duplicate_judgement: DuplicateJudgement | None,
) -> None:
    if duplicate_judgement is None:
        return
    evaluation.duplicate_result = duplicate_judgement.duplicate_result
    evaluation.duplicate_confidence = duplicate_judgement.confidence
    evaluation.duplicate_of_finding_id = duplicate_judgement.original_finding_id
    evaluation.duplicate_reason = duplicate_judgement.reason


def _mark_duplicate(
    evaluation: BountyEvaluation,
    rules: dict[str, Any],
    duplicate_judgement: DuplicateJudgement,
) -> None:
    evaluation.eligibility_result = "duplicate"
    evaluation.evaluation_confidence = duplicate_judgement.confidence
    original_reference = (
        f"finding #{duplicate_judgement.original_finding_id}"
        if duplicate_judgement.original_finding_id is not None
        else "an earlier finding"
    )
    evaluation.bounty_reason = duplicate_judgement.reason
    evaluation.operator_reply = _format_reply(
        rules,
        "duplicate",
        original_reference=original_reference,
        reason=duplicate_judgement.reason or "same vulnerability instance",
    )


def _score_valid_finding(
    evaluation: BountyEvaluation,
    finding: SRCReportFinding,
    rules: dict[str, Any],
) -> None:
    # 白名单前置门禁：确定性域匹配零成本，先于 AI 判定短路非我方资产。
    asset_tiers = rules.get("asset_tiers") or []
    tier_name, tier_factor = _resolve_asset_tier(finding, asset_tiers)
    evaluation.asset_tier = tier_name
    if asset_tiers:
        # 未命中白名单 → 非我方资产 → 拒绝(0)；命中显式 factor=0 层同样拒绝。
        if tier_name is None:
            _mark_out_of_scope(
                evaluation, rules, finding.severity, None,
                not_whitelisted=True,
            )
            return
        if tier_factor <= 0:
            _mark_out_of_scope(evaluation, rules, finding.severity, tier_name)
            return

    scope_text = _business_scope_text(rules)
    severity_match = _classify_severity_with_rules(
        finding,
        rules["severity_bands"],
        business_scope_text=scope_text,
    )
    selected_severity = severity_match.get("severity") or finding.severity
    impact_cap = _low_impact_disclosure_cap(finding)
    if impact_cap and _is_more_severe(selected_severity, impact_cap["severity"]):
        selected_severity = impact_cap["severity"]
        severity_match["reason"] = impact_cap["reason"]
        severity_match["position"] = impact_cap["position"]
    band = _select_severity_band(rules["severity_bands"], selected_severity)
    if band is None:
        _mark_unsupported(evaluation, rules, "missing severity band")
        return

    band_factor = band.get("factor", Decimal("1.0"))
    if not isinstance(band_factor, Decimal):
        band_factor = Decimal(str(band_factor))
    business = severity_match.get("business")
    evaluation.band_factor = band_factor

    # 业务维度仅对配置了 business_levels 的新规则启用：AI 判定优先，
    # 3 次重试仍缺失 → 兜底一般业务(general)。白名单 tier 命中后其 factor
    # 不参与金额（纯门禁）；老规则（无 business_levels）保持旧 tier 折价行为。
    if business in BUSINESS_FACTOR:
        applied_factor = BUSINESS_FACTOR[business]
    elif scope_text:
        applied_factor = BUSINESS_FACTOR["general"]
    else:
        applied_factor = tier_factor
    combined_factor = band_factor * applied_factor
    evaluation.tier_factor = applied_factor
    if combined_factor <= 0:
        _mark_out_of_scope(
            evaluation,
            rules,
            band["name"],
            tier_name,
        )
        return

    position = _canonical_position(
        severity_match.get("position"),
    ) or _position_for_finding(finding)
    band_min = band["min"] if isinstance(band["min"], Decimal) else Decimal(str(band["min"]))
    band_max = band["max"] if isinstance(band["max"], Decimal) else Decimal(str(band["max"]))
    adjusted_min = (band_min * combined_factor).quantize(
        MONEY_QUANT, rounding=ROUND_HALF_UP
    )
    adjusted_max = (band_max * combined_factor).quantize(
        MONEY_QUANT, rounding=ROUND_HALF_UP
    )
    amount = _amount_for_position(adjusted_min, adjusted_max, position)
    evaluation.eligibility_result = "eligible"
    evaluation.recommended_severity = band["name"]
    evaluation.severity_reason = (
        severity_match.get("reason")
        or _band_reason_text(band)
    )
    evaluation.bounty_range_min = adjusted_min
    evaluation.bounty_range_max = adjusted_max
    evaluation.bounty_currency = rules["currency"]
    evaluation.bounty_position = position
    evaluation.recommended_bounty_amount = amount
    evaluation.bounty_reason = (
        f"{band['name']} severity verified with {position} confidence "
        "evidence."
    )
    if combined_factor < 1:
        evaluation.bounty_reason += (
            f" Reward adjusted by factor {combined_factor.normalize()}"
            f" (band {band_factor.normalize()}"
            + (
                f", asset tier '{tier_name}' {tier_factor.normalize()}"
                if tier_name
                else ""
            )
            + ")."
        )
    evaluation.operator_reply = _format_reply(
        rules,
        "valid",
        severity=band["name"],
        currency=rules["currency"],
        amount=_money_text(amount),
        position=position,
        reason=evaluation.bounty_reason,
    )
    evaluation.evaluation_confidence = "high" if position == "high" else "medium"


def _mark_out_of_scope(
    evaluation: BountyEvaluation,
    rules: dict[str, Any],
    severity_name: str | None,
    tier_name: str | None,
    not_whitelisted: bool = False,
) -> None:
    """漏洞验证有效，但命中 factor=0 的策略维度 → 不予收录（忽略处置）。

    与误报严格区分：漏洞存在，只是不在收录/奖励范围。
    """
    if not_whitelisted:
        reason = (
            "the issue is verified but the target asset is not in the "
            "owned-asset whitelist (out of scope, bounty 0)"
        )
    elif tier_name:
        reason = (
            f"the issue is verified but asset tier '{tier_name}' is "
            "excluded from reward scope (factor 0)"
        )
    else:
        reason = (
            "the issue is verified but its severity band is excluded "
            "from reward scope (factor 0)"
        )
    evaluation.eligibility_result = "out_of_scope"
    evaluation.recommended_severity = severity_name
    evaluation.bounty_reason = reason
    evaluation.bounty_currency = rules["currency"]
    evaluation.operator_reply = _format_reply(
        rules,
        "out_of_scope",
        reason=reason,
    )
    evaluation.evaluation_confidence = "high"


def _mark_false_positive(
    evaluation: BountyEvaluation,
    rules: dict[str, Any],
    finding: SRCReportFinding,
) -> None:
    reason = "verification did not reproduce the reported issue"
    evaluation.eligibility_result = "no_bounty"
    evaluation.bounty_reason = reason
    evaluation.operator_reply = _format_reply(rules, "false_positive", reason=reason)
    evaluation.evaluation_confidence = "medium" if finding.verify_result else "low"


def _mark_needs_more_info(
    evaluation: BountyEvaluation,
    rules: dict[str, Any],
    verification_result: str,
) -> None:
    reason = f"verification result is {verification_result}"
    evaluation.eligibility_result = "needs_more_info"
    evaluation.bounty_reason = reason
    evaluation.operator_reply = _format_reply(rules, "needs_info", reason=reason)
    evaluation.evaluation_confidence = "low"


def _mark_unsupported(
    evaluation: BountyEvaluation,
    rules: dict[str, Any],
    verification_result: str,
) -> None:
    reason = f"verification result is {verification_result}"
    evaluation.eligibility_result = "unsupported_to_verify"
    evaluation.bounty_reason = reason
    evaluation.operator_reply = _format_reply(rules, "unsupported", reason=reason)
    evaluation.evaluation_confidence = "low"


def _sync_finding_from_evaluation(
    finding: SRCReportFinding,
    evaluation: BountyEvaluation,
) -> None:
    finding.latest_bounty_evaluation_id = evaluation.id
    if evaluation.eligibility_result == "eligible":
        finding.bounty_amount = evaluation.recommended_bounty_amount
    else:
        finding.bounty_amount = None


def _select_severity_band(
    bands: list[dict[str, Any]],
    severity: str | None,
) -> dict[str, Any] | None:
    desired = _canonical_severity(severity)
    if desired is not None:
        for band in bands:
            if band["name"] == desired:
                return band
    if not bands:
        return None
    return bands[-1]


def _classify_severity_with_rules(
    finding: SRCReportFinding,
    bands: list[dict[str, Any]],
    business_scope_text: str | None = None,
) -> dict[str, str]:
    bands_with_criteria = [
        band for band in bands if band.get("criteria") or band.get("examples")
    ]
    if not bands_with_criteria:
        return {}

    valid_business = (BUSINESS_LEVELS + (BUSINESS_REJECT,))
    payload: dict[str, Any] | None = None
    severity: str | None = None
    selected_band: dict[str, Any] | None = None
    business: str | None = None
    retry_note: str | None = None
    # 强制 business 同输出：无效则带明确纠错提示重试，最多 3 次。
    for _attempt in (1, 2, 3):
        candidate = run_bounty_ai_json(
            _build_severity_classification_prompt(
                finding, bands_with_criteria, business_scope_text, retry_note
            ),
            timeout=_bounty_evaluation_timeout(),
            purpose="bounty_severity_classification",
        )
        if not candidate:
            retry_note = (
                "你在上一轮中未按照标准输出的格式要求进行输出，请注意。"
                "你必须同时返回 severity 与 business 两个必填字段；"
                "如果无法根据已有信息完成业务类型判断，则默认输出一般业务(general)。"
            )
            continue
        severity = _canonical_severity(candidate.get("severity"))
        band = next(
            (band for band in bands_with_criteria if band["name"] == severity),
            None,
        )
        business = _canonical_business(candidate.get("business"))
        business_ok = (
            business in valid_business
            if business_scope_text
            else True
        )
        if band is not None and business_ok:
            payload = candidate
            selected_band = band
            break
        retry_note = (
            "你在上一轮中未按照标准输出的格式要求进行输出，请注意。"
            "你必须同时返回 severity 与 business 两个必填字段；"
            "如果无法根据已有信息完成业务类型判断，则默认输出一般业务(general)。"
        )
        payload = None

    if payload is None or selected_band is None:
        return {}

    matched_policy_text = str(
        payload.get("matched_criterion")
        or payload.get("matched_policy")
        or payload.get("matched_example")
        or ""
    ).strip()
    matched_policy = _matched_policy_text(selected_band, matched_policy_text)
    if matched_policy is None:
        return {}

    result: dict[str, str] = {"severity": severity or ""}
    reason = str(payload.get("reason") or "").strip()
    if reason:
        result["reason"] = reason[:2000]
    else:
        result["reason"] = f"Matched policy criterion: {matched_policy}"
    result["matched_criterion"] = matched_policy[:2000]
    position = _canonical_position(payload.get("position"))
    if position:
        result["position"] = position
    if business_scope_text and business:
        result["business"] = business
    return result


def _matched_policy_text(
    band: dict[str, Any],
    matched_policy_text: str,
) -> str | None:
    if not matched_policy_text:
        return None
    normalized_candidate = _normalize_policy_text(matched_policy_text)
    for item in [
        *(band.get("criteria") or []),
        *(band.get("examples") or []),
    ]:
        normalized_item = _normalize_policy_text(item)
        if normalized_candidate == normalized_item:
            return str(item)
    return None


def _normalize_policy_text(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip().lower())


def _low_impact_disclosure_cap(finding: SRCReportFinding) -> dict[str, str] | None:
    text = _finding_text(finding)
    if not _looks_like_internal_address_disclosure(text):
        return None
    if _has_high_impact_disclosure_signal(text):
        return None
    return {
        "severity": _LOW_IMPACT_DISCLOSURE_CAP,
        "position": "low",
        "reason": _LOW_IMPACT_DISCLOSURE_REASON,
    }


def _looks_like_internal_address_disclosure(text: str) -> bool:
    if not text:
        return False
    if any(pattern in text for pattern in _LOW_IMPACT_DISCLOSURE_PATTERNS):
        return True
    return any(re.search(pattern, text) for pattern in _LOW_IMPACT_DISCLOSURE_REGEXES)


def _has_high_impact_disclosure_signal(text: str) -> bool:
    normalized = _remove_negated_sensitive_terms(text)
    return any(term in normalized for term in _HIGH_IMPACT_DISCLOSURE_TERMS)


def _remove_negated_sensitive_terms(text: str) -> str:
    normalized = text
    sensitive_alternation = "|".join(
        re.escape(term) for term in _HIGH_IMPACT_DISCLOSURE_TERMS
    )
    normalized = re.sub(
        rf"\b(?:no|without)\b[^.;\n]{{0,200}}\b(?:{sensitive_alternation})s?\b[^.;\n]{{0,200}}",
        " ",
        normalized,
    )
    for term in _HIGH_IMPACT_DISCLOSURE_TERMS:
        escaped = re.escape(term)
        normalized = re.sub(
            rf"\b(?:no|without|not|does not expose|did not expose)\s+{escaped}s?\b",
            " ",
            normalized,
        )
    return normalized


def _finding_text(finding: SRCReportFinding) -> str:
    return " ".join(
        str(value or "")
        for value in [
            finding.title,
            finding.severity,
            finding.vuln_type,
            finding.target_url,
            finding.affected_endpoint,
            finding.description,
            finding.suggested_steps,
            finding.request_example,
        ]
    ).lower()


def _build_severity_classification_prompt(
    finding: SRCReportFinding,
    bands: list[dict[str, Any]],
    business_scope_text: str | None = None,
    retry_note: str | None = None,
) -> str:
    rule_text = "\n\n".join(
        [
            "\n".join(
                [
                    f"{band['name']} Risk",
                    f"Reward range: {band['min']} - {band['max']}",
                    "Criteria:",
                    *[f"- {item}" for item in band.get("criteria") or []],
                    "Examples:",
                    *[f"- {item}" for item in band.get("examples") or []],
                ]
            )
            for band in bands
        ]
    )
    finding_text = json.dumps(
        {
            "title": finding.title,
            "reported_severity": finding.severity,
            "vulnerability_type": finding.vuln_type,
            "target_url": finding.target_url,
            "affected_endpoint": finding.affected_endpoint,
            "description": finding.description,
            "suggested_steps": finding.suggested_steps,
            "request_example": finding.request_example,
            "verify_result": finding.verify_result,
            "periodic_result": finding.periodic_result,
        },
        ensure_ascii=False,
        default=str,
    )
    severities = ", ".join(band["name"] for band in bands)
    business_block = ""
    if business_scope_text:
        business_block = (
            "You MUST also classify business level from the target domain.\n\n"
            "Business levels and ownership rules (authoritative):\n"
            f"{business_scope_text}\n\n"
            "If you cannot determine a business level from the target "
            "domain/description, default to general.\n\n"
        )
    retry_block = f"{retry_note}\n\n" if retry_note else ""
    return f"""{retry_block}Classify this verified bug bounty finding against the program's own severity criteria.

Use ONLY the policy criteria below. Do not invent a higher severity because it
sounds serious. If the evidence does not clearly meet a higher band, keep the
reported severity or choose the closest lower matching band.

Return one JSON object:
{{
  "severity": "one of: {severities}",
  "business": "one of: core|general|edge|reject",
  "matched_criterion": "copy one exact criterion or example from the selected severity below",
  "reason": "short explanation citing the matched policy criterion",
  "position": "low|mid|high"
}}

You MUST always output BOTH "severity" and "business" — never omit either.

Only select a severity when one of that severity's exact criteria/examples is
matched by the finding evidence. Copy that exact criterion/example into
matched_criterion. If no exact criterion/example applies, choose the closest
lower configured severity that does match; do not paraphrase or invent criteria.

Position means where inside the selected bounty range this finding belongs:
- high: reliable PoC, broad impact, high confidence, complete evidence
- mid: confirmed impact but limited scope or moderate evidence
- low: valid but narrow impact or incomplete bounty evidence

{business_block}
Policy severity criteria:
{rule_text}

Finding (classify business from target_url/affected_endpoint domain, never the
vulnerability type):
{finding_text[:20000]}
"""


def _band_reason_text(band: dict[str, Any]) -> str:
    criteria = band.get("criteria") or []
    if criteria:
        return f"{band['description']} Criteria: " + "; ".join(criteria[:5])
    return str(band.get("description") or band.get("name") or "")


def _bounty_evaluation_timeout() -> int:
    try:
        return int(get_setting("bounty_evaluation_ai_timeout", "180"))
    except (TypeError, ValueError):
        return 180


def _position_for_finding(finding: SRCReportFinding) -> str:
    if _clean_token(finding.verify_result) in {"已复现", "reproduced"}:
        return "high"
    if _clean_token(finding.periodic_result) in {"有效", "valid"}:
        return "high"

    text = " ".join(
        value
        for value in [
            finding.request_example or "",
            finding.suggested_steps or "",
            finding.description or "",
        ]
        if value
    ).lower()
    if "reliable" in text or "poc" in text or "proof of concept" in text:
        return "high"
    if finding.request_example or finding.suggested_steps:
        return "mid"
    return "low"


def _amount_for_position(
    min_value: Decimal,
    max_value: Decimal,
    position: str,
) -> Decimal:
    if position == "high":
        return max_value.quantize(MONEY_QUANT, rounding=ROUND_HALF_UP)
    if position == "mid":
        return ((min_value + max_value) / Decimal("2")).quantize(
            MONEY_QUANT,
            rounding=ROUND_HALF_UP,
        )
    return min_value.quantize(MONEY_QUANT, rounding=ROUND_HALF_UP)


def _format_reply(
    rules: dict[str, Any],
    template_name: str,
    **values: Any,
) -> str:
    template = rules["reply_templates"].get(
        template_name,
        _DEFAULT_TEMPLATES[template_name],
    )
    safe_values = {key: "" if value is None else value for key, value in values.items()}
    try:
        needed_fields = {
            field_name
            for _, field_name, _, _ in Formatter().parse(template)
            if field_name
        }
        for field_name in needed_fields:
            safe_values.setdefault(field_name, "")
        return template.format(**safe_values)
    except (KeyError, IndexError, ValueError):
        fallback = _DEFAULT_TEMPLATES[template_name]
        try:
            return fallback.format(**safe_values)
        except (KeyError, IndexError, ValueError):
            reason = str(values.get("reason") or template_name)
            return f"{template_name}: {reason}"


def _canonical_business(value: Any) -> str | None:
    normalized = str(value or "").strip().lower()
    if normalized in {*BUSINESS_LEVELS, BUSINESS_REJECT}:
        return normalized
    aliases = {
        "core": "core", "核心": "core", "核心业务": "core",
        "general": "general", "一般": "general", "一般业务": "general",
        "edge": "edge", "边缘": "edge", "边缘业务": "edge",
        "reject": "reject", "不接收": "reject", "不予接受": "reject", "拒绝": "reject",
        "out_of_scope": "reject", "out-of-scope": "reject", "非我方": "reject",
    }
    return aliases.get(normalized)


def _business_scope_text(rules: dict[str, Any]) -> str | None:
    """Assemble the authoritative business-level + reject + whitelist text the AI
    must use to output the business dimension (core/general/edge/reject).

    Source of truth is the three editable policy layers:
      * business_levels[]        -> factor/definition (+ reject_rules for reject)
      * asset_tiers[].patterns   -> the owned-asset whitelist (layer 3)
    """
    parts: list[str] = []
    levels = rules.get("business_levels") or []
    # 只有配置了 business_levels（新三层规则）才启用业务维度；
    # 老规则未配置 → 返回 None，保持旧 tier 行为（老规则区间视为已含系数）。
    if not isinstance(levels, list) or not levels:
        return None
    if isinstance(levels, list):
        for level in levels:
            if not isinstance(level, dict):
                continue
            key = str(level.get("key") or "").strip()
            if not key:
                continue
            label = str(level.get("label") or "").strip()
            definition = str(level.get("definition") or "").strip()
            factor = level.get("factor")
            line = f"- {key}"
            if label:
                line += f" ({label})"
            if factor is not None:
                line += f" factor={factor}"
            parts.append(line)
            # definition 多行=多条判定口径，逐行列出；拒绝规则已并入 definition。
            for rule_line in [l.strip() for l in definition.splitlines() if l.strip()]:
                parts.append(f"    - {rule_line}")

    patterns: list[str] = []
    tiers = rules.get("asset_tiers") or []
    if isinstance(tiers, list):
        for tier in tiers:
            tier_patterns = (tier or {}).get("patterns") or []
            if isinstance(tier_patterns, list):
                patterns.extend(str(p) for p in tier_patterns)
    if patterns:
        parts.append("- 我方资产白名单(域名不在以下白名单即非我方资产 → reject):")
        for pattern in patterns:
            parts.append(f"    - {pattern}")

    # 兼容旧结构：老模板用独立 out_of_scope 列表兜底。
    out_of_scope = rules.get("out_of_scope")
    if isinstance(out_of_scope, list) and out_of_scope:
        parts.append("- 不在收录范围的通用规则(命中其一即 reject):")
        for item in out_of_scope:
            parts.append(f"    - {item}")
    if not parts:
        return None
    return "\n".join(parts)


def _canonical_severity(value: Any) -> str | None:
    return _SEVERITY_LOOKUP.get(str(value or "").strip().lower())


def _is_more_severe(left: str | None, right: str | None) -> bool:
    left_severity = _canonical_severity(left)
    right_severity = _canonical_severity(right)
    if left_severity is None or right_severity is None:
        return False
    return SEVERITY_ORDER.index(left_severity) < SEVERITY_ORDER.index(right_severity)


def _canonical_position(value: Any) -> str | None:
    token = str(value or "").strip().lower()
    if token in {"low", "mid", "high"}:
        return token
    if token == "medium":
        return "mid"
    return None


def _normalize_string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item).strip() for item in value if str(item).strip()]


def _clean_token(value: Any) -> str | None:
    token = str(value or "").strip().lower()
    return token or None


def _money_or_none(value: Any) -> Decimal | None:
    if value is None or value == "":
        return None
    try:
        parsed = Decimal(str(value).replace(",", ""))
        if not parsed.is_finite():
            return None
        return parsed.quantize(
            MONEY_QUANT,
            rounding=ROUND_HALF_UP,
        )
    except (InvalidOperation, ValueError):
        return None


def _money_text(value: Decimal | None) -> str:
    if value is None:
        return "0.00"
    return f"{value.quantize(MONEY_QUANT, rounding=ROUND_HALF_UP):.2f}"


def _clamp_candidate_limit(value: Any) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = 10
    return min(max(parsed, 1), 50)


def _is_same_vulnerability(
    duplicate_judgement: DuplicateJudgement | None,
) -> bool:
    return (
        duplicate_judgement is not None
        and duplicate_judgement.duplicate_result == "same_vulnerability"
    )


def _user_id(user: Any) -> int | None:
    if user is None:
        return None
    if isinstance(user, int):
        return user
    return getattr(user, "id", None)


def _sha256(value: Any) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()
