from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import parse_qsl, urlparse

from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.core.config import get_setting
from backend.db.models import (
    SRCFindingDedupProfile,
    SRCReport,
    SRCReportFinding,
)
from backend.services.bounty_ai import run_bounty_ai_json


ALLOWED_DUPLICATE_RESULTS = {
    "same_vulnerability",
    "related_but_distinct",
    "distinct",
    "insufficient_evidence",
}
EMBEDDING_MODEL = "local-token-hash-v1"
EMBEDDING_DIMENSIONS = 32
MAX_SUMMARY_CHARS = 4000
MAX_PROMPT_SUMMARY_CHARS = 1200
MAX_CANDIDATE_PREFETCH = 200


@dataclass
class DuplicateJudgement:
    duplicate_result: str
    confidence: str
    reason: str
    original_finding_id: int | None


@dataclass
class DedupCandidate:
    finding_id: int
    report_id: int
    external_id: str | None
    title: str | None
    target_url: str | None
    vuln_type: str | None
    severity: str | None
    external_state_group: str | None
    confidence_hint: str


def build_dedup_profile(
    finding: SRCReportFinding,
    project_id: int | None = None,
    rule_scope_key: str | None = None,
) -> SRCFindingDedupProfile:
    host, path, params = _normalized_url_parts(finding)
    vuln_type = _normalize_vuln_type(
        redact_sensitive_text(finding.vuln_type or finding.title)
    )
    evidence_markers = _evidence_markers(finding)
    payload_markers = _payload_markers(finding)
    summary = _dedup_summary(finding, host, path, params, evidence_markers)
    instance_parts = {
        "host": host,
        "path": path,
        "params": params,
        "vuln_type": vuln_type,
        "evidence_markers": evidence_markers,
        "payload_markers": payload_markers,
    }
    instance_key = _stable_json(instance_parts)
    fingerprint = _sha256(instance_key)
    embedding_vector = _local_embedding_vector(summary)
    profile_hash = _sha256(
        _stable_json(
            {
                "instance": instance_parts,
                "summary_hash": _sha256(summary),
                "embedding_model": EMBEDDING_MODEL,
            }
        )
    )

    return SRCFindingDedupProfile(
        finding_id=finding.id,
        project_id=project_id,
        rule_scope_key=_rule_scope_value(finding, rule_scope_key),
        asset_host=host,
        normalized_path=path,
        normalized_endpoint=path,
        method=_request_method(finding),
        parameter_names=params,
        vuln_type=vuln_type,
        business_object=_business_object(path),
        evidence_markers=evidence_markers,
        payload_markers=payload_markers,
        root_cause_hint=_truncate(
            finding.vuln_type or finding.title or "",
            300,
        ),
        dedup_summary=summary,
        deterministic_fingerprint=fingerprint,
        instance_key=instance_key,
        embedding_model=EMBEDDING_MODEL,
        embedding_vector=embedding_vector,
        profile_hash=profile_hash,
    )


def redact_sensitive_text(text: str | None) -> str:
    if not text:
        return ""

    redacted = str(text).replace("\x00", "")
    replacements = [
        (
            re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;]+"),
            r"\1[REDACTED]",
        ),
        (
            re.compile(r"(?i)(authorization\s*:\s*basic\s+)[^\s,;]+"),
            r"\1[REDACTED]",
        ),
        (
            re.compile(r"(?i)(x-api-key\s*:\s*)[^\s,;]+"),
            r"\1[REDACTED]",
        ),
        (
            re.compile(
                r"(?i)\b(api[-_]?key|access[-_]?token|refresh[-_]?token|"
                r"token|password|passwd|pwd|secret)\b(\s*[:=]\s*)"
                r"[^\s&;,]+"
            ),
            r"\1\2[REDACTED]",
        ),
        (
            re.compile(
                r"(?i)([\"']?(?:api[-_]?key|access[-_]?token|"
                r"refresh[-_]?token|token|password|passwd|pwd|secret|"
                r"cookie)[\"']?\s*:\s*)[\"'][^\"']+[\"']"
            ),
            r"\1\"[REDACTED]\"",
        ),
        (
            re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+"),
            r"\1[REDACTED]",
        ),
        (
            re.compile(r"(?i)\b(set-cookie\s*:\s*)[^\r\n]+"),
            r"\1[REDACTED]",
        ),
        (
            re.compile(
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."
                r"[A-Za-z0-9_-]{8,}\b"
            ),
            "[REDACTED]",
        ),
    ]
    for pattern, replacement in replacements:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def find_candidate_profiles(
    db: Session,
    profile: SRCFindingDedupProfile,
    limit: int,
) -> list[SRCFindingDedupProfile]:
    clamped_limit = _clamp_limit(limit)
    rows: list[SRCFindingDedupProfile] = []
    query = db.query(SRCFindingDedupProfile).filter(
        SRCFindingDedupProfile.finding_id != profile.finding_id
    )

    if profile.project_id is not None:
        query = query.filter(
            SRCFindingDedupProfile.project_id == profile.project_id
        )
        if profile.rule_scope_key:
            query = query.filter(
                SRCFindingDedupProfile.rule_scope_key == profile.rule_scope_key
            )
    elif profile.rule_scope_key:
        query = query.filter(
            SRCFindingDedupProfile.project_id.is_(None),
            SRCFindingDedupProfile.rule_scope_key == profile.rule_scope_key,
        )
    else:
        query = None

    if query is not None:
        if profile.asset_host:
            query = query.filter(
                SRCFindingDedupProfile.asset_host == profile.asset_host
            )
        if profile.vuln_type:
            query = query.filter(
                SRCFindingDedupProfile.vuln_type == profile.vuln_type
            )

        prefetch_limit = min(
            max(clamped_limit * 20, clamped_limit),
            MAX_CANDIDATE_PREFETCH,
        )
        rows = (
            query.order_by(SRCFindingDedupProfile.id.asc())
            .limit(prefetch_limit)
            .all()
        )
        rows.sort(
            key=lambda candidate: (
                _candidate_score(profile, candidate),
                -(candidate.id or 0),
            ),
            reverse=True,
        )
        rows = rows[:clamped_limit]

    if profile.finding_id:
        finding = (
            db.query(SRCReportFinding)
            .filter(SRCReportFinding.id == profile.finding_id)
            .first()
        )
        if finding is not None:
            seen_finding_ids = {candidate.finding_id for candidate in rows}
            for historical in find_dedup_candidates(
                db,
                finding,
                limit=clamped_limit,
            ):
                if historical.finding_id in seen_finding_ids:
                    continue
                candidate_finding = (
                    db.query(SRCReportFinding)
                    .filter(SRCReportFinding.id == historical.finding_id)
                    .first()
                )
                if candidate_finding is None:
                    continue
                rows.append(upsert_dedup_profile(db, candidate_finding))
                seen_finding_ids.add(historical.finding_id)
                if len(rows) >= clamped_limit:
                    break

    return rows[:clamped_limit]


def find_dedup_candidates(
    db: Session,
    finding: SRCReportFinding,
    *,
    limit: int = 10,
    exclude_periodic_execution_id: int | None = None,
) -> list[DedupCandidate]:
    report = _finding_report(db, finding)
    if report is None or not report.external_source_key:
        return []

    clamped_limit = _clamp_limit(limit)
    base = (
        db.query(SRCReportFinding, SRCReport)
        .join(SRCReport, SRCReport.id == SRCReportFinding.report_id)
        .filter(SRCReportFinding.id != finding.id)
        .filter(SRCReport.external_source_key == report.external_source_key)
    )
    # 低置信匹配（仅漏洞类型）时候选仅限可信历史：同报告、漏洞级复核
    # 有效（即使报告未完成平台审核）、或信息级。
    trusted = or_(
        SRCReport.id == report.id,
        SRCReportFinding.periodic_result.in_(
            ("valid", "reproduced", "confirmed")
        ),
        SRCReport.external_state_group == "informational",
    )

    high_confidence_filters = []
    if finding.dedup_fingerprint:
        # 同指纹 = 高置信线索：放宽历史状态限制，交由 AI 语义判重裁决
        high_confidence_filters.append(
            SRCReportFinding.dedup_fingerprint == finding.dedup_fingerprint
        )
    if finding.target_url:
        # host+URL 一致 = 高置信线索：同样放宽状态限制。指纹措辞失配时
        # （同一漏洞不同报告表述）由此兜底，避免候选落空导致漏判重复。
        high_confidence_filters.append(
            SRCReportFinding.target_url == finding.target_url
        )

    if high_confidence_filters:
        query = base.filter(or_(*high_confidence_filters))
        per_candidate_hint = True
    else:
        # 低置信（仅漏洞类型）：候选仅限复核有效/信息级，避免误判
        query = base.filter(
            trusted,
            SRCReportFinding.vuln_type == finding.vuln_type,
        )
        per_candidate_hint = False

    if exclude_periodic_execution_id is not None:
        query = query.filter(
            (SRCReportFinding.periodic_execution_id.is_(None))
            | (SRCReportFinding.periodic_execution_id != exclude_periodic_execution_id)
        )

    rows = (
        query.order_by(
            SRCReport.submitted_at.is_(None).asc(),
            SRCReport.submitted_at.asc(),
            SRCReportFinding.id.asc(),
        )
        .limit(clamped_limit)
        .all()
    )
    def _hint_for(candidate_finding: SRCReportFinding) -> str:
        if not per_candidate_hint:
            return "same_vuln_type"
        if (
            finding.dedup_fingerprint
            and candidate_finding.dedup_fingerprint == finding.dedup_fingerprint
        ):
            return "same_fingerprint"
        return "same_target_url"

    return [
        DedupCandidate(
            finding_id=candidate_finding.id,
            report_id=candidate_report.id,
            external_id=candidate_report.external_id,
            title=candidate_finding.title,
            target_url=candidate_finding.target_url,
            vuln_type=candidate_finding.vuln_type,
            severity=candidate_finding.severity,
            external_state_group=candidate_report.external_state_group,
            confidence_hint=_hint_for(candidate_finding),
        )
        for candidate_finding, candidate_report in rows
    ]


def judge_duplicate_from_ai_json(
    payload: dict[str, Any] | None,
) -> DuplicateJudgement:
    if not isinstance(payload, dict):
        payload = {}

    duplicate_result = str(
        payload.get("duplicate_result") or "insufficient_evidence"
    ).strip()
    if duplicate_result not in ALLOWED_DUPLICATE_RESULTS:
        duplicate_result = "insufficient_evidence"

    confidence = str(payload.get("confidence") or "low").strip().lower()
    if confidence not in {"high", "medium", "low"}:
        confidence = "low"

    original_finding_id = _int_or_none(payload.get("original_finding_id"))
    return DuplicateJudgement(
        duplicate_result=duplicate_result,
        confidence=confidence,
        reason=_truncate(str(payload.get("reason") or ""), 2000),
        original_finding_id=original_finding_id,
    )


def judge_duplicate_candidates(
    db: Session,
    finding: SRCReportFinding,
    profile: SRCFindingDedupProfile,
    candidates: list[SRCFindingDedupProfile],
    *,
    ai_enabled: bool = True,
) -> DuplicateJudgement:
    if not candidates:
        return DuplicateJudgement(
            duplicate_result="distinct",
            confidence="high",
            reason=(
                "No candidate reports matched the dedup scope and "
                "structured filters."
            ),
            original_finding_id=None,
        )

    structured = _structured_duplicate_judgement(db, profile, candidates)
    if not ai_enabled:
        return structured

    payload = run_bounty_ai_json(
        _build_dedup_prompt(db, finding, profile, candidates),
        timeout=_ai_timeout_seconds(),
        purpose="bounty_dedup",
    )
    judgement = judge_duplicate_from_ai_json(payload)
    if judgement.duplicate_result == "same_vulnerability":
        same_instance_candidates = _same_instance_guarded_candidates(
            profile,
            candidates,
        )
        if not same_instance_candidates:
            return DuplicateJudgement(
                duplicate_result="distinct",
                confidence="medium",
                reason=(
                    "AI suggested a duplicate, but structured path or "
                    "parameter fields describe different vulnerability "
                    "instances."
                ),
                original_finding_id=None,
            )
        judgement.original_finding_id = _earliest_candidate_finding_id(
            db,
            [candidate.finding_id for candidate in same_instance_candidates],
        )
        return judgement
    if judgement.duplicate_result == "insufficient_evidence":
        return structured
    return judgement


def upsert_dedup_profile(
    db: Session,
    finding: SRCReportFinding,
) -> SRCFindingDedupProfile:
    report = _finding_report(db, finding)
    project_id = report.project_id if report is not None else None
    rule_scope_key = str(
        finding.bounty_rule_version_id
        or (report.bounty_rule_version_id if report is not None else None)
        or ""
    )
    profile = build_dedup_profile(
        finding,
        project_id=project_id,
        rule_scope_key=rule_scope_key,
    )
    existing = (
        db.query(SRCFindingDedupProfile)
        .filter(SRCFindingDedupProfile.finding_id == finding.id)
        .first()
    )
    if existing is None:
        db.add(profile)
        return profile

    for key in (
        "project_id",
        "rule_scope_key",
        "asset_host",
        "normalized_path",
        "normalized_endpoint",
        "method",
        "parameter_names",
        "vuln_type",
        "business_object",
        "evidence_markers",
        "payload_markers",
        "root_cause_hint",
        "dedup_summary",
        "deterministic_fingerprint",
        "instance_key",
        "embedding_model",
        "embedding_vector",
        "profile_hash",
    ):
        setattr(existing, key, getattr(profile, key))
    return existing


def _normalized_url_parts(
    finding: SRCReportFinding,
) -> tuple[str, str, list[str]]:
    target = urlparse(finding.target_url or "")
    endpoint = urlparse(finding.affected_endpoint or "")
    parsed = target if target.scheme or target.netloc else endpoint

    host = (target.hostname or endpoint.hostname or "").lower()
    raw_path = target.path or endpoint.path or finding.affected_endpoint or ""
    params = {
        safe_name
        for name, _ in parse_qsl(target.query, keep_blank_values=True)
        if (safe_name := _safe_param_name(name))
    }
    params.update(
        safe_name
        for name, _ in parse_qsl(endpoint.query, keep_blank_values=True)
        if (safe_name := _safe_param_name(name))
    )
    if parsed.params:
        params.update(_matrix_param_names(parsed.params))
    return host, _normalize_path(raw_path), sorted(params)


def _matrix_param_names(raw_params: str) -> set[str]:
    names = set()
    for part in raw_params.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            name = _safe_param_name(part.split("=", 1)[0])
            if name:
                names.add(name)
            continue
        if name := _safe_param_name(part):
            names.add(name)
    return {name for name in names if name and "[REDACTED]" not in name}


def _safe_param_name(name: str | None) -> str | None:
    cleaned = str(name or "").strip()
    if not cleaned:
        return None
    if _looks_like_secret_path_segment(cleaned):
        return None
    redacted = redact_sensitive_text(cleaned)
    if "[REDACTED]" in redacted:
        return None
    return redacted


def _normalize_path(path: str | None) -> str:
    cleaned = str(path or "").strip()
    if not cleaned:
        return "/"
    cleaned = cleaned.split("?", 1)[0]
    # AI 解析的 endpoint 常把中文说明混进路径（如 "/x/y(参数可指定…)"），
    # 截断到首个非可见 ASCII 字符并剥掉残留的半开括号段，保证跨报告可比。
    non_ascii = re.search(r"[^\x21-\x7e]", cleaned)
    if non_ascii:
        cleaned = cleaned[: non_ascii.start()]
        cleaned = re.sub(r"\([^/]*$", "", cleaned)
    cleaned = re.sub(r"/+", "/", cleaned)
    if not cleaned.startswith("/"):
        cleaned = f"/{cleaned}"
    cleaned = cleaned.rstrip("/")
    return _redact_path_secret_segments(cleaned or "/")


def _redact_path_secret_segments(path: str) -> str:
    segments = []
    for segment in path.split("/"):
        if _looks_like_secret_path_segment(segment):
            segments.append("[REDACTED]")
        else:
            segments.append(redact_sensitive_text(segment))
    return "/".join(segments) or "/"


def _looks_like_secret_path_segment(segment: str) -> bool:
    if not segment:
        return False
    if re.fullmatch(
        r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        segment,
    ):
        return True
    if len(segment) < 24:
        return False
    if not re.fullmatch(r"[A-Za-z0-9_.=-]+", segment):
        return False
    has_alpha = bool(re.search(r"[A-Za-z]", segment))
    has_digit = bool(re.search(r"\d", segment))
    return has_alpha and has_digit


# 宽松同族合并：按特异性从高到低匹配，命中任一关键词归入规范类；未命中保持原样。
# 顺序关键：csrf 在 xss 前（跨站请求伪造 vs 跨站脚本）；command_injection 在 sqli 前；
# access_control 放最后作宽松兜底。
_VULN_TYPE_CATEGORY_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "command_injection",
        ("命令注入", "命令执行", "远程代码执行", "任意代码执行", "rce", "os command injection", "command injection"),
    ),
    ("sqli", ("sql注入", "sql 注入", "sql injection")),
    ("csrf", ("csrf", "xsrf", "跨站请求伪造")),
    (
        "xss",
        (
            "xss",
            "cross site scripting",
            "cross-site scripting",
            "cross site script",
            "跨站脚本",
            "跨站",
        ),
    ),
    ("ssrf", ("ssrf", "服务端请求伪造", "服务器端请求伪造", "server side request forgery")),
    ("open_redirect", ("url跳转", "url 跳转", "开放重定向", "任意重定向", "跳转漏洞", "open redirect")),
    ("sms_bombing", ("短信轰炸", "短信验证码轰炸")),
    ("weak_credential", ("弱口令", "弱密码", "默认口令", "默认密码", "弱凭据")),
    ("path_traversal", ("目录遍历", "路径遍历", "任意文件读取", "任意文件下载", "文件读取", "路径穿越", "path traversal")),
    ("information_disclosure", ("信息泄露", "数据泄露", "批量泄露", "敏感信息")),
    ("session_management", ("会话固定", "会话管理", "会话未失效", "sid未失效", "会话劫持", "session fixation")),
    ("file_upload", ("文件上传", "任意文件上传")),
    (
        "access_control",
        ("未授权", "越权", "认证绕过", "登录绕过", "权限绕过", "任意用户接管", "访问控制", "auth bypass", "access control"),
    ),
)


def _normalize_vuln_type(value: str | None) -> str:
    normalized = re.sub(r"\s+", " ", str(value or "").strip()).lower()
    for category, keywords in _VULN_TYPE_CATEGORY_KEYWORDS:
        if any(kw in normalized for kw in keywords):
            return category.upper()
    return normalized.upper()


def _rule_scope_value(
    finding: SRCReportFinding,
    explicit_rule_scope_key: str | None,
) -> str | None:
    if explicit_rule_scope_key is not None:
        return explicit_rule_scope_key
    if finding.bounty_rule_version_id is not None:
        return str(finding.bounty_rule_version_id)
    return None


def _dedup_summary(
    finding: SRCReportFinding,
    host: str,
    path: str,
    params: list[str],
    evidence_markers: list[str],
) -> str:
    parts = [
        f"title={redact_sensitive_text(finding.title)}",
        f"vuln_type={redact_sensitive_text(finding.vuln_type)}",
        f"host={host}",
        f"path={path}",
        f"params={','.join(params)}",
        f"evidence={','.join(evidence_markers)}",
        redact_sensitive_text(finding.description),
        redact_sensitive_text(finding.request_example),
        redact_sensitive_text(finding.suggested_steps),
    ]
    return _truncate(
        " ".join(part.strip() for part in parts if part.strip()),
        MAX_SUMMARY_CHARS,
    )


def _request_method(finding: SRCReportFinding) -> str | None:
    text = " ".join(
        part
        for part in [
            finding.request_example or "",
            finding.affected_endpoint or "",
        ]
        if part
    )
    match = re.search(
        r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b",
        text,
        re.I,
    )
    return match.group(1).upper() if match else None


def _business_object(path: str) -> str | None:
    parts = [part for part in path.split("/") if part]
    return parts[0][:200] if parts else None


def _marker_text(finding: SRCReportFinding) -> str:
    return _truncate(
        " ".join(
            part
            for part in [
                redact_sensitive_text(finding.title),
                redact_sensitive_text(finding.vuln_type),
                redact_sensitive_text(finding.description),
                redact_sensitive_text(finding.request_example),
                redact_sensitive_text(finding.suggested_steps),
            ]
            if part
        ),
        2000,
    )


def _evidence_markers(finding: SRCReportFinding) -> list[str]:
    text = _marker_text(finding).lower()
    markers = []
    marker_map = {
        "<script": "script-tag",
        "alert(": "alert-call",
        "select ": "sql-select",
        " union ": "sql-union",
        "../": "path-traversal",
        "redirect": "redirect",
        "authorization": "auth-header",
        "cookie": "cookie",
        "jwt": "jwt",
        "csrf": "csrf",
        "idor": "idor",
        "ssrf": "ssrf",
    }
    for token, marker in marker_map.items():
        if token in text:
            markers.append(marker)
    return sorted(set(markers))


def _payload_markers(finding: SRCReportFinding) -> list[str]:
    text = _marker_text(finding)
    markers = []
    for token in re.findall(r"[^\s]{3,120}", text):
        if any(
            symbol in token
            for symbol in ("<", ">", "'", '"', "=", "../", "%2f")
        ):
            markers.append(token[:120])
        if len(markers) >= 10:
            break
    return sorted(set(markers))


def _candidate_score(
    profile: SRCFindingDedupProfile,
    candidate: SRCFindingDedupProfile,
) -> float:
    score = 0.0
    if (
        profile.deterministic_fingerprint
        and profile.deterministic_fingerprint
        == candidate.deterministic_fingerprint
    ):
        score += 100.0
    if profile.normalized_path == candidate.normalized_path:
        score += 30.0
    if profile.parameter_names == candidate.parameter_names:
        score += 15.0
    elif set(profile.parameter_names or []) & set(
        candidate.parameter_names or []
    ):
        score += 8.0
    if set(profile.evidence_markers or []) & set(
        candidate.evidence_markers or []
    ):
        score += 10.0
    if set(profile.payload_markers or []) & set(
        candidate.payload_markers or []
    ):
        score += 5.0
    score += _cosine_similarity(
        profile.embedding_vector or [],
        candidate.embedding_vector or [],
    ) * 20.0
    return score


def _structured_duplicate_judgement(
    db: Session,
    profile: SRCFindingDedupProfile,
    candidates: list[SRCFindingDedupProfile],
) -> DuplicateJudgement:
    same = [
        candidate
        for candidate in candidates
        if profile.deterministic_fingerprint
        and profile.deterministic_fingerprint
        == candidate.deterministic_fingerprint
    ]
    if same:
        return DuplicateJudgement(
            duplicate_result="same_vulnerability",
            confidence="medium",
            reason=(
                "Deterministic dedup fingerprint matched a prior "
                "candidate."
            ),
            original_finding_id=_earliest_candidate_finding_id(
                db,
                [candidate.finding_id for candidate in same],
            ),
        )
    return DuplicateJudgement(
        duplicate_result="distinct",
        confidence="medium",
        reason=(
            "Structured host, path, parameters, evidence, or "
            "vulnerability type differ."
        ),
        original_finding_id=None,
    )


def _same_instance_guarded_candidates(
    profile: SRCFindingDedupProfile,
    candidates: list[SRCFindingDedupProfile],
) -> list[SRCFindingDedupProfile]:
    profile_params = set(profile.parameter_names or [])
    return [
        candidate
        for candidate in candidates
        if candidate.normalized_path == profile.normalized_path
        and set(candidate.parameter_names or []) == profile_params
    ]


def _earliest_candidate_finding_id(
    db: Session,
    finding_ids: list[int],
) -> int | None:
    if not finding_ids:
        return None
    rows = (
        db.query(SRCReportFinding, SRCReport)
        .join(SRCReport, SRCReport.id == SRCReportFinding.report_id)
        .filter(SRCReportFinding.id.in_(finding_ids))
        .all()
    )
    if not rows:
        return None

    rows.sort(
        key=lambda row: (
            row[1].submitted_at or row[1].created_at or datetime.max,
            row[1].id or 0,
            row[0].id or 0,
        )
    )
    return rows[0][0].id


def _build_dedup_prompt(
    db: Session,
    finding: SRCReportFinding,
    profile: SRCFindingDedupProfile,
    candidates: list[SRCFindingDedupProfile],
) -> str:
    candidate_payload = []
    for candidate in candidates:
        candidate_payload.append(
            {
                "finding_id": candidate.finding_id,
                "submitted_at": _submitted_at_for_prompt(
                    db,
                    candidate.finding_id,
                ),
                "asset_host": candidate.asset_host,
                "normalized_path": candidate.normalized_path,
                "parameter_names": candidate.parameter_names or [],
                "vuln_type": candidate.vuln_type,
                "evidence_markers": candidate.evidence_markers or [],
                "payload_markers": candidate.payload_markers or [],
                "dedup_summary": _truncate(
                    redact_sensitive_text(candidate.dedup_summary),
                    MAX_PROMPT_SUMMARY_CHARS,
                ),
            }
        )

    payload = {
        "instruction": (
            "Decide whether the new finding is exactly the same vulnerability "
            "instance as one candidate. Same vuln type on a different "
            "host/path/parameter is distinct. Return only JSON."
        ),
        "allowed_duplicate_result_values": sorted(ALLOWED_DUPLICATE_RESULTS),
        "new_finding": {
            "finding_id": finding.id,
            "asset_host": profile.asset_host,
            "normalized_path": profile.normalized_path,
            "parameter_names": profile.parameter_names or [],
            "vuln_type": profile.vuln_type,
            "evidence_markers": profile.evidence_markers or [],
            "payload_markers": profile.payload_markers or [],
            "dedup_summary": _truncate(
                redact_sensitive_text(profile.dedup_summary),
                MAX_PROMPT_SUMMARY_CHARS,
            ),
        },
        "candidates": candidate_payload,
        "return_json_schema": {
            "duplicate_result": (
                "same_vulnerability|related_but_distinct|distinct|"
                "insufficient_evidence"
            ),
            "confidence": "high|medium|low",
            "reason": "short string",
            "original_finding_id": (
                "integer candidate finding_id when duplicate, otherwise null"
            ),
        },
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def _submitted_at_for_prompt(db: Session, finding_id: int) -> str | None:
    row = (
        db.query(SRCReport.submitted_at)
        .join(SRCReportFinding, SRCReportFinding.report_id == SRCReport.id)
        .filter(SRCReportFinding.id == finding_id)
        .first()
    )
    submitted_at = row[0] if row else None
    return submitted_at.isoformat() if submitted_at else None


def _finding_report(
    db: Session,
    finding: SRCReportFinding,
) -> SRCReport | None:
    if getattr(finding, "report", None) is not None:
        return finding.report
    return (
        db.query(SRCReport)
        .filter(SRCReport.id == finding.report_id)
        .first()
    )


def _local_embedding_vector(text: str) -> list[float]:
    buckets = [0.0] * EMBEDDING_DIMENSIONS
    for token in re.findall(r"[a-zA-Z0-9_./:-]{3,}", text.lower())[:500]:
        idx = int(_sha256(token)[:8], 16) % EMBEDDING_DIMENSIONS
        buckets[idx] += 1.0
    norm = sum(value * value for value in buckets) ** 0.5 or 1.0
    return [round(value / norm, 6) for value in buckets]


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(left * right for left, right in zip(a, b))


def _clamp_limit(limit: int) -> int:
    try:
        parsed = int(limit)
    except (TypeError, ValueError):
        parsed = 10
    return min(max(parsed, 1), 50)


def _ai_timeout_seconds() -> int:
    try:
        value = int(get_setting("chat_claude_timeout", "180"))
    except (TypeError, ValueError):
        value = 180
    return min(max(value, 1), 600)


def _int_or_none(value: Any) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _stable_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    )


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _truncate(value: str, limit: int) -> str:
    return str(value or "")[:limit]
