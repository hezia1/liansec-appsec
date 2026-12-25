"""Provider-neutral SRC report/finding status derivation.

All status field values use Chinese labels as canonical constants.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Iterable

from sqlalchemy.orm import Session

from backend.db.models import BountyEvaluation, SRCReport, SRCReportFinding

# ── severity rank ──────────────────────────────────────────────
SEVERITY_RANK = {
    "严重": 5, "CRITICAL": 5,
    "高危": 4, "HIGH": 4,
    "中危": 3, "MEDIUM": 3,
    "低危": 2, "LOW": 2,
    "提示": 1, "INFO": 1, "INFORMATIONAL": 1,
}

# ── review_status (finding 审核状态) ────────────────────────────
REVIEW_PENDING = "待审核"
REVIEW_PENDING_REVIEW = "待复核"
REVIEW_CONFIRMED = "已确认"
REVIEW_REJECTED = "已驳回"
REVIEW_FIXED = "已修复"
REVIEW_PARTIAL = "部分确认"

PENDING_REVIEW_STATUSES = {REVIEW_PENDING, REVIEW_PENDING_REVIEW}

# ── liansec_finding_status (finding 聚合展示状态) ─────────────────
FINDING_EXTRACTED = "已提取"
FINDING_PENDING_VERIFY = "待验证"
FINDING_VERIFYING = "验证中"
FINDING_REPRODUCED = "已复现"
FINDING_FALSE_POSITIVE = "误报"
FINDING_DUPLICATE = "重复"
FINDING_UNSUPPORTED = "不支持"
FINDING_ERROR = "错误"
FINDING_FIXED = "已修复"

TERMINAL_FINDING_STATUSES = {
    FINDING_DUPLICATE,
    FINDING_FALSE_POSITIVE,
    FINDING_REPRODUCED,
    FINDING_UNSUPPORTED,
    FINDING_ERROR,
    FINDING_FIXED,
}

FINDING_STATUS_KEYS = (
    FINDING_EXTRACTED,
    FINDING_PENDING_VERIFY,
    FINDING_VERIFYING,
    FINDING_REPRODUCED,
    FINDING_FALSE_POSITIVE,
    FINDING_DUPLICATE,
    FINDING_UNSUPPORTED,
    FINDING_ERROR,
    FINDING_FIXED,
)

# ── verify_result (finding 验证结果) ─────────────────────────────
VERIFY_REPRODUCED = "已复现"
VERIFY_FAILED = "验证失败"
VERIFY_BLOCKED = "已阻断"
VERIFY_RUNNING = "验证中"
VERIFY_TASK_ERROR = "任务异常"
VERIFY_UNCERTAIN = "不确定"

# ── periodic_result (finding 管线判定) ──────────────────────────
PERIODIC_VALID = "有效"
PERIODIC_FALSE_POSITIVE = "误报"
PERIODIC_UNSUPPORTED = "不支持"
PERIODIC_ERROR = "错误"
PERIODIC_DUPLICATE = "重复"

# ── periodic_status (finding 管线阶段状态) ──────────────────────
PERIODIC_PENDING_VERIFICATION = "待验证"
PERIODIC_VERIFIED = "已验证"

# ── liansec_status (report 聚合展示状态) ──────────────────────────
REPORT_NEW = "新报告"
REPORT_NEEDS_VERIFY = "待验证"
REPORT_VERIFYING = "验证中"
REPORT_VERIFIED = "已验证"
REPORT_DUPLICATE = "重复"
REPORT_FALSE_POSITIVE = "误报"
REPORT_ERROR = "错误"
REPORT_HISTORICAL = "历史"

TERMINAL_REPORT_STATUSES = {REPORT_VERIFIED, REPORT_DUPLICATE, REPORT_FALSE_POSITIVE}
REFRESH_PRESERVE_STATUSES = {REPORT_NEW, REPORT_HISTORICAL, REPORT_NEEDS_VERIFY}

# ── parse_status (report 解析状态) ──────────────────────────────
PARSE_PENDING = "待解析"
PARSE_RUNNING = "解析中"
PARSE_COMPLETED = "已完成"
PARSE_FAILED = "失败"

# ── external state groups ──────────────────────────────────────
HISTORICAL_STATE_GROUPS = {
    "已确认",
    "重复",
    "历史",
    "提示",
    "已关闭-无效",
    "已关闭-已解决",
    "confirmed",
    "duplicate",
    "historical",
    "informational",
    "closed_invalid",
    "closed_resolved",
}

# ── helpers ────────────────────────────────────────────────────


def normalize_severity(value: str | None) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    normalized = text.upper()
    if normalized == "INFORMATIONAL":
        return "提示"
    return normalized


def _highest(values: Iterable[str | None]) -> str | None:
    severities = [normalize_severity(v) for v in values]
    severities = [s for s in severities if s in SEVERITY_RANK]
    if not severities:
        return None
    return max(severities, key=lambda s: SEVERITY_RANK.get(s, 0))


# ── status derivation ──────────────────────────────────────────


def derive_liansec_finding_status(
    verify_result: str | None,
    dedup_status: str | None,
    review_status: str | None,
    periodic_result: str | None = None,
) -> str:
    """Derive canonical liansec_finding_status from raw fields.

    ``periodic_result`` is checked first (it is set explicitly by the pipeline)
    to prevent later recomputes from overriding terminal pipeline decisions.
    """
    dedup = str(dedup_status or "").strip()
    if dedup in {FINDING_DUPLICATE, "duplicate"}:
        return FINDING_DUPLICATE

    review = str(review_status or "").strip()
    if review in {REVIEW_REJECTED, "rejected"}:
        return FINDING_FALSE_POSITIVE
    if review in {REVIEW_FIXED, "fixed"}:
        return FINDING_FIXED

    # periodic_result has highest priority after review_status overrides
    pr = str(periodic_result or "").strip()
    if pr in {PERIODIC_UNSUPPORTED, "unsupported"}:
        return FINDING_UNSUPPORTED
    if pr in {PERIODIC_FALSE_POSITIVE, "false_positive"}:
        return FINDING_FALSE_POSITIVE
    if pr in {PERIODIC_ERROR, "error"}:
        return FINDING_ERROR
    if pr in {PERIODIC_DUPLICATE, "duplicate"}:
        return FINDING_DUPLICATE

    verify = str(verify_result or "").strip()
    if verify in {VERIFY_RUNNING, "running"}:
        return FINDING_VERIFYING
    if verify in {VERIFY_REPRODUCED, "reproduced"}:
        return FINDING_REPRODUCED
    if verify in {VERIFY_FAILED, "failed", VERIFY_BLOCKED, "blocked"}:
        return FINDING_FALSE_POSITIVE
    if verify in {VERIFY_UNCERTAIN, "uncertain"}:
        return FINDING_UNSUPPORTED
    if verify in {VERIFY_TASK_ERROR, "task_error", "error"}:
        return FINDING_ERROR

    # Legacy English fallback values (will be removed after migration)
    if review in {"pending", "pending_verify", "pending_review", REVIEW_PENDING, REVIEW_PENDING_REVIEW, FINDING_PENDING_VERIFY}:
        return FINDING_PENDING_VERIFY

    return FINDING_EXTRACTED


def update_finding_status(finding: SRCReportFinding) -> str:
    status = derive_liansec_finding_status(
        finding.verify_result,
        finding.dedup_status,
        finding.review_status,
        finding.periodic_result,
    )
    finding.liansec_finding_status = status
    return status


def _evaluation_severities(
    findings: list[SRCReportFinding],
    evaluation_map: dict[int, BountyEvaluation],
) -> tuple[str | None, str | None]:
    final_values: list[str | None] = []
    evaluated_values: list[str | None] = []
    for finding in findings:
        evaluation_id = finding.latest_bounty_evaluation_id
        evaluation = evaluation_map.get(evaluation_id) if evaluation_id else None
        if evaluation is None:
            continue
        final_values.append(evaluation.final_severity)
        evaluated_values.append(evaluation.recommended_severity)

    final = _highest(final_values)
    if final:
        return final, "final"

    evaluated = _highest(evaluated_values)
    if evaluated:
        return evaluated, "evaluated"

    return None, None


def derive_display_severity(
    report: SRCReport,
    findings: list[SRCReportFinding],
    evaluation_map: dict[int, BountyEvaluation] | None = None,
) -> tuple[str, str]:
    evaluated, evaluated_source = _evaluation_severities(
        findings, evaluation_map or {}
    )
    if evaluated:
        return evaluated, evaluated_source or "evaluated"

    extracted = _highest(finding.severity for finding in findings)
    if extracted:
        return extracted, "extracted"

    src = _highest([report.external_severity])
    if src:
        return src, "src"

    return "unknown", "none"


def _load_evaluation_map(
    db: Session, findings: list[SRCReportFinding],
) -> dict[int, BountyEvaluation]:
    evaluation_ids = {
        f.latest_bounty_evaluation_id
        for f in findings
        if f.latest_bounty_evaluation_id
    }
    if not evaluation_ids:
        return {}
    evaluations = (
        db.query(BountyEvaluation)
        .filter(BountyEvaluation.id.in_(evaluation_ids))
        .all()
    )
    return {e.id: e for e in evaluations}


def derive_report_status(
    report: SRCReport,
    finding_statuses: list[str],
) -> str:
    ps = str(report.parse_status or "").strip()
    if ps in {PARSE_FAILED, "failed"}:
        return REPORT_ERROR
    if ps in {PARSE_PENDING, "pending", PARSE_RUNNING, "running"}:
        return REPORT_NEW

    external_state_group = str(report.external_state_group or "").strip()
    if not finding_statuses:
        if external_state_group in HISTORICAL_STATE_GROUPS:
            return REPORT_HISTORICAL
        return REPORT_NEEDS_VERIFY

    counts = Counter(finding_statuses)
    total = len(finding_statuses)

    if counts.get(FINDING_DUPLICATE, 0) + counts.get("duplicate", 0) == total:
        return REPORT_DUPLICATE
    if counts.get(FINDING_FALSE_POSITIVE, 0) + counts.get("false_positive", 0) == total:
        return REPORT_FALSE_POSITIVE
    if counts.get(FINDING_VERIFYING, 0) + counts.get("verifying", 0):
        return REPORT_VERIFYING
    if counts.get(FINDING_PENDING_VERIFY, 0) + counts.get("pending_verify", 0) \
            or counts.get(FINDING_EXTRACTED, 0) + counts.get("extracted", 0):
        return REPORT_NEEDS_VERIFY

    terminal_count = sum(
        counts.get(s, 0)
        for s in TERMINAL_FINDING_STATUSES | {"false_positive", "unsupported", "reproduced", "duplicate", "error", "fixed"}
    )
    if terminal_count == total:
        return REPORT_VERIFIED

    if external_state_group in HISTORICAL_STATE_GROUPS:
        return REPORT_HISTORICAL
    return REPORT_NEEDS_VERIFY


def _sync_stale_verify_from_vuln_test(db: Session, findings: list[SRCReportFinding]) -> None:
    """Fix findings stuck at 验证中 whose VulnTest already reached a terminal state."""
    stuck_ids = [
        f.vuln_test_id
        for f in findings
        if f.vuln_test_id and str(f.verify_result or "") in ("验证中", "running")
    ]
    if not stuck_ids:
        return
    from backend.db.models import VulnTest
    vuln_tests = {
        vt.id: vt
        for vt in db.query(VulnTest).filter(
            VulnTest.id.in_(stuck_ids),
            VulnTest.status.in_(["completed", "failed", "timeout", "cancelled"]),
        ).all()
    }
    for f in findings:
        vt = vuln_tests.get(f.vuln_test_id) if f.vuln_test_id else None
        if vt is None:
            continue
        if vt.status in ("failed", "timeout"):
            f.verify_result = "任务异常"
            f.periodic_result = "错误"
            f.periodic_status = "已验证"
            f.liansec_finding_status = "错误"
        elif vt.status == "cancelled":
            f.verify_result = "验证失败"
            f.periodic_result = "误报"
            f.periodic_status = "已验证"


def recompute_report_status(db: Session, report: SRCReport) -> SRCReport:
    previous_status = report.liansec_status
    first_seen_was_missing = report.first_seen_at is None
    findings = db.query(SRCReportFinding).filter_by(report_id=report.id).all()
    _sync_stale_verify_from_vuln_test(db, findings)
    finding_statuses = [update_finding_status(f) for f in findings]
    next_status = derive_report_status(report, finding_statuses)

    if report.liansec_status in TERMINAL_REPORT_STATUSES \
            and next_status in REFRESH_PRESERVE_STATUSES:
        next_status = report.liansec_status

    severity, source = derive_display_severity(
        report, findings, _load_evaluation_map(db, findings),
    )
    report.liansec_status = next_status
    report.display_severity = severity
    report.display_severity_source = source
    if report.first_seen_at is None:
        report.first_seen_at = report.created_at or datetime.utcnow()
    if report.is_new is None:
        report.is_new = next_status == REPORT_NEW
    elif (
        next_status == REPORT_NEW
        and report.is_new is False
        and first_seen_was_missing
        and previous_status in {None, REPORT_NEW, "new"}
    ):
        report.is_new = True
    report.last_status_recomputed_at = datetime.utcnow()
    return report


def recompute_reports_by_ids(
    db: Session, report_ids: Iterable[int | None],
) -> None:
    ids = sorted({int(rid) for rid in report_ids if rid})
    if not ids:
        return
    reports = db.query(SRCReport).filter(SRCReport.id.in_(ids)).all()
    reports_by_id = {r.id: r for r in reports}
    for rid in ids:
        report = reports_by_id.get(rid)
        if report is not None:
            recompute_report_status(db, report)
