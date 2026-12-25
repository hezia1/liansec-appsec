"""SRC finding bounty evaluation API."""

from decimal import Decimal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.core.audit import audit_logger
from backend.core.auth import get_current_user
from backend.core.database import get_db
from backend.db.models import (
    BountyEvaluation,
    BountyScoringRuleVersion,
    ProjectMember,
    SRCReport,
    SRCReportFinding,
    User,
)
from backend.services.bounty_evaluation import (
    clear_unverified_bounty_links,
    evaluate_src_findings_for_rule,
    is_bounty_evaluable_finding,
    override_evaluation,
)
from backend.services.src_report_status import recompute_reports_by_ids


router = APIRouter(prefix="/api/src-findings", tags=["src-findings"])


class BountyOverrideRequest(BaseModel):
    evaluation_id: int
    final_severity: str | None = None
    final_bounty_amount: Decimal | int | str | None = None
    final_eligibility_result: str | None = None
    final_operator_reply: str | None = None
    reason: str | None = None


class BountyBatchReevaluateRequest(BaseModel):
    finding_ids: list[int]


@router.post("/reevaluate-bounty")
async def batch_reevaluate_src_findings_bounty(
    body: BountyBatchReevaluateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Re-evaluate selected SRC findings against effective bounty rules."""
    finding_ids = list(dict.fromkeys(body.finding_ids))
    if not finding_ids:
        raise HTTPException(status_code=400, detail="finding_ids is required")

    evaluation_ids: list[int] = []
    selected_findings: list[SRCReportFinding] = []
    affected_report_ids: set[int] = set()
    skipped_unverified = 0
    skipped_no_rule = 0

    for finding_id in finding_ids:
        finding, report = _finding_and_report(db, finding_id)
        _require_src_write(db, user, report)
        selected_findings.append(finding)
        affected_report_ids.add(report.id)

        if not is_bounty_evaluable_finding(finding):
            skipped_unverified += 1
            continue

        rule_version_id = _effective_rule_version_id(db, report, finding)
        if not _has_active_rule_version(db, rule_version_id):
            skipped_no_rule += 1
            continue

        evaluations = evaluate_src_findings_for_rule(
            db,
            [finding],
            rule_version_id,
        )
        evaluation_ids.extend(evaluation.id for evaluation in evaluations)

    clear_unverified_bounty_links(db, selected_findings)
    recompute_reports_by_ids(db, affected_report_ids)
    db.commit()

    audit_logger.log(
        action="src_finding.bounty_reevaluate_batch",
        user=user,
        resource_type="src_report_finding",
        resource_id=",".join(str(finding_id) for finding_id in finding_ids[:20]),
        details={
            "selected": len(finding_ids),
            "evaluated": len(evaluation_ids),
            "skipped_unverified": skipped_unverified,
            "skipped_no_rule": skipped_no_rule,
        },
    )

    return {
        "evaluated": len(evaluation_ids),
        "evaluation_ids": evaluation_ids,
        "skipped_unverified": skipped_unverified,
        "skipped_no_rule": skipped_no_rule,
    }


@router.post("/{finding_id}/reevaluate-bounty")
async def reevaluate_src_finding_bounty(
    finding_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Re-evaluate one SRC finding against its bounty scoring rule."""
    finding, report = _finding_and_report(db, finding_id)
    _require_src_write(db, user, report)

    if not is_bounty_evaluable_finding(finding):
        raise HTTPException(
            status_code=400,
            detail="Bounty evaluation requires a verified vulnerability",
        )

    rule_version_id = _effective_rule_version_id(db, report, finding)
    _require_active_rule_version(db, rule_version_id)

    evaluations = evaluate_src_findings_for_rule(
        db,
        [finding],
        rule_version_id,
        # 手动单条重评 = 按当前规则重算：清空该漏洞的人工赏金覆盖，
        # 让新规则的建议结果可见；并绕过幂等缓存强制重跑评估
        inherit_operator_override=False,
        force_recompute=True,
    )
    if not evaluations:
        raise HTTPException(
            status_code=400,
            detail="No active bounty rule version available for finding",
        )

    recompute_reports_by_ids(db, [report.id])
    db.commit()
    evaluation = evaluations[0]
    db.refresh(evaluation)

    audit_logger.log(
        action="src_finding.bounty_reevaluate",
        user=user,
        resource_type="src_report_finding",
        resource_id=str(finding.id),
        details={"report_id": report.id, "evaluation_id": evaluation.id},
    )

    return _evaluation_to_dict(evaluation)


@router.post("/{finding_id}/override-bounty")
async def override_src_finding_bounty(
    finding_id: int,
    body: BountyOverrideRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Override the latest bounty evaluation for one SRC finding."""
    finding, report = _finding_and_report(db, finding_id)
    _require_src_write(db, user, report)

    evaluation = _latest_evaluation(db, finding)
    if evaluation is None:
        raise HTTPException(
            status_code=400,
            detail="No bounty evaluation exists for this finding",
        )
    if body.evaluation_id != evaluation.id:
        raise HTTPException(
            status_code=409,
            detail="Bounty evaluation has changed; reload before overriding",
        )

    evaluation = override_evaluation(
        db,
        evaluation,
        user,
        final_severity=body.final_severity,
        final_bounty_amount=body.final_bounty_amount,
        final_eligibility_result=body.final_eligibility_result,
        final_operator_reply=body.final_operator_reply,
        reason=body.reason,
    )
    recompute_reports_by_ids(db, [report.id])
    db.commit()
    db.refresh(evaluation)

    audit_logger.log(
        action="src_finding.bounty_override",
        user=user,
        resource_type="src_report_finding",
        resource_id=str(finding.id),
        details={
            "report_id": report.id,
            "evaluation_id": evaluation.id,
            "reason": body.reason,
        },
    )

    return _evaluation_to_dict(evaluation)



def _effective_rule_version_id(db, report, finding) -> int | None:
    """评估版本解析:漏洞 → 周期任务当前绑定 → 报告快照。

    任务绑定优先于报告快照——任务升级规则版本后，手动重评应按新规则计算。
    """
    if finding.bounty_rule_version_id:
        return finding.bounty_rule_version_id
    if report.periodic_task_id:
        from backend.db.models import SRCPeriodicTask

        task = (
            db.query(SRCPeriodicTask)
            .filter_by(id=report.periodic_task_id)
            .first()
        )
        if task is not None and task.bounty_rule_version_id:
            return task.bounty_rule_version_id
    return report.bounty_rule_version_id

def _finding_and_report(
    db: Session,
    finding_id: int,
) -> tuple[SRCReportFinding, SRCReport]:
    finding = db.query(SRCReportFinding).filter_by(id=finding_id).first()
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    report = db.query(SRCReport).filter_by(id=finding.report_id).first()
    if report is None:
        raise HTTPException(status_code=404, detail="SRC report not found")
    return finding, report


def _require_src_write(db: Session, user: User, report: SRCReport) -> None:
    if user.role == "admin":
        return

    if report.project_id is None:
        if report.created_by == user.id:
            return
        raise HTTPException(
            status_code=403,
            detail=(
                "Only the projectless report owner or admin can evaluate "
                "bounty"
            ),
        )

    membership = (
        db.query(ProjectMember)
        .filter_by(project_id=report.project_id, user_id=user.id)
        .first()
    )
    if membership and membership.role in ("owner", "editor"):
        return
    raise HTTPException(
        status_code=403,
        detail="Requires project owner/editor or admin to evaluate bounty",
    )


def _evaluation_to_dict(evaluation: BountyEvaluation) -> dict:
    return {
        "id": evaluation.id,
        "finding_id": evaluation.finding_id,
        "rule_version_id": evaluation.rule_version_id,
        "status": evaluation.status,
        "eligibility_result": evaluation.eligibility_result,
        "recommended_severity": evaluation.recommended_severity,
        "recommended_bounty_amount": _money(evaluation.recommended_bounty_amount),
        "bounty_currency": evaluation.bounty_currency,
        "duplicate_result": evaluation.duplicate_result,
        "duplicate_confidence": evaluation.duplicate_confidence,
        "duplicate_of_finding_id": evaluation.duplicate_of_finding_id,
        "operator_reply": evaluation.operator_reply,
        "evaluation_confidence": evaluation.evaluation_confidence,
        "final_severity": evaluation.final_severity,
        "final_bounty_amount": _money(evaluation.final_bounty_amount),
        "final_eligibility_result": evaluation.final_eligibility_result,
        "final_operator_reply": evaluation.final_operator_reply,
        "override_reason": evaluation.override_reason,
        "overridden_by": evaluation.overridden_by,
        "overridden_at": (
            evaluation.overridden_at.isoformat()
            if evaluation.overridden_at
            else None
        ),
        "evaluated_at": (
            evaluation.evaluated_at.isoformat() if evaluation.evaluated_at else None
        ),
    }


def _latest_evaluation(
    db: Session,
    finding: SRCReportFinding,
) -> BountyEvaluation | None:
    if finding.latest_bounty_evaluation_id:
        evaluation = (
            db.query(BountyEvaluation)
            .filter_by(id=finding.latest_bounty_evaluation_id)
            .first()
        )
        if evaluation is not None:
            return evaluation
    return (
        db.query(BountyEvaluation)
        .filter_by(finding_id=finding.id)
        .order_by(BountyEvaluation.id.desc())
        .first()
    )


def _require_active_rule_version(
    db: Session,
    rule_version_id: int | None,
) -> None:
    if not _has_active_rule_version(db, rule_version_id):
        raise HTTPException(
            status_code=400,
            detail="Bounty rule version must exist and be active",
        )


def _has_active_rule_version(
    db: Session,
    rule_version_id: int | None,
) -> bool:
    if rule_version_id is None:
        return False
    return (
        db.query(BountyScoringRuleVersion.id)
        .filter_by(id=rule_version_id, status="active")
        .first()
        is not None
    )


def _money(value) -> float | None:
    return float(value) if value is not None else None
