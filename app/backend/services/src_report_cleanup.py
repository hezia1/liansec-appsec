"""Cleanup helpers for SRC report reparsing."""

from sqlalchemy.orm import Session

from backend.db.models import (
    BountyEvaluation,
    SRCExternalAction,
    SRCFindingDedupProfile,
    SRCReportFinding,
)


def clear_src_report_findings_for_reparse(db: Session, report_id: int) -> int:
    """Delete current findings and dependent generated rows before reparsing.

    Reparse creates a new finding generation for the report body currently
    stored on ``SRCReport.raw_text``. Any old finding rows for the same report
    must be removed, otherwise stale findings keep influencing report status,
    display severity, dedup provenance, and external action drafts.
    """
    finding_ids = [
        row[0]
        for row in (
            db.query(SRCReportFinding.id)
            .filter_by(report_id=report_id)
            .all()
        )
    ]
    if not finding_ids:
        return 0

    evaluation_ids = [
        row[0]
        for row in (
            db.query(BountyEvaluation.id)
            .filter(BountyEvaluation.finding_id.in_(finding_ids))
            .all()
        )
    ]

    db.query(SRCReportFinding).filter(
        SRCReportFinding.dedup_of_finding_id.in_(finding_ids)
    ).update({"dedup_of_finding_id": None}, synchronize_session=False)
    db.query(BountyEvaluation).filter(
        BountyEvaluation.duplicate_of_finding_id.in_(finding_ids)
    ).update({"duplicate_of_finding_id": None}, synchronize_session=False)
    db.query(SRCReportFinding).filter(
        SRCReportFinding.id.in_(finding_ids)
    ).update({"latest_bounty_evaluation_id": None}, synchronize_session=False)
    if evaluation_ids:
        db.query(SRCReportFinding).filter(
            SRCReportFinding.latest_bounty_evaluation_id.in_(evaluation_ids)
        ).update(
            {"latest_bounty_evaluation_id": None},
            synchronize_session=False,
        )

    db.query(SRCExternalAction).filter(
        SRCExternalAction.finding_id.in_(finding_ids)
    ).delete(synchronize_session=False)
    db.query(SRCFindingDedupProfile).filter(
        SRCFindingDedupProfile.finding_id.in_(finding_ids)
    ).delete(synchronize_session=False)
    db.query(BountyEvaluation).filter(
        BountyEvaluation.finding_id.in_(finding_ids)
    ).delete(synchronize_session=False)
    db.query(SRCReportFinding).filter(
        SRCReportFinding.id.in_(finding_ids)
    ).delete(synchronize_session="fetch")

    return len(finding_ids)
