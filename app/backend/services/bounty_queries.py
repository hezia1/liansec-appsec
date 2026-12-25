"""Read effective rules and evaluations for periodic and imported reports."""
from sqlalchemy.orm import Session
from backend.db.models import BountyEvaluation, BountyScoringRuleVersion, SRCReportFinding


def has_active_effective_bounty_rule(
    db: Session,
    findings: list[SRCReportFinding],
    fallback_rule_version_id: int | None,
) -> bool:
    rule_ids = {
        rule_id
        for rule_id in (
            finding.bounty_rule_version_id or fallback_rule_version_id
            for finding in findings
        )
        if rule_id is not None
    }
    if not rule_ids:
        return False
    return (
        db.query(BountyScoringRuleVersion.id)
        .filter(
            BountyScoringRuleVersion.id.in_(rule_ids),
            BountyScoringRuleVersion.status == "active",
        )
        .first()
        is not None
    )


def latest_evaluation_map(
    db: Session,
    findings: list[SRCReportFinding],
) -> dict[int, BountyEvaluation]:
    evaluation_ids = [
        finding.latest_bounty_evaluation_id
        for finding in findings
        if finding.latest_bounty_evaluation_id
    ]
    if not evaluation_ids:
        return {}
    evaluations = (
        db.query(BountyEvaluation)
        .filter(BountyEvaluation.id.in_(evaluation_ids))
        .all()
    )
    return {evaluation.id: evaluation for evaluation in evaluations}
