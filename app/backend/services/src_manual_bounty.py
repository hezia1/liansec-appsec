"""Bounty evaluation after an operator review; independent of penetration execution."""
import logging
logger=logging.getLogger(__name__)

def _trigger_bounty_for_finding(db, finding) -> None:
    """Trigger bounty evaluation once a SRC finding is confirmed reproducible."""
    try:
        from backend.db.models import SRCPeriodicTask, SRCReport
        from backend.services.bounty_evaluation import (
            evaluate_src_findings_for_rule,
            is_bounty_evaluable_finding,
        )

        report = db.query(SRCReport).filter_by(id=finding.report_id).first()
        if not report or not report.periodic_task_id:
            return
        task = db.query(SRCPeriodicTask).filter_by(id=report.periodic_task_id).first()
        if not task or not task.bounty_enabled or not task.bounty_rule_version_id:
            return
        if not is_bounty_evaluable_finding(finding):
            return

        evaluate_src_findings_for_rule(db, [finding], task.bounty_rule_version_id)
        logger.info("Bounty evaluated for finding %d after manual confirmation", finding.id)
    except Exception:
        logger.warning("Bounty evaluation failed for finding %d", finding.id, exc_info=True)
