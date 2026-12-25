"""Celery task for async report AI assessment.

Two-stage pipeline:
  Stage 1: SCA Denoise (batch VPR classification)
  Stage 2: Admission Verdict (deployment context + denoise results)
"""

import json
import logging
from datetime import datetime

from backend.core.celery_app import celery_app
from backend.core.database import SessionLocal
from backend.core.trace_context import (
    new_trace_id,
    reset_trace_id,
    set_trace_id,
)
from backend.db.models import ImportedReport, ImportedFinding
from backend.services.sca_denoise import denoise_sca_batch, BATCH_SIZE

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="report_analyze", soft_time_limit=1800, time_limit=1860)
def report_analyze_task(
    self,
    report_id: int,
    deployment_context: dict | None = None,
    trace_id: str | None = None,
):
    """Run two-stage AI assessment on an imported report.

    Stage 1: SCA denoise (reuse denoise_sca_batch)
    Stage 2: Admission verdict (with deployment context)

    Args:
        trace_id: Optional upstream trace_id (Invariant #13). Defaults to
            None so legacy queued jobs still run.
    """
    # Invariant #13: set + reset ContextVar per task body.
    _trace_token = set_trace_id(trace_id or new_trace_id())
    db = SessionLocal()
    try:
        report = db.query(ImportedReport).filter_by(id=report_id).first()
        if not report:
            logger.error(f"Report {report_id} not found")
            return

        report.analyze_status = "running"
        report.analyze_progress = 5
        db.commit()

        # Load findings
        findings = db.query(ImportedFinding).filter_by(report_id=report_id).all()
        if not findings:
            report.analyze_status = "completed"
            report.analyze_progress = 100
            report.ai_verdict = "APPROVE"
            report.ai_assessment = json.dumps({
                "verdict": "APPROVE",
                "summary": "无漏洞发现。",
                "risk_level": "low",
            })
            db.commit()
            return

        findings_dicts = [
            {
                "cve_id": f.cve_id or "",
                "severity": f.severity or "MEDIUM",
                "package_name": f.package_name or "",
                "package_version": f.package_version or "",
                "fix_version": f.fix_version or "",
                "description": (f.description or "")[:200],
                "title": f.title or "",
            }
            for f in findings
        ]

        # Build context
        context = {"source": report.source, "filename": report.filename}
        if report.raw_data:
            try:
                raw = json.loads(report.raw_data)
                if "metadata" in raw:
                    context["artifact_metadata"] = raw["metadata"]
            except (json.JSONDecodeError, TypeError):
                pass
        if deployment_context:
            context["deployment_context"] = deployment_context

        # ── Stage 1: SCA Denoise ──
        _update_progress(self, report, db, 5, "Stage 1: SCA 降噪分析")
        logger.info(f"Report {report_id}: Stage 1 denoise for {len(findings_dicts)} findings")

        project_context = {
            "project_name": context.get("artifact_metadata", {}).get("component_name", report.filename),
            "language": _detect_language(findings_dicts),
        }

        vuln_summaries = [
            {
                "index": i,
                "cve_id": f["cve_id"],
                "severity": f["severity"],
                "package": f["package_name"],
                "version": f["package_version"],
                "fix_version": f["fix_version"],
                "description": f["description"],
            }
            for i, f in enumerate(findings_dicts)
        ]

        # Batch denoise
        all_results = []
        total_batches = (len(vuln_summaries) + BATCH_SIZE - 1) // BATCH_SIZE
        for batch_idx, batch_start in enumerate(range(0, len(vuln_summaries), BATCH_SIZE)):
            batch = vuln_summaries[batch_start:batch_start + BATCH_SIZE]
            batch_num = batch_idx + 1

            _update_progress(
                self, report, db,
                5 + int(75 * batch_num / total_batches),
                f"Stage 1: 降噪批次 {batch_num}/{total_batches}",
            )

            try:
                batch_results = denoise_sca_batch(batch, project_context)
                all_results.extend(batch_results)
            except Exception as e:
                logger.warning(f"Report {report_id}: denoise batch {batch_num} failed: {e}")
                for item in batch:
                    all_results.append({"index": item["index"], "priority": "P2", "reason": "denoise failed"})

        # Apply denoise results to findings
        priority_map = {}
        reason_map = {}
        for r in all_results:
            if isinstance(r, dict):
                priority_map[r.get("index", -1)] = r.get("priority", "P2")
                reason_map[r.get("index", -1)] = r.get("reason", "")

        for i, f in enumerate(findings_dicts):
            f["ai_priority"] = priority_map.get(i, "P2")
            f["ai_reason"] = reason_map.get(i, "")

        p_counts = {}
        for f in findings_dicts:
            p = f.get("ai_priority", "P2")
            p_counts[p] = p_counts.get(p, 0) + 1
        logger.info(f"Report {report_id}: Stage 1 complete: {p_counts}")

        # ── Stage 2: Admission Verdict ──
        _update_progress(self, report, db, 85, "Stage 2: 准入评估")
        logger.info(f"Report {report_id}: Stage 2 admission verdict")

        from backend.services.artifact_assessment import _run_admission_verdict
        verdict_result = _run_admission_verdict(findings_dicts, context)

        # Save results
        report.ai_verdict = verdict_result.get("verdict", "CONDITIONAL")
        report.ai_assessment = json.dumps({
            "verdict": verdict_result.get("verdict"),
            "summary": verdict_result.get("summary"),
            "risk_level": verdict_result.get("risk_level"),
            "block_reasons": verdict_result.get("block_reasons", []),
            "conditions": verdict_result.get("conditions", []),
            "priority_distribution": p_counts,
        }, ensure_ascii=False)

        # Update individual finding priorities and reasons
        assessed = verdict_result.get("findings_assessed", findings_dicts)
        for i, db_finding in enumerate(findings):
            if i < len(assessed):
                db_finding.ai_priority = assessed[i].get("ai_priority", "P2")
                db_finding.ai_reason = assessed[i].get("ai_reason", "")

        report.analyze_status = "completed"
        report.analyze_progress = 100
        db.commit()

        logger.info(f"Report {report_id}: assessment complete — verdict={report.ai_verdict}")

    except Exception as e:
        logger.error(f"Report {report_id} analyze failed: {e}", exc_info=True)
        # F-PH2-1: explicit error_sink call because we swallow the exception
        # below to update report.analyze_status — Celery's task_failure
        # signal never fires when the task body catches its own exceptions.
        try:
            from backend.services import error_sink
            from backend.core.trace_context import get_trace_id
            error_sink.record_task_failure(
                task_id=getattr(self.request, "id", None) if self is not None and hasattr(self, "request") else None,
                task_name="report_analyze",
                exc=e,
                task_args=None,
                trace_id=get_trace_id(),
                source="celery",
            )
        except Exception:
            logger.exception("Failed to record task failure to error_sink")
        try:
            report = db.query(ImportedReport).filter_by(id=report_id).first()
            if report:
                report.analyze_status = "failed"
                report.analyze_error = str(e)[:500]
                db.commit()
        except Exception:
            pass
    finally:
        db.close()
        reset_trace_id(_trace_token)


def _update_progress(task_self, report, db, progress, stage):
    """Update progress in both DB and Celery state."""
    report.analyze_progress = progress
    db.commit()
    if task_self and hasattr(task_self, "update_state"):
        try:
            task_self.update_state(state="RUNNING", meta={"progress": progress, "stage": stage})
        except Exception:
            pass


def _detect_language(findings: list[dict]) -> str:
    packages = " ".join(f.get("package_name", "") for f in findings).lower()
    if "npm" in packages or "node" in packages:
        return "javascript/node.js"
    if "pip" in packages or "python" in packages:
        return "python"
    if "debian" in packages or "bookworm" in packages:
        return "docker/debian"
    return "unknown"
