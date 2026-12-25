"""Celery tasks for SRC report parsing and verification pipeline."""

import json
import logging

from backend.core.celery_app import celery_app
from backend.core.database import SessionLocal
from backend.core.trace_context import (
    new_trace_id,
    reset_trace_id,
    set_trace_id,
)
from backend.db.models import SRCReport, SRCReportFinding, VulnTest
from backend.services.src_report_status import recompute_reports_by_ids

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="src_report_parse", soft_time_limit=600, time_limit=660)
def src_report_parse_task(
    self,
    report_id: int,
    trace_id: str | None = None,
):
    """Parse an uploaded SRC report via AI and extract findings."""
    _trace_token = set_trace_id(trace_id or new_trace_id())
    db = SessionLocal()
    try:
        db.rollback()

        report = db.query(SRCReport).filter_by(id=report_id).first()
        if not report:
            logger.error(f"SRCReport {report_id} not found")
            return

        if not report.raw_text:
            report.parse_status = "失败"
            recompute_reports_by_ids(db, [report.id])
            db.commit()
            logger.error(f"SRCReport {report_id} has no raw_text")
            return

        # Call AI parser
        from backend.services.src_report_parser import run_ai_parse
        parsed_findings = run_ai_parse(report.raw_text)

        # Strip NUL bytes and other unsafe characters from AI output
        _TEXT_FIELDS = (
            "title", "severity", "vuln_type", "target_url",
            "affected_endpoint", "description", "suggested_steps",
            "request_example",
        )
        for pf in parsed_findings:
            for key in _TEXT_FIELDS:
                value = pf.get(key)
                if isinstance(value, str) and "\x00" in value:
                    pf[key] = value.replace("\x00", "")

        if not parsed_findings:
            report.parse_status = "已完成"
            report.findings_count = 0
            recompute_reports_by_ids(db, [report.id])
            db.commit()
            logger.info(f"SRCReport {report_id}: no findings extracted")
            return

        # Create finding records — auto-confirm if one-click mode
        auto_mode = report.verify_all
        for pf in parsed_findings:
            finding = SRCReportFinding(
                report_id=report.id,
                title=pf.get("title", ""),
                severity=pf.get("severity", "MEDIUM"),
                vuln_type=pf.get("vuln_type", ""),
                target_url=pf.get("target_url", ""),
                affected_endpoint=pf.get("affected_endpoint", ""),
                description=pf.get("description", ""),
                suggested_steps=pf.get("suggested_steps", ""),
                request_example=pf.get("request_example", ""),
                review_status="已确认" if auto_mode else "待审核",
                liansec_finding_status="待验证",
            )
            db.add(finding)

        report.parse_status = "已完成"
        report.findings_count = len(parsed_findings)
        recompute_reports_by_ids(db, [report.id])
        db.commit()

        try:
            candidate_limit = 10
            if report.periodic_task_id:
                from backend.db.models import SRCPeriodicTask

                task = db.query(SRCPeriodicTask).filter_by(id=report.periodic_task_id).first()
                candidate_limit = getattr(task, "dedup_candidate_limit_override", None) or 10
            from backend.services.periodic_executor import run_dedup_for_report

            deduped, unique_count = run_dedup_for_report(
                report.id,
                db,
                candidate_limit=candidate_limit,
            )
            recompute_reports_by_ids(db, [report.id])
            db.commit()
            logger.info(
                "SRCReport %s: report-level dedup complete — %d duplicate(s), %d unique",
                report_id,
                deduped,
                unique_count,
            )
        except Exception as e:
            db.rollback()
            logger.warning(
                "SRCReport %s: report-level dedup failed after parse: %s",
                report_id,
                e,
                exc_info=True,
            )

        if report.bounty_rule_version_id:
            try:
                findings = (
                    db.query(SRCReportFinding)
                    .filter_by(report_id=report.id)
                    .all()
                )
                from backend.services.bounty_evaluation import (
                    evaluate_src_findings_for_rule,
                )

                evaluations = evaluate_src_findings_for_rule(
                    db,
                    findings,
                    report.bounty_rule_version_id,
                )
                recompute_reports_by_ids(db, [report.id])
                db.commit()
                logger.info(
                    "SRCReport %s: bounty evaluated for %d finding(s)",
                    report_id,
                    len(evaluations),
                )
            except Exception as e:
                db.rollback()
                logger.warning(
                    "SRCReport %s: bounty evaluation failed after parse: %s",
                    report_id,
                    e,
                    exc_info=True,
                )

        logger.info(
            f"SRCReport {report_id}: parse complete — {len(parsed_findings)} findings extracted"
        )

        # Auto-submit for verification in auto (one-click) mode
        if auto_mode and parsed_findings:
            logger.info(f"SRCReport {report_id}: auto-submitting (approval_mode=auto)")
            from backend.tasks.src_report_task import src_report_submit_task
            src_report_submit_task.delay(report_id, trace_id=trace_id)
        elif not auto_mode and parsed_findings:
            logger.info(f"SRCReport {report_id}: manual mode — findings in pending_review, waiting for user review")

    except Exception as e:
        logger.error(f"SRCReport {report_id} parse failed: {e}", exc_info=True)
        try:
            report = db.query(SRCReport).filter_by(id=report_id).first()
            if report:
                report.parse_status = "失败"
                recompute_reports_by_ids(db, [report.id])
                db.commit()
        except Exception:
            pass
    finally:
        db.close()
        reset_trace_id(_trace_token)


@celery_app.task(bind=True, name="src_report_submit", soft_time_limit=3600, time_limit=4200)
def src_report_submit_task(
    self,
    report_id: int,
    trace_id: str | None = None,
):
    raise RuntimeError("旧动态验证任务已删除，请使用渗透测试工作区")


@celery_app.task(bind=True, name="src_external_action_send", soft_time_limit=300, time_limit=360)
def src_external_action_send_task(
    self,
    action_id: int,
    approved_payload: dict,
    trace_id: str | None = None,
):
    """Send one approved external action via MCP in the worker container."""
    _trace_token = set_trace_id(trace_id or new_trace_id())
    db = SessionLocal()
    try:
        db.rollback()

        from backend.services.src_external_actions import (
            _ensure_table,
            _actions,
            get_external_action,
        )
        from backend.db.models import SRCPeriodicTask

        _ensure_table(db)
        action = get_external_action(db, action_id)
        if not action:
            logger.error("External action %s not found", action_id)
            return

        task = db.query(SRCPeriodicTask).filter_by(id=action["periodic_task_id"]).first()
        if not task:
            raise ValueError("Periodic task not found")

        # Resolve MCP runtime config from the task's credential profile
        # (same pattern as fetch_reports_via_mcp)
        from backend.services.src_mcp_runner import _runtime_config_for_task
        runtime_config = _runtime_config_for_task(db, task)

        from backend.services.src_external_actions import send_approved_action_via_mcp
        # Inject report_id from the action's external_report_id (MCD SRC platform ID)
        if "report_id" not in approved_payload and action.get("external_report_id"):
            approved_payload = {**approved_payload, "report_id": action["external_report_id"]}
        # Disable bounty payments if the task does not have bounty enabled
        if not task.bounty_enabled:
            bounty_info = approved_payload.get("bounty") or {}
            if isinstance(bounty_info, dict):
                bounty_info["amount"] = 0
                approved_payload["bounty"] = bounty_info
        # Strip internal-only fields before sending to the external SRC platform.
        # 'findings' is a UI detail array; the platform only needs the
        # aggregated comment, total_bounty, severity, and triage fields.
        mcp_payload = {
            k: v for k, v in approved_payload.items()
            if k != "findings"
        }
        # 回写评论兜底：去赏金 + （非人工编辑）硬截断 150 字。
        _comment_text = str(
            mcp_payload.get("comment") or mcp_payload.get("reply") or ""
        ).strip()
        _comment_edited = bool(mcp_payload.get("comment_edited"))
        mcp_payload["comment"] = _sanitize_writeback_comment(
            _comment_text, edited=_comment_edited
        )
        # Map local bounty (CNY) to platform reward units on every send:
        # 1 赏金 = 1 安全币 (coins), 积分 (points) = coins / 10.
        _bounty = mcp_payload.get("bounty") or {}
        try:
            _amount = (
                float(_bounty.get("amount") or 0)
                if isinstance(_bounty, dict)
                else 0.0
            )
        except (TypeError, ValueError):
            _amount = 0.0
        mcp_payload["coins"] = int(_amount)
        mcp_payload["points"] = int(_amount / 10)
        result = send_approved_action_via_mcp(
            task=task,
            action={**action, "runtime_config": runtime_config},
            approved_payload=mcp_payload,
        )

        import json as _json
        result_json = _json.dumps(result, default=str)

        # Mark sent only when the MCP call itself succeeded and the platform
        # did not reply success=false; otherwise keep a failed status so a
        # writeback that never landed does not masquerade as successful.
        mcp_failed = isinstance(result, dict) and result.get("isError") is True
        if not mcp_failed and _platform_reply_failed(result):
            mcp_failed = True

        if mcp_failed:
            db.execute(
                _actions.update()
                .where(_actions.c.id == action_id)
                .values(
                    status="failed",
                    approved_json=approved_payload,
                    mcp_execution_result=result_json,
                    dry_run=False,
                    error_message=(result_json or "")[:500],
                    updated_at=_utcnow(),
                )
            )
            db.commit()
            logger.error("External action %s MCP writeback failed", action_id)
        else:
            db.execute(
                _actions.update()
                .where(_actions.c.id == action_id)
                .values(
                    status="sent",
                    approved_json=approved_payload,
                    mcp_execution_result=result_json,
                    dry_run=False,
                    sent_at=_utcnow(),
                    updated_at=_utcnow(),
                )
            )
            db.commit()
            logger.info("External action %s sent successfully", action_id)
    except Exception as e:
        logger.error("External action %s send failed: %s", action_id, e, exc_info=True)
        db.execute(
            _actions.update()
            .where(_actions.c.id == action_id)
            .values(
                status="stale",
                error_message=str(e)[:500],
                updated_at=_utcnow(),
            )
        )
        db.commit()
    finally:
        db.close()
        reset_trace_id(_trace_token)


def _utcnow():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc)


def _sanitize_writeback_comment(comment: str, *, edited: bool) -> str:
    """发送前评论兜底：仅对评论字数做剪裁，不做任何内容匹配/剥离。

    评论过长会导致 SRC 平台接口请求失败，因此非人工编辑的自动评论硬截断 150 字；
    人工编辑过的评论（edited=True）不截断，尊重人工输入，超长由 SRC 平台端上限
    （triage_report 截断 255）兜底。自动评论的赏金内容由生成层保证不含，
    人工输入内容不做正则处理，降低发送关键路径的异常风险。
    """
    comment = comment.strip()
    if not edited:
        comment = comment[:150]
    return comment


def _platform_reply_failed(result) -> bool:
    """Return True when the platform explicitly replied ``success=false``.

    The MCP write result wraps the platform reply as a JSON string inside
    ``content[0].text``; a missing or unparseable reply is treated as success
    so existing callers (e.g. tests returning a bare dict) stay unaffected.
    """
    if not isinstance(result, dict):
        return False
    content = result.get("content")
    if not isinstance(content, list) or not content:
        return False
    item = content[0]
    text = item.get("text") if isinstance(item, dict) else None
    if not isinstance(text, str):
        return False
    try:
        inner = json.loads(text)
    except (ValueError, TypeError):
        return False
    if isinstance(inner, dict) and "success" in inner:
        return inner.get("success") is False
    return False
