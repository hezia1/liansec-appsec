"""Core execution engine for periodic SRC sync and explicit verification.

Scheduled executions fetch and parse reports, then stop. Explicit operator
actions may run testcase, credential_check, verify, submit, and notify phases.
"""

import hashlib
import json
import logging
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from backend.core.config import get_setting, get_claude_env
from backend.services.periodic_cancellation import check_cancellation
from backend.db.models import (
    BountyEvaluation,
    SRCPeriodicTask,
    SRCPeriodicExecution,
    SRCPeriodicExecutionReport,
    SRCReport,
    SRCReportFinding,
    VulnTest,
)
from backend.services.src_report_cleanup import clear_src_report_findings_for_reparse
from backend.services.src_report_status import (
    FINDING_PENDING_VERIFY,
    FINDING_UNSUPPORTED,
    PARSE_COMPLETED,
    PARSE_FAILED,
    PARSE_PENDING,
    PARSE_RUNNING,
    PERIODIC_ERROR,
    PERIODIC_FALSE_POSITIVE,
    PERIODIC_PENDING_VERIFICATION,
    PERIODIC_UNSUPPORTED,
    PERIODIC_VALID,
    PERIODIC_VERIFIED,
    REVIEW_CONFIRMED,
    REVIEW_PENDING,
    REVIEW_REJECTED,
    VERIFY_BLOCKED,
    VERIFY_REPRODUCED,
    VERIFY_TASK_ERROR,
    VERIFY_UNCERTAIN,
    VERIFY_FAILED,
    recompute_reports_by_ids,
)

logger = logging.getLogger(__name__)

PERIODIC_TASKS_BASE = Path("app-data/periodic_tasks")
MAX_AUDIT_RETRIES = 3

LEGACY_PARSE_PENDING_VALUES = (PARSE_PENDING, "pending")
LEGACY_PERIODIC_PENDING_VERIFY_VALUES = (PERIODIC_PENDING_VERIFICATION, "pending_verification")
LEGACY_PERIODIC_VERIFIED_VALUES = (PERIODIC_VERIFIED, "verified")
LEGACY_PERIODIC_SUBMIT_CANDIDATE_VALUES = (PERIODIC_VERIFIED, "verified", "pending_submit")
DEDUP_UNIQUE = "唯一"
DEDUP_DUPLICATE = "重复"
LEGACY_DEDUP_UNIQUE_VALUES = (DEDUP_UNIQUE, "unique")
LEGACY_DEDUP_DUPLICATE_VALUES = (DEDUP_DUPLICATE, "duplicate")


# ---------------------------------------------------------------------------
# Lock management
# ---------------------------------------------------------------------------


def acquire_lock(task_id: int, db: Session) -> bool:
    """Acquire the execution lock for a periodic task.

    Uses SELECT ... FOR UPDATE to serialize concurrent lock attempts.
    Stale locks (held longer than LOCK_TIMEOUT_HOURS) are forcibly released.
    """
    LOCK_TIMEOUT_HOURS = 2

    task = db.query(SRCPeriodicTask).filter_by(id=task_id).with_for_update().first()
    if not task:
        return False

    if task.locked:
        # Check for stale lock: if locked_at is set and older than timeout,
        # forcibly release the stale lock so the task doesn't get stuck forever.
        if task.locked_at is not None:
            elapsed = (_utcnow() - _as_aware_utc(task.locked_at)).total_seconds()
            if elapsed > LOCK_TIMEOUT_HOURS * 3600:
                logger.warning(
                    "Stale lock detected for task %s (held for %.1f hours > %d hour timeout) "
                    "— forcibly releasing",
                    task_id, elapsed / 3600, LOCK_TIMEOUT_HOURS,
                )
                task.locked = False
                task.locked_at = None
                db.commit()
                # Re-query to re-acquire with FOR UPDATE after releasing
                task = db.query(SRCPeriodicTask).filter_by(id=task_id).with_for_update().first()
                if not task or task.locked:
                    return False
            else:
                return False
        else:
            # locked=True but no locked_at timestamp (pre-migration state).
            # Treat as stale after a generous timeout based on updated_at.
            if task.updated_at is not None:
                elapsed = (_utcnow() - _as_aware_utc(task.updated_at)).total_seconds()
                if elapsed > LOCK_TIMEOUT_HOURS * 3600:
                    logger.warning(
                        "Stale lock detected for task %s (no locked_at, updated_at age=%.1f hours) "
                        "— forcibly releasing",
                        task_id, elapsed / 3600,
                    )
                    task.locked = False
                    db.commit()
                    task = db.query(SRCPeriodicTask).filter_by(id=task_id).with_for_update().first()
                    if not task or task.locked:
                        return False
                else:
                    return False
            else:
                return False

    task.locked = True
    task.locked_at = _utcnow()
    db.commit()
    return True


def release_lock(task_id: int, db: Session):
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if task:
        task.locked = False
        task.locked_at = None
        db.commit()


# ---------------------------------------------------------------------------
# Folder management
# ---------------------------------------------------------------------------


def _task_dir(task_id: int) -> Path:
    p = PERIODIC_TASKS_BASE / str(task_id)
    p.mkdir(parents=True, exist_ok=True)
    return p


def _execution_dir(execution_id: int, task_id: int) -> Path:
    p = _task_dir(task_id) / "executions" / str(execution_id)
    p.mkdir(parents=True, exist_ok=True)
    return p


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_aware_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _source_kind(task: SRCPeriodicTask) -> str:
    return getattr(task, "source_kind", None) or "skill"


# ---------------------------------------------------------------------------
# Phase runners
# ---------------------------------------------------------------------------


def run_fetch_phase(execution: SRCPeriodicExecution, task: SRCPeriodicTask, db: Session) -> dict:
    """Fetch reports from external API using AI based on skill.md config.

    Returns dict with 'reports_fetched' count.
    """
    if _source_kind(task) == "mcp":
        from backend.services.src_mcp_runner import fetch_reports_via_mcp

        return fetch_reports_via_mcp(task, execution, db)

    if not task.skill_md_raw:
        logger.error("No skill.md content for task %s", task.id)
        return {"reports_fetched": 0}

    max_turns = get_setting("claude_src_report_max_turns", "50")
    output_format = get_setting("claude_output_format", "json")
    exec_dir = _execution_dir(execution.id, task.id)

    last_ts = task.last_fetched_at.isoformat() if task.last_fetched_at else "never"

    # Check for a cached fetch script (generated by connectivity test).
    # If available, run it directly — deterministic, fast, no AI needed.
    # TODO: add mode selection UI (script vs AI) before enabling.
    USE_SCRIPT_FETCH = False
    script_path = _task_dir(task.id) / "fetch_script.py"
    if USE_SCRIPT_FETCH and script_path.exists():
        logger.info("Phase FETCH: using cached script %s (task=%s)", script_path, task.id)
        try:
            result = subprocess.run(
                ["python3", str(script_path),
                 "--exec-dir", str(exec_dir),
                 "--last-fetched-at", last_ts],
                capture_output=True, text=True, timeout=600,
            )
            stdout = result.stdout or ""
            stderr = result.stderr or ""
            logger.info("Phase FETCH (script): rc=%s stdout_len=%s stderr_len=%s",
                         result.returncode, len(stdout), len(stderr))
            if result.returncode != 0:
                logger.error("Fetch script failed (rc=%d), falling back to AI: stderr=%s",
                             result.returncode, stderr[:500])
                # Fall through to AI path below
            else:
                reports = _parse_fetch_output(stdout)
                # Skip the AI block — jump directly to report creation
                return _process_fetched_reports(reports, task, db, execution=execution)
        except subprocess.TimeoutExpired:
            logger.error("Fetch script timed out, falling back to AI")
        except Exception as e:
            logger.error("Fetch script error: %s, falling back to AI", e)

    # AI fallback — used when no cached script or script failed
    logger.info("Phase FETCH: using AI (task=%s execution=%s)", task.id, execution.id)
    prompt = _build_fetch_prompt(task.skill_md_raw, str(exec_dir), last_ts)
    cmd = [
        "claude", "--print",
        "--output-format", output_format,
        "--max-turns", max_turns,
        "--allowedTools", "Bash,Read,WebFetch,WebSearch",
        "--dangerously-skip-permissions",
        "-p", prompt,
    ]
    env = get_claude_env()

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env)
        stdout = result.stdout or ""
        stderr = result.stderr or ""
        logger.info("Phase FETCH (AI): claude rc=%s stdout_len=%s stderr_len=%s",
                     result.returncode, len(stdout), len(stderr))
        if result.returncode != 0:
            logger.error("Phase FETCH claude failed: stderr=%s", stderr[:500])
        if stderr:
            logger.warning("Phase FETCH claude stderr: %s", stderr[:300])
    except subprocess.TimeoutExpired:
        logger.error("Fetch phase timed out for execution %s", execution.id)
        return {"reports_fetched": 0}
    except Exception as e:
        logger.error("Fetch phase error: %s", e)
        return {"reports_fetched": 0}

    reports = _parse_fetch_output(stdout)
    count = len(reports)
    logger.info("Phase FETCH: AI returned %d reports: %s",
                 count, [r.get('external_id', '?') for r in reports])
    if count == 0:
        # Extract AI text summary for diagnostics
        ai_text = _extract_ai_result_text(stdout)
        logger.warning("Phase FETCH: parsed 0 reports, AI output: %s", ai_text[:500])
        result = _process_fetched_reports(reports, task, db, execution=execution)
        result["fetch_error"] = ai_text[:1000] if ai_text else "AI returned empty output"
        return result

    # Create SRCReport records for each fetched report (with dedup)
    return _process_fetched_reports(reports, task, db, execution=execution)


def _process_fetched_reports(
    reports: list[dict],
    task: SRCPeriodicTask,
    db: Session,
    *,
    execution: SRCPeriodicExecution | None = None,
    advance_cursor: bool = True,
    force_refresh: bool = False,
    target_external_id: str | None = None,
    queue_parse: bool = True,
    metadata_only: bool = False,
) -> dict:
    """Persist fetched reports with canonical upsert and advance cursor.

    Shared by both the cached-script and AI fetch paths.
    """
    from backend.services.src_report_sync import upsert_fetched_reports

    result = upsert_fetched_reports(
        reports,
        task,
        db,
        execution=execution,
        force_refresh=force_refresh,
        target_external_id=target_external_id,
        queue_parse=queue_parse,
        metadata_only=metadata_only,
    )
    report_ids = result.get("report_ids", [])

    # Store skill.md only for Skill-backed SRC tasks; MCP tasks do not have one.
    if _source_kind(task) == "skill" and task.skill_md_raw:
        skill_path = _task_dir(task.id) / "skill.md"
        skill_path.write_text(task.skill_md_raw, encoding="utf-8")

    if execution is not None:
        if target_external_id or force_refresh:
            setattr(
                execution,
                "fetch_scope",
                {
                    "target_external_id": target_external_id,
                    "force_refresh": force_refresh,
                },
            )
        setattr(execution, "fetched_report_ids", report_ids)

    if advance_cursor:
        # Advance timestamp cursor regardless of whether new reports were found.
        # This prevents infinite retry loops when the platform has no new data.
        now = _utcnow()
        task.last_fetched_at = now
        task.last_sync_completed_at = now
        next_external_cursor = _max_external_id_cursor(reports)
        if next_external_cursor:
            task.last_seen_external_id = next_external_cursor
        logger.info("Phase FETCH: last_fetched_at advanced to %s", task.last_fetched_at)

    db.commit()
    logger.info(
        "Phase FETCH complete: %d fetched, %d created, %d unchanged (fetcher returned %d)",
        result.get("reports_fetched", 0),
        result.get("reports_created", 0),
        result.get("reports_unchanged", 0),
        len(reports),
    )
    return result


def _max_external_id_cursor(reports: list[dict]) -> str | None:
    """Return the highest numeric external id from a fetched page.

    MCD's incremental API accepts ``since_id`` instead of a timestamp.  Some
    other SRC providers use non-numeric ids, so only numeric ids are compared;
    for non-numeric-only pages we preserve the last seen id as a best-effort
    cursor while leaving timestamp filtering as the primary fallback.
    """
    numeric: list[tuple[int, str]] = []
    last_textual: str | None = None
    for report in reports:
        if not isinstance(report, dict):
            continue
        external_id = str(
            report.get("external_id") or report.get("id") or ""
        ).strip()
        if not external_id:
            continue
        if external_id.isdigit():
            numeric.append((int(external_id), external_id))
        else:
            last_textual = external_id
    if numeric:
        return max(numeric, key=lambda item: item[0])[1]
    return last_textual


def run_parse_phase(execution: SRCPeriodicExecution, task: SRCPeriodicTask, db: Session) -> dict:
    """Parse all unparsed SRCReports associated with this execution via AI."""
    from backend.services.src_report_parser import run_ai_parse

    fetched_report_ids = getattr(execution, "fetched_report_ids", None)
    if fetched_report_ids is not None:
        if not fetched_report_ids:
            return {"findings_parsed": 0}
        reports = (
            db.query(SRCReport)
            .filter(SRCReport.id.in_(fetched_report_ids))
            .filter(SRCReport.parse_status.in_(LEGACY_PARSE_PENDING_VALUES))
            .order_by(SRCReport.id.asc())
            .all()
        )
        if not reports:
            return {"findings_parsed": 0}
    else:
        linked_report_ids = [
            row[0]
            for row in (
                db.query(SRCPeriodicExecutionReport.report_id)
                .filter_by(periodic_execution_id=execution.id)
                .distinct()
                .all()
            )
        ]
        if linked_report_ids:
            reports = (
                db.query(SRCReport)
                .filter(SRCReport.id.in_(linked_report_ids))
                .filter(SRCReport.parse_status.in_(LEGACY_PARSE_PENDING_VALUES))
                .order_by(SRCReport.id.asc())
                .all()
            )
            if not reports:
                return {"findings_parsed": 0}
        else:
            reports = []
    if fetched_report_ids is None and not reports:
        linked_report_ids = [
            row[0]
            for row in (
                db.query(SRCReportFinding.report_id)
                .filter(SRCReportFinding.periodic_execution_id == execution.id)
                .distinct()
                .all()
            )
        ]
        if linked_report_ids:
            reports = (
                db.query(SRCReport)
                .filter(SRCReport.id.in_(linked_report_ids))
                .filter(SRCReport.parse_status.in_(LEGACY_PARSE_PENDING_VALUES))
                .all()
            )
            if not reports:
                return {"findings_parsed": 0}
        else:
            reports = []
    # Also parse reports that were just created and don't have findings yet.
    # Filter by periodic_task_id + source_type to avoid picking up manual
    # uploads or reports from other periodic tasks in the same project.
    if fetched_report_ids is None and not reports:
        limit = execution.reports_fetched if execution.reports_fetched > 0 else 10
        reports = db.query(SRCReport).filter(
            SRCReport.periodic_task_id == task.id,
            SRCReport.source_type == "periodic",
            SRCReport.parse_status.in_(LEGACY_PARSE_PENDING_VALUES),
        ).order_by(SRCReport.created_at.desc()).limit(limit).all()

    total_findings = 0
    parsed_report_ids = []
    for report in reports:
        clear_src_report_findings_for_reparse(db, report.id)
        report.findings_count = 0
        db.flush()
        if not report.raw_text or len(report.raw_text.strip()) < 10:
            logger.warning("Skipping parse for report %s: raw_text too short (%d chars)", report.id, len(report.raw_text or ""))
            report.parse_status = PARSE_FAILED
            recompute_reports_by_ids(db, [report.id])
            db.commit()
            _notify_report_empty_safe(task, report, "报告正文为空或过短")
            continue
        # Skip if raw_text looks like an error response
        if report.raw_text.strip().startswith("{") and '"code"' in report.raw_text[:100]:
            logger.warning("Skipping parse for report %s: raw_text looks like error JSON", report.id)
            report.parse_status = PARSE_FAILED
            recompute_reports_by_ids(db, [report.id])
            db.commit()
            _notify_report_empty_safe(task, report, "报告内容为错误响应")
            continue
        report.parse_status = PARSE_RUNNING
        recompute_reports_by_ids(db, [report.id])
        db.commit()

        try:
            parsed = run_ai_parse(report.raw_text)
            # Strip NUL bytes from AI output
            _TEXT_KEYS = ("title", "severity", "vuln_type", "target_url",
                          "affected_endpoint", "description", "suggested_steps",
                          "request_example")
            for pf in parsed:
                for key in _TEXT_KEYS:
                    value = pf.get(key)
                    if isinstance(value, str) and "\x00" in value:
                        pf[key] = value.replace("\x00", "")
        except Exception as e:
            logger.error("Parse failed for report %s: %s", report.id, e)
            report.parse_status = PARSE_FAILED
            recompute_reports_by_ids(db, [report.id])
            db.commit()
            _notify_report_empty_safe(task, report, f"AI 解析失败: {e}")
            continue

        if not parsed:
            report.parse_status = PARSE_COMPLETED
            report.findings_count = 0
            recompute_reports_by_ids(db, [report.id])
            db.commit()
            _notify_report_empty_safe(task, report, "解析完成但未提取到漏洞")
            continue

        report_findings = []
        for pf in parsed:
            finding = SRCReportFinding(
                report_id=report.id,
                periodic_execution_id=execution.id,
                title=pf.get("title", ""),
                severity=pf.get("severity", "MEDIUM"),
                vuln_type=pf.get("vuln_type", ""),
                target_url=pf.get("target_url", ""),
                affected_endpoint=pf.get("affected_endpoint", ""),
                description=pf.get("description", ""),
                suggested_steps=pf.get("suggested_steps", ""),
                request_example=pf.get("request_example", ""),
                review_status=REVIEW_PENDING,
                periodic_status="pending_verification",
                periodic_result=None,
                verify_result=None,
                liansec_finding_status=FINDING_PENDING_VERIFY,
            )
            db.add(finding)
            report_findings.append(finding)
            total_findings += 1

        report.parse_status = PARSE_COMPLETED
        report.findings_count = len(parsed)
        parsed_report_ids.append(report.id)
        db.flush()
        for finding in report_findings:
            finding.verify_result = None
        recompute_reports_by_ids(db, [report.id])
        db.commit()

    # ---- Cross-report deduplication ----
    if total_findings > 0:
        deduped, unique_count = _run_dedup_for_execution(execution, task, db)
        recompute_reports_by_ids(db, parsed_report_ids)
        db.commit()
        logger.info("Phase PARSE dedup: %d duplicates found, %d unique", deduped, unique_count)
        # 级别告警在去重后触发：重复漏洞已有人先提出，仅告警唯一漏洞
        _notify_severity_findings(db, task, execution)

    logger.info("Phase PARSE complete: %d findings extracted", total_findings)
    return {"findings_parsed": total_findings}


def run_testcase_phase(execution: SRCPeriodicExecution, task: SRCPeriodicTask, db: Session) -> dict:
    """Generate test cases and determine verifiability for each finding via AI."""
    from backend.services.src_report_testcase import generate_testcases

    findings = (
        db.query(SRCReportFinding)
        .filter_by(periodic_execution_id=execution.id)
        .filter(SRCReportFinding.periodic_status.in_(LEGACY_PERIODIC_PENDING_VERIFY_VALUES))
        .filter(~SRCReportFinding.dedup_status.in_(LEGACY_DEDUP_DUPLICATE_VALUES))
        .all()
    )

    if not findings:
        logger.info("Phase TESTCASE: no findings to process")
        return {}

    auth_info = {}
    findings_data = [
        {
            "title": f.title,
            "description": f.description or "",
            "target_url": f.target_url or "",
            "affected_endpoint": f.affected_endpoint or "",
            "request_example": f.request_example or "",
        }
        for f in findings
    ]

    # Generate test cases via AI
    testcases = generate_testcases(findings_data, auth_info)

    unsupported = 0
    unsupported_reasons = []  # collect reasons for diagnostics
    for i, f in enumerate(findings):
        if i < len(testcases):
            tc = testcases[i]
            tc_dict = tc.get("test_case", tc) if isinstance(tc, dict) else {}
            f.test_case = json.dumps(tc, ensure_ascii=False)

            # AI-determined verifiability — trust the AI's verifiable flag
            verifiable = tc_dict.get("verifiable", True)

            if not verifiable:
                reason = (
                    tc.get("verifiability_reason", "")
                    or tc_dict.get("expected_result", "")
                    or tc_dict.get("tools_hint", "")
                    or "no reason given"
                )
                unsupported_reasons.append(f"#{f.id}: {(f.title or 'untitled')[:80]} — {reason[:120]}")
                f.periodic_result = PERIODIC_UNSUPPORTED
                f.periodic_status = PERIODIC_VERIFIED
                f.liansec_finding_status = FINDING_UNSUPPORTED
                unsupported += 1
                _notify_finding_unsupported_safe(task, f, reason)
            else:
                f.needs_credential = bool(tc.get("needs_credential", False))
                if tc.get("credential_hint") and not f.credential_data:
                    f.credential_data = {"hint": tc["credential_hint"]}
        else:
            f.test_case = json.dumps({"verifiable": False, "steps": ["AI 未能生成测试用例"]}, ensure_ascii=False)
            f.periodic_result = PERIODIC_UNSUPPORTED
            f.periodic_status = PERIODIC_VERIFIED
            f.liansec_finding_status = FINDING_UNSUPPORTED
            unsupported += 1
            unsupported_reasons.append(f"#{f.id}: {(f.title or 'untitled')[:80]} — AI failed to generate test case")
            _notify_finding_unsupported_safe(task, f, "AI 未能生成测试用例")

    # ---- Defense: detect suspiciously high unsupported rate ----
    total = len(findings)
    unsupported_ratio = unsupported / total if total > 0 else 0

    if total > 0 and unsupported == total:
        logger.error(
            "Phase TESTCASE: ALL %d findings marked as unsupported by AI — "
            "this is almost certainly an AI error (model may be too conservative "
            "or confused by the verifiability criteria). Reasons: %s",
            total, unsupported_reasons[:5],
        )
        # Roll back: re-mark all as verifiable so they proceed to verification.
        # A false "unsupported" is worse than a failed verification attempt.
        for f in findings:
            if f.periodic_result in (PERIODIC_UNSUPPORTED, "unsupported"):
                f.periodic_result = None
                f.periodic_status = PERIODIC_PENDING_VERIFICATION
                f.liansec_finding_status = FINDING_PENDING_VERIFY
        unsupported = 0
        logger.info("Phase TESTCASE: rolled back all unsupported marks — findings will proceed to verification")
    elif unsupported_ratio > 0.5:
        logger.warning(
            "Phase TESTCASE: %d/%d (%.0f%%) findings marked unsupported — "
            "this is unusually high. Reasons sample: %s",
            unsupported, total, unsupported_ratio * 100, unsupported_reasons[:5],
        )

    recompute_reports_by_ids(db, [finding.report_id for finding in findings])
    db.commit()

    logger.info("Phase TESTCASE complete: %d findings, %d unsupported", total, unsupported)
    return {"findings_unsupported": unsupported}


def run_credential_check_phase(execution: SRCPeriodicExecution, task: SRCPeriodicTask, db: Session) -> dict:
    """Check if any findings need manual credential input. Fill default template."""
    findings = (
        db.query(SRCReportFinding)
        .filter_by(periodic_execution_id=execution.id, needs_credential=True)
        .all()
    )
    for f in findings:
        if not f.credential_data:
            f.credential_data = {
                "hint": "请填写该漏洞复验所需的登录态、账号步骤或其它授权上下文（自由文本）。",
            }
    if findings:
        db.commit()

    return {"needs_credentials": len(findings) > 0, "credentials_count": len(findings)}


def run_verify_phase(execution: SRCPeriodicExecution, task: SRCPeriodicTask, db: Session) -> dict:
    raise RuntimeError("旧周期渗透验证已删除，请使用渗透测试工作区")


def _recover_orphan_vuln_tests(execution: SRCPeriodicExecution, db: Session):
    raise RuntimeError("旧周期渗透验证已删除，请使用渗透测试工作区")


def _sync_vuln_test_results(execution: SRCPeriodicExecution, db: Session):
    """Map VulnTest outcomes to periodic_result/periodic_status.

    Key distinction:
    - VulnTest completed + verify_result → reflects actual test outcome
    - VulnTest crashed (status=failed/timeout) → task error, couldn't test at all
    """
    findings = (
        db.query(SRCReportFinding)
        .filter_by(periodic_execution_id=execution.id)
        .filter(SRCReportFinding.periodic_result.is_(None))
        .filter(SRCReportFinding.vuln_test_id.isnot(None))
        .all()
    )
    vt_ids = [f.vuln_test_id for f in findings if f.vuln_test_id]
    vuln_test_map: dict = {}
    if vt_ids:
        from backend.db.models import VulnTest
        vts = db.query(VulnTest).filter(VulnTest.id.in_(vt_ids)).all()
        vuln_test_map = {vt.id: vt for vt in vts}

    for f in findings:
        vt = vuln_test_map.get(f.vuln_test_id) if f.vuln_test_id else None

        # Task crashed — couldn't test at all (distinct from "tested and not found")
        if vt and vt.status in ("failed", "timeout"):
            f.periodic_result = PERIODIC_ERROR
            f.periodic_status = PERIODIC_VERIFIED
            f.verify_result = VERIFY_TASK_ERROR
            continue

        # Task completed — use verify_result
        vr = f.verify_result
        if not vr or vr in ("pending", "running", "task_error", "待验证", "验证中", VERIFY_TASK_ERROR):
            continue
        if vr in (VERIFY_REPRODUCED, "reproduced"):
            f.periodic_result = PERIODIC_VALID
            f.periodic_status = PERIODIC_VERIFIED
        elif vr in (VERIFY_FAILED, VERIFY_BLOCKED, "failed", "blocked"):
            f.periodic_result = PERIODIC_FALSE_POSITIVE
            f.periodic_status = PERIODIC_VERIFIED
        elif vr in (VERIFY_UNCERTAIN, "uncertain"):
            f.periodic_result = PERIODIC_UNSUPPORTED
            f.periodic_status = PERIODIC_VERIFIED
    recompute_reports_by_ids(db, [finding.report_id for finding in findings])
    if findings:
        logger.info("Synced %d finding(s) from VulnTest results", len(findings))


def run_submit_phase(execution: SRCPeriodicExecution, task: SRCPeriodicTask, db: Session) -> dict:
    """Submit verified findings to audit API. Retries up to 3 times per finding."""
    # Sync VulnTest results first (they may have completed asynchronously)
    _sync_vuln_test_results(execution, db)

    if task.approval_mode == "auto":
        # Verification runs asynchronously.  Do not submit immediately after
        # dispatching VulnTest jobs; poll until report findings have terminal
        # periodic statuses, then submit/draft each report once.
        if _should_run_rule_based_bounty(execution, task, db):
            _evaluate_bounty_for_execution(execution, task, db)
        execution.status = "submitting"
        db.commit()
        from backend.tasks.periodic_task import periodic_submission_poll_task

        periodic_submission_poll_task.delay(execution.id, task.id)
        return {
            "findings_submitted": 0,
            "auto_submit": True,
            "polling": True,
        }

    if _source_kind(task) == "mcp":
        if _should_run_rule_based_bounty(execution, task, db):
            _evaluate_bounty_for_execution(execution, task, db)
        findings = _query_external_action_candidate_findings(db, execution)
        from backend.services.src_external_actions import create_external_action_drafts

        drafted = create_external_action_drafts(db, task, execution, findings=findings)
        return {
            "findings_submitted": 0,
            "external_actions_drafted": drafted,
            "auto_submit": False,
        }

    if task.approval_mode != "auto":
        # Semi-auto: mark as pending_submit
        findings = (
            db.query(SRCReportFinding)
            .filter_by(periodic_execution_id=execution.id)
            .filter(SRCReportFinding.periodic_status.in_(LEGACY_PERIODIC_VERIFIED_VALUES))
            .all()
        )
        for f in findings:
            f.periodic_status = "pending_submit"
        recompute_reports_by_ids(db, [finding.report_id for finding in findings])
        db.commit()
        if _should_run_rule_based_bounty(execution, task, db):
            _evaluate_bounty_for_execution(execution, task, db)
        return {"findings_submitted": 0, "auto_submit": False}

    return {"findings_submitted": 0, "auto_submit": False}


def _query_external_action_candidate_findings(
    db: Session,
    execution: SRCPeriodicExecution,
) -> list[SRCReportFinding]:
    return (
        db.query(SRCReportFinding)
        .filter_by(periodic_execution_id=execution.id)
        .filter(SRCReportFinding.periodic_status.in_(LEGACY_PERIODIC_SUBMIT_CANDIDATE_VALUES))
        .all()
    )


# ---------------------------------------------------------------------------
# Bounty calculation
# ---------------------------------------------------------------------------


def _evaluate_bounty_for_execution(
    execution: SRCPeriodicExecution,
    task: SRCPeriodicTask,
    db: Session,
) -> list:
    """Run rule-based bounty evaluation for all findings in an execution."""
    if not task.bounty_enabled:
        return []

    findings = (
        db.query(SRCReportFinding)
        .filter_by(periodic_execution_id=execution.id)
        .order_by(SRCReportFinding.id.asc())
        .all()
    )
    if not findings:
        return []

    try:
        from backend.services.bounty_evaluation import (
            evaluate_src_findings_for_rule,
        )

        evaluations = evaluate_src_findings_for_rule(
            db,
            findings,
            task.bounty_rule_version_id,
            candidate_limit=task.dedup_candidate_limit_override,
        )
        recompute_reports_by_ids(db, [finding.report_id for finding in findings])
        db.commit()
        logger.info(
            "Rule-based bounty evaluated for execution %s: %d finding(s)",
            execution.id,
            len(evaluations),
        )
        _notify_report_bounty_thresholds(db, task, execution)
        return evaluations
    except Exception as e:
        db.rollback()
        logger.warning(
            "Rule-based bounty evaluation failed for execution %s: %s",
            execution.id,
            e,
            exc_info=True,
        )
        return []


def _should_run_rule_based_bounty(
    execution: SRCPeriodicExecution,
    task: SRCPeriodicTask,
    db: Session,
) -> bool:
    if not task.bounty_enabled:
        return False
    if task.bounty_rule_version_id:
        return True
    return (
        db.query(SRCReportFinding.id)
        .filter_by(periodic_execution_id=execution.id)
        .filter(SRCReportFinding.bounty_rule_version_id.isnot(None))
        .first()
        is not None
    )


def run_notify_phase(execution: SRCPeriodicExecution, task: SRCPeriodicTask, db: Session):
    """Send webhook notification with execution summary."""
    from backend.services.periodic_notification import send_notification

    execution.completed_at = datetime.now(timezone.utc)
    db.commit()

    success = send_notification(task, execution)
    execution.notification_sent = True
    execution.notification_status = "success" if success else "failed"
    db.commit()

    if success:
        logger.info("Phase NOTIFY: notification sent for execution %s", execution.id)
    else:
        logger.warning("Phase NOTIFY: notification failed for execution %s (logged only)", execution.id)


# ---------------------------------------------------------------------------
# Full pipeline orchestrator
# ---------------------------------------------------------------------------


def run_full_pipeline(
    execution_id: int,
    task_id: int,
    db: Session,
    start_from_phase: str = "fetch",
) -> dict:
    """Run a periodic execution or explicit continuation pipeline.

    Scheduled runs that include parse complete after sync+parse. Explicit
    continuation from later phases keeps verify/submit behavior available.

    Args:
        execution_id: The execution record ID.
        task_id: The task config ID.
        db: SQLAlchemy session.
        start_from_phase: Which phase to start from.

    Returns:
        dict with final execution summary.
    """
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id).first()
    if not task or not execution:
        logger.error("Task %s or execution %s not found", task_id, execution_id)
        return {"status": "failed", "error": "Task or execution not found"}

    if execution.status in {"cancelling", "cancelled"}:
        return {"status": execution.status}
    try:
        check_cancellation(execution_id)
        execution.status = "running"
        db.commit()

        phases = _get_phases_order(start_from_phase)

        for phase in phases:
            check_cancellation(execution_id)
            execution.phase = phase
            db.commit()

            try:
                result = _run_phase(phase, execution, task, db)
                check_cancellation(execution_id)

                # Update execution counters
                if phase == "fetch":
                    execution.reports_fetched = result.get("reports_fetched", 0)
                    if result.get("fetch_error"):
                        execution.error_message = f"[FETCH] {result['fetch_error']}"
                elif phase == "parse":
                    execution.findings_parsed = result.get("findings_parsed", 0)
                    fetch_scope = getattr(execution, "fetch_scope", None) or {}
                    if fetch_scope.get("history_sync_parse_only"):
                        logger.info(
                            "Execution %s: history sync parse-only completed; "
                            "skipping verify+submit",
                            execution.id,
                        )
                        execution.status = "completed"
                        execution.phase = "history_sync"
                        execution.completed_at = datetime.now(timezone.utc)
                        db.commit()
                        return {
                            "status": "completed",
                            "phase": "history_sync",
                            "message": "History sync parse-only completed",
                        }
                    if (
                        task.approval_mode == "auto"
                        and _setting_enabled(
                            "src_automated_verification_enabled",
                            "false",
                        )
                    ):
                        logger.info(
                            "Execution %s continuing after parse because "
                            "SRC automated verification is enabled",
                            execution.id,
                        )
                    else:
                        execution.status = "completed"
                        execution.phase = "parse"
                        execution.completed_at = datetime.now(timezone.utc)
                        db.commit()
                        logger.info(
                            "Execution %s completed after sync+parse; "
                            "verification is operator-triggered",
                            execution.id,
                        )
                        return {
                            "status": "completed",
                            "phase": "parse",
                            "message": (
                                "Sync and parse completed; "
                                "verification is operator-triggered"
                            ),
                        }
                elif phase == "testcase":
                    execution.findings_unsupported = result.get("findings_unsupported", 0)
                elif phase == "credential_check":
                    if result.get("needs_credentials"):
                        execution.status = "awaiting_credentials"
                        db.commit()
                        logger.info(
                            "Execution %s paused: %d findings need credentials",
                            execution.id, result.get("credentials_count", 0),
                        )
                        # 逐漏洞发送缺凭证事件告警（流水线暂停即时触发）
                        _notify_credential_missing_findings(db, task, execution)
                        return {"status": "awaiting_credentials"}
                elif phase == "verify":
                    execution.findings_verified = result.get("findings_verified", 0)
                elif phase == "submit":
                    execution.findings_submitted = result.get("findings_submitted", 0)

                db.commit()
            except Exception as e:
                logger.exception("Phase %s failed for execution %s: %s", phase, execution.id, e)
                try:
                    db.rollback()
                except Exception:
                    pass
                execution.status = "failed"
                execution.error_message = f"Phase '{phase}' failed: {str(e)}"
                db.commit()
                return {"status": "failed", "phase": phase, "error": str(e)}

        check_cancellation(execution_id)
        # Sync VulnTest results before counting (Issue 2 fix)
        _sync_vuln_test_results(execution, db)

        # Update final summary counters
        _update_summary(execution, db)

        # Determine final status. Auto executions may remain in "submitting"
        # while the submission poller waits for asynchronous VulnTest tasks.
        if task.approval_mode == "auto":
            if execution.status == "submitting":
                pending = (
                    db.query(SRCReportFinding)
                    .filter_by(periodic_execution_id=execution.id)
                    .count()
                )
                if pending == 0:
                    execution.status = "completed"
            else:
                execution.status = "completed"
        else:
            pending = (
                db.query(SRCReportFinding)
                .filter_by(periodic_execution_id=execution.id, periodic_status="pending_submit")
                .count()
            )
            execution.status = "completed" if pending == 0 else "submitting"

        db.commit()
        logger.info("Execution %s pipeline complete: status=%s", execution.id, execution.status)
        return {"status": execution.status}

    except Exception as e:
        logger.exception("Pipeline failed for execution %s: %s", execution.id, e)
        try:
            db.rollback()
        except Exception:
            pass
        try:
            execution.status = "failed"
            execution.error_message = str(e)
            db.commit()
        except Exception:
            pass
        return {"status": "failed", "error": str(e)}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _get_phases_order(start_from: str) -> list[str]:
    all_phases = ["fetch", "parse", "testcase", "credential_check", "verify", "submit"]
    if start_from == "verify":
        return ["verify", "submit"]
    if start_from not in all_phases:
        return all_phases
    idx = all_phases.index(start_from)
    return all_phases[idx:]


def _setting_enabled(key: str, default: str = "false") -> bool:
    return str(get_setting(key, default)).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _run_phase(phase: str, execution, task, db) -> dict:
    phase_runners = {
        "fetch": run_fetch_phase,
        "parse": run_parse_phase,
        "testcase": run_testcase_phase,
        "credential_check": run_credential_check_phase,
        "verify": run_verify_phase,
        "submit": run_submit_phase,
    }
    runner = phase_runners.get(phase)
    if runner:
        return runner(execution, task, db) or {}
    return {}


def _update_summary(execution: SRCPeriodicExecution, db: Session):
    findings = db.query(SRCReportFinding).filter_by(periodic_execution_id=execution.id).all()
    execution.findings_valid = sum(1 for f in findings if f.periodic_result in (PERIODIC_VALID, "valid"))
    execution.findings_false_positive = sum(1 for f in findings if f.periodic_result in (PERIODIC_FALSE_POSITIVE, "false_positive"))
    execution.findings_unsupported = sum(1 for f in findings if f.periodic_result in (PERIODIC_UNSUPPORTED, "unsupported"))
    execution.findings_submitted = sum(1 for f in findings if f.periodic_status == "submitted")
    execution.findings_error = sum(1 for f in findings if f.periodic_result in (PERIODIC_ERROR, "error"))


def _ensure_scheme(value: str | None) -> str:
    """为无协议的目标 URL/端点补 https://，使协议差异不进入指纹。"""
    s = str(value or "").strip()
    if not s or "://" in s or s.startswith("/"):
        return s
    return "https://" + s


def _compute_dedup_fingerprint(finding_data: dict) -> str:
    """SHA256 of strongly-normalized key fields for cross-report deduplication.

    归一化：host/path/参数名（去值）+ 规范化漏洞类型。
    协议差异/默认端口/查询参数值/大小写/尾斜杠不影响指纹。
    """
    from types import SimpleNamespace

    from backend.services.bounty_dedup import (
        _normalized_url_parts,
        _normalize_vuln_type,
    )

    finding = SimpleNamespace(
        target_url=_ensure_scheme(finding_data.get("target_url")),
        affected_endpoint=_ensure_scheme(finding_data.get("affected_endpoint")),
    )
    host, path, params = _normalized_url_parts(finding)
    vuln_type = _normalize_vuln_type(finding_data.get("vuln_type"))
    key = "|".join([host, path, "|".join(params), vuln_type])
    return hashlib.sha256(key.encode()).hexdigest()


def _run_dedup_for_execution(execution: SRCPeriodicExecution, task: SRCPeriodicTask, db: Session) -> tuple[int, int]:
    """Run cross-report deduplication for all findings in this execution.

    Computes fingerprints for each finding, then checks against all findings
    within the same periodic_task (across executions) to identify duplicates.

    Returns (duplicate_count, unique_count).
    """
    findings = (
        db.query(SRCReportFinding)
        .filter_by(periodic_execution_id=execution.id)
        .order_by(SRCReportFinding.id)
        .all()
    )
    if not findings:
        return 0, 0

    # 同批次去重保留更早提交(平台报告 ID 更小)的原始记录；同报告内再按本地 id。
    _ext_map: dict[int, str] = {}
    for _f in findings:
        if _f.report_id not in _ext_map:
            _ext_map[_f.report_id] = db.query(SRCReport.external_id).filter_by(
                id=_f.report_id
            ).scalar()

    def _dup_key(_f: SRCReportFinding):
        _ext = str(_ext_map.get(_f.report_id) or "").strip()
        if _ext.isdigit():
            return (int(_ext), _f.id)
        return (1 << 40, _f.id)

    # Step 1: Compute and persist fingerprints for all findings
    for f in findings:
        f.dedup_fingerprint = _compute_dedup_fingerprint({
            "target_url": f.target_url,
            "affected_endpoint": f.affected_endpoint,
            "vuln_type": f.vuln_type,
        })
    db.commit()

    # Step 2: Collect fingerprints and find originals
    fingerprints = [f.dedup_fingerprint for f in findings if f.dedup_fingerprint]
    if not fingerprints:
        return 0, len(findings)

    from backend.services.bounty_dedup import find_dedup_candidates

    # Build a map of same-execution originals only. Historical reports are
    # handled separately so their provenance can point to external SRC reports.
    fp_to_original: dict[str, SRCReportFinding] = {}
    for f in findings:
        if f.dedup_status in LEGACY_DEDUP_DUPLICATE_VALUES:
            continue  # never promote a duplicate to original
        fp = f.dedup_fingerprint
        if fp and (
            fp not in fp_to_original
            or _dup_key(f) < _dup_key(fp_to_original[fp])
        ):
            fp_to_original[fp] = f

    # Step 3: Mark duplicates
    duplicate_count = 0
    unique_count = 0
    affected_report_ids = {finding.report_id for finding in findings}
    history_candidate_limit = (
        getattr(task, "dedup_candidate_limit_override", None) or 10
    )
    for f in findings:
        fp = f.dedup_fingerprint
        if not fp:
            f.dedup_status = DEDUP_UNIQUE
            unique_count += 1
            continue

        original = fp_to_original.get(fp)
        if original and original.id == f.id:
            original = None
        historical = None if original else next(
            (
                candidate
                for candidate in find_dedup_candidates(
                    db,
                    f,
                    limit=history_candidate_limit,
                    exclude_periodic_execution_id=execution.id,
                )
                if candidate.confidence_hint == "same_fingerprint"
            ),
            None,
        )
        semantic_historical = None
        semantic_newer: list[SRCReportFinding] = []
        if not original and not historical:
            semantic_historical, semantic_newer = (
                _find_internal_js_disclosure_semantic_duplicates(
                    db,
                    f,
                    execution.id,
                )
            )
        if original and original.id != f.id:
            _mark_src_finding_duplicate(
                db,
                f,
                original,
                reason="same fingerprint in current periodic task",
                markers=["same_fingerprint"],
            )
            duplicate_count += 1
        elif historical:
            historical_finding = (
                db.query(SRCReportFinding)
                .filter(SRCReportFinding.id == historical.finding_id)
                .first()
            )
            _mark_src_finding_duplicate(
                db,
                f,
                historical_finding,
                reason="same fingerprint as earlier SRC report",
                markers=["same_fingerprint", "same_external_source"],
                fallback_external_id=historical.external_id,
            )
            duplicate_count += 1
        elif semantic_historical:
            _mark_src_finding_duplicate(
                db,
                f,
                semantic_historical,
                reason="same internal JS infrastructure disclosure as earlier SRC report",
                markers=["same_internal_js_infrastructure_disclosure"],
            )
            duplicate_count += 1
        else:
            url_original, url_reason = _judge_same_url_duplicate_with_ai(
                db,
                f,
                limit=history_candidate_limit,
                exclude_periodic_execution_id=execution.id,
            )
            if url_original is not None:
                _mark_src_finding_duplicate(
                    db,
                    f,
                    url_original,
                    reason=url_reason,
                    markers=["same_target_url", "ai_semantic_dedup"],
                )
                duplicate_count += 1
                continue
            f.dedup_status = DEDUP_UNIQUE
            f.dedup_of_finding_id = None
            f.dedup_of_external_id = None
            f.dedup_reason = None
            f.dedup_evidence_markers = []
            unique_count += 1
            # This finding is the earliest with this fingerprint
            if fp not in fp_to_original:
                fp_to_original[fp] = f
            for newer in semantic_newer:
                if _mark_src_finding_duplicate(
                    db,
                    newer,
                    f,
                    reason="same internal JS infrastructure disclosure as earlier SRC report",
                    markers=["same_internal_js_infrastructure_disclosure"],
                ):
                    affected_report_ids.add(newer.report_id)
                    duplicate_count += 1

    recompute_reports_by_ids(db, affected_report_ids)
    db.commit()
    return duplicate_count, unique_count


def run_dedup_for_report(
    report_id: int,
    db: Session,
    *,
    candidate_limit: int = 10,
) -> tuple[int, int]:
    """Run cross-report deduplication for one standalone SRC report.

    Historical/manual SRC report parsing does not always have a periodic
    execution id, but it still needs the same exact/semantic duplicate handling
    as periodic execution parsing.
    """
    findings = (
        db.query(SRCReportFinding)
        .filter_by(report_id=report_id)
        .order_by(SRCReportFinding.id)
        .all()
    )
    if not findings:
        return 0, 0

    for f in findings:
        f.dedup_fingerprint = _compute_dedup_fingerprint(
            {
                "target_url": f.target_url,
                "affected_endpoint": f.affected_endpoint,
                "vuln_type": f.vuln_type,
            }
        )
    db.commit()

    from backend.services.bounty_dedup import find_dedup_candidates

    duplicate_count = 0
    unique_count = 0
    affected_report_ids = {report_id}
    for f in findings:
        historical = next(
            (
                candidate
                for candidate in find_dedup_candidates(
                    db,
                    f,
                    limit=candidate_limit,
                    exclude_periodic_execution_id=f.periodic_execution_id,
                )
                if candidate.confidence_hint == "same_fingerprint"
            ),
            None,
        )
        semantic_historical = None
        semantic_newer: list[SRCReportFinding] = []
        if not historical:
            semantic_historical, semantic_newer = (
                _find_internal_js_disclosure_semantic_duplicates(
                    db,
                    f,
                    f.periodic_execution_id or -1,
                )
            )
        duplicate_marked = False
        if historical:
            historical_finding = (
                db.query(SRCReportFinding)
                .filter(SRCReportFinding.id == historical.finding_id)
                .first()
            )
            if _mark_src_finding_duplicate(
                db,
                f,
                historical_finding,
                reason="same fingerprint as earlier SRC report",
                markers=["same_fingerprint", "same_external_source"],
                fallback_external_id=historical.external_id,
            ):
                duplicate_count += 1
            duplicate_marked = True
        elif semantic_historical:
            if _mark_src_finding_duplicate(
                db,
                f,
                semantic_historical,
                reason="same internal JS infrastructure disclosure as earlier SRC report",
                markers=["same_internal_js_infrastructure_disclosure"],
            ):
                duplicate_count += 1
            duplicate_marked = True
        else:
            url_original, url_reason = _judge_same_url_duplicate_with_ai(
                db,
                f,
                limit=candidate_limit,
                exclude_periodic_execution_id=f.periodic_execution_id,
            )
            if url_original is not None:
                if _mark_src_finding_duplicate(
                    db,
                    f,
                    url_original,
                    reason=url_reason,
                    markers=["same_target_url", "ai_semantic_dedup"],
                ):
                    duplicate_count += 1
                duplicate_marked = True
        if not duplicate_marked:
            f.dedup_status = DEDUP_UNIQUE
            f.dedup_of_finding_id = None
            f.dedup_of_external_id = None
            f.dedup_reason = None
            f.dedup_evidence_markers = []
            unique_count += 1
            for newer in semantic_newer:
                if _mark_src_finding_duplicate(
                    db,
                    newer,
                    f,
                    reason="same internal JS infrastructure disclosure as earlier SRC report",
                    markers=["same_internal_js_infrastructure_disclosure"],
                ):
                    affected_report_ids.add(newer.report_id)
                    duplicate_count += 1

    recompute_reports_by_ids(
        db,
        affected_report_ids | {finding.report_id for finding in findings},
    )
    db.commit()
    return duplicate_count, unique_count


def _mark_src_finding_duplicate(
    db: Session,
    finding: SRCReportFinding,
    original: SRCReportFinding | None,
    *,
    reason: str,
    markers: list[str],
    fallback_external_id: str | None = None,
) -> bool:
    if original is None:
        return False
    # Guard: don't dedup against a finding that is itself a duplicate.
    # Re-parse can otherwise create circular references (A→B, B→A).
    if original.dedup_status in LEGACY_DEDUP_DUPLICATE_VALUES:
        return False
    original_report = (
        db.query(SRCReport)
        .filter(SRCReport.id == original.report_id)
        .first()
    )
    external_id = original_report.external_id if original_report else fallback_external_id
    changed = (
        finding.dedup_status not in LEGACY_DEDUP_DUPLICATE_VALUES
        or finding.dedup_of_finding_id != original.id
        or finding.dedup_of_external_id != external_id
        or finding.dedup_reason != reason
    )
    finding.dedup_status = DEDUP_DUPLICATE
    finding.dedup_of_finding_id = original.id
    finding.dedup_of_external_id = external_id
    finding.dedup_reason = reason
    finding.dedup_evidence_markers = markers
    finding.review_status = REVIEW_REJECTED
    finding.periodic_result = PERIODIC_FALSE_POSITIVE
    finding.periodic_status = PERIODIC_VERIFIED

    from backend.services.bounty_evaluation import clear_bounty_for_non_evaluable_finding
    clear_bounty_for_non_evaluable_finding(db, finding)
    return changed


def _notify_report_empty_safe(task, report, reason: str) -> None:
    """空报告事件告警；失败仅记日志，不影响执行主流程。"""
    try:
        from backend.services.periodic_notification import notify_report_empty

        notify_report_empty(task, report, reason)
    except Exception:
        logger.warning(
            "Empty-report alert failed for report %s", getattr(report, "id", None)
        )


def _notify_finding_unsupported_safe(task, finding, reason) -> None:
    try:
        from backend.services.periodic_notification import (
            notify_finding_unsupported,
        )

        notify_finding_unsupported(task, finding, str(reason or "")[:200])
    except Exception:
        logger.warning(
            "Unsupported-finding alert failed for finding %s",
            getattr(finding, "id", None),
        )


def _notify_severity_findings(db, task, execution) -> None:
    """去重完成后，对命中告警级别的唯一漏洞逐条发送事件。"""
    try:
        from backend.services.periodic_notification import (
            get_notify_config,
            notify_finding_severity,
        )

        levels = get_notify_config(task)["severity_levels"]
        if not levels:
            return
        findings = (
            db.query(SRCReportFinding)
            .filter_by(periodic_execution_id=execution.id)
            .filter(
                SRCReportFinding.dedup_status.in_(LEGACY_DEDUP_UNIQUE_VALUES)
            )
            .all()
        )
        for finding in findings:
            try:
                notify_finding_severity(task, finding)
            except Exception:
                logger.warning(
                    "Severity alert failed for finding %s", finding.id
                )
    except Exception:
        logger.warning(
            "Severity alert sweep failed for execution %s", execution.id
        )


def _notify_credential_missing_findings(db, task, execution) -> None:
    """流水线因缺凭证暂停时，对涉及的漏洞逐条发送事件。"""
    try:
        from backend.services.periodic_notification import (
            notify_finding_credential_missing,
        )

        findings = (
            db.query(SRCReportFinding)
            .filter_by(periodic_execution_id=execution.id)
            .filter(SRCReportFinding.needs_credential.is_(True))
            .all()
        )
        for finding in findings:
            try:
                notify_finding_credential_missing(task, finding)
            except Exception:
                logger.warning(
                    "Credential alert failed for finding %s", finding.id
                )
    except Exception:
        logger.warning(
            "Credential alert sweep failed for execution %s", execution.id
        )


def _notify_report_bounty_thresholds(db, task, execution) -> None:
    """评估完成后按报告聚合赏金合计，达到阈值的报告逐份发送事件。"""
    try:
        from backend.services.periodic_notification import (
            get_notify_config,
            notify_report_bounty_threshold,
        )

        threshold = get_notify_config(task)["report_bounty_threshold"]
        if threshold is None:
            return
        rows = (
            db.query(SRCReport, SRCReportFinding, BountyEvaluation)
            .join(SRCReportFinding, SRCReportFinding.report_id == SRCReport.id)
            .join(
                BountyEvaluation,
                BountyEvaluation.id == SRCReportFinding.latest_bounty_evaluation_id,
            )
            .filter(SRCReportFinding.periodic_execution_id == execution.id)
            .all()
        )
        by_report: dict[int, list] = {}
        for report, finding, evaluation in rows:
            amount = (
                evaluation.final_bounty_amount
                if evaluation.final_bounty_amount is not None
                else evaluation.recommended_bounty_amount
            )
            if amount is None:
                continue
            by_report.setdefault(report.id, []).append(
                (report, finding.title, finding.severity, amount)
            )
        for report_id, entries in by_report.items():
            report = entries[0][0]
            total = sum(float(entry[3]) for entry in entries)
            items = [(e[1], e[2], e[3]) for e in entries]
            try:
                notify_report_bounty_threshold(task, report, total, items)
            except Exception:
                logger.warning(
                    "Bounty threshold alert failed for report %s", report_id
                )
    except Exception:
        logger.warning(
            "Bounty threshold sweep failed for execution %s", execution.id
        )


def _judge_same_url_duplicate_with_ai(
    db: Session,
    finding: SRCReportFinding,
    *,
    limit: int,
    exclude_periodic_execution_id: int | None,
) -> tuple[SRCReportFinding | None, str]:
    """host+URL 一致的候选交 AI 语义判重（指纹失配的同类漏洞兜底）。

    同指纹已确定性判重，此处仅对 URL 命中的历史候选做 AI 语义裁决；
    候选不限制复核结论——重复即表示该漏洞已有人先提出，无论先提的
    那条最终是否误报，后续提交都不再接受处理。
    """
    from backend.core.config import get_setting
    from backend.services.bounty_dedup import (
        find_dedup_candidates,
        judge_duplicate_candidates,
        upsert_dedup_profile,
    )

    enabled = str(get_setting("src_report_dedup_ai_enabled", "true"))
    if enabled.strip().lower() in ("false", "0", "no", "off"):
        return None, ""

    candidates = [
        candidate
        for candidate in find_dedup_candidates(
            db,
            finding,
            limit=limit,
            exclude_periodic_execution_id=exclude_periodic_execution_id,
        )
        if candidate.confidence_hint == "same_target_url"
    ]
    if not candidates:
        return None, ""

    profile = upsert_dedup_profile(db, finding)
    candidate_profiles = []
    for candidate in candidates:
        candidate_finding = (
            db.query(SRCReportFinding)
            .filter_by(id=candidate.finding_id)
            .first()
        )
        if candidate_finding is not None:
            candidate_profiles.append(upsert_dedup_profile(db, candidate_finding))
    if not candidate_profiles:
        return None, ""

    judgement = judge_duplicate_candidates(
        db,
        finding,
        profile,
        candidate_profiles,
        ai_enabled=True,
    )
    if (
        judgement.duplicate_result != "same_vulnerability"
        or not judgement.original_finding_id
    ):
        return None, ""
    original = (
        db.query(SRCReportFinding)
        .filter_by(id=judgement.original_finding_id)
        .first()
    )
    if original is None:
        return None, ""
    return original, judgement.reason or "AI 语义判重：与历史漏洞同源"


def _find_internal_js_disclosure_semantic_duplicates(
    db: Session,
    finding: SRCReportFinding,
    current_execution_id: int,
) -> tuple[SRCReportFinding | None, list[SRCReportFinding]]:
    current_report = (
        db.query(SRCReport)
        .filter(SRCReport.id == finding.report_id)
        .first()
    )
    if current_report is None or not current_report.external_source_key:
        return None, []
    current_key = _internal_js_disclosure_key(finding)
    if current_key is None:
        return None, []

    rows = (
        db.query(SRCReportFinding, SRCReport)
        .join(SRCReport, SRCReport.id == SRCReportFinding.report_id)
        .filter(SRCReportFinding.id != finding.id)
        .filter(SRCReport.external_source_key == current_report.external_source_key)
        .filter(
            (SRCReportFinding.periodic_execution_id.is_(None))
            | (SRCReportFinding.periodic_execution_id != current_execution_id)
        )
        .all()
    )
    current_order = _src_report_order_key(current_report, finding)
    older: list[tuple[tuple[Any, ...], SRCReportFinding]] = []
    newer: list[tuple[tuple[Any, ...], SRCReportFinding]] = []
    current_trusted = _is_trusted_semantic_dedup_anchor(current_report, finding)

    for candidate, candidate_report in rows:
        if _internal_js_disclosure_key(candidate) != current_key:
            continue
        candidate_order = _src_report_order_key(candidate_report, candidate)
        if candidate_order < current_order:
            if _is_trusted_semantic_dedup_anchor(candidate_report, candidate):
                older.append((candidate_order, candidate))
            continue
        if candidate_order > current_order and current_trusted:
            if _is_trusted_semantic_dedup_anchor(candidate_report, candidate):
                newer.append((candidate_order, candidate))

    older.sort(key=lambda item: item[0])
    newer.sort(key=lambda item: item[0])
    return (
        older[0][1] if older else None,
        [candidate for _, candidate in newer],
    )


def _internal_js_disclosure_key(
    finding: SRCReportFinding,
) -> tuple[str, str] | None:
    host = _finding_asset_host(finding)
    if not host:
        return None
    text = _finding_search_text(finding)
    disclosure_terms = (
        "disclosure",
        "exposure",
        "exposed",
        "leak",
        "leaked",
    )
    internal_terms = (
        "internal network",
        "network topology",
        "internal topology",
        "internal infrastructure",
        "internal ip",
        "private ip",
        "private:",
        "internal hostname",
        "service mapping",
        "service mappings",
        "cmex.local",
        "10.",
        "192.168.",
    )
    js_config_terms = (
        "javascript",
        "client-side",
        "bundle",
        "js file",
        "js chunk",
        "js bundle",
        "configuration",
        "config",
        "private:",
    )
    if not any(term in text for term in disclosure_terms):
        return None
    if not any(term in text for term in internal_terms):
        return None
    if not any(term in text for term in js_config_terms):
        return None
    return host, "internal_js_infrastructure_disclosure"


def _finding_asset_host(finding: SRCReportFinding) -> str:
    for value in (finding.target_url, finding.affected_endpoint):
        parsed = urlparse(str(value or ""))
        if parsed.hostname:
            return parsed.hostname.lower()
    return ""


def _finding_search_text(finding: SRCReportFinding) -> str:
    return " ".join(
        str(value or "")
        for value in (
            finding.title,
            finding.vuln_type,
            finding.target_url,
            finding.affected_endpoint,
            finding.description,
            finding.request_example,
        )
    ).lower()


def _is_trusted_semantic_dedup_anchor(
    report: SRCReport,
    finding: SRCReportFinding,
) -> bool:
    report_group = str(report.external_state_group or "").lower()
    if report_group in {"confirmed", "informational"}:
        return True
    if str(finding.periodic_result or "").strip() in {
        PERIODIC_VALID,
        VERIFY_REPRODUCED,
        REVIEW_CONFIRMED,
    }:
        return True
    if str(finding.periodic_result or "").lower() in {
        "valid",
        "reproduced",
        "confirmed",
    }:
        return True
    if str(finding.verify_result or "").strip() in {VERIFY_REPRODUCED, REVIEW_CONFIRMED}:
        return True
    if str(finding.verify_result or "").lower() in {"reproduced", "confirmed"}:
        return True
    return str(finding.review_status or "").strip() == REVIEW_CONFIRMED or str(finding.review_status or "").lower() == "confirmed"


def _src_report_order_key(
    report: SRCReport,
    finding: SRCReportFinding,
) -> tuple[Any, ...]:
    return (
        report.submitted_at
        or report.created_at
        or datetime.max,
        report.id or 0,
        finding.id or 0,
    )


def _build_fetch_prompt(skill_md: str, exec_dir: str, last_fetched_at: str | None) -> str:
    time_filter = ""
    if last_fetched_at and last_fetched_at != "never":
        time_filter = f"""## 增量拉取控制
- 上次成功拉取时间：{last_fetched_at} (UTC)
- **严格只拉取** created_at 或 updated_at 在此时间之后的新报告
- 如果 API 支持 ?since= / ?updated_after= 参数直接使用；不支持则按时间倒序遍历，遇到旧报告跳过但**继续往后翻页**，直到 API 返回空数据
- **不要**全量拉取后再筛选
"""
    else:
        time_filter = """## 首次拉取
- 当前任务从未成功拉取过报告，请拉取所有可用的历史报告
"""

    return f"""你是一个 JSON 数据提取程序。**你的唯一输出必须是 JSON 数组，除此之外不能有任何文字。**

## 输出格式（必须严格遵守）

完成后，输出必须是且仅是：
```json
[
  {{
    "filename": "报告文件名",
    "file_type": "docx/doc/html/md",
    "external_id": "外部ID",
    "external_title": "外部报告标题",
    "external_url": "外部报告URL",
    "submitter_handle": "提交者昵称或账号",
    "submitted_at": "提交时间，ISO 8601 格式；未知则为 null",
    "raw_text": "提取的纯文本（前50000字符，如提取失败则为空字符串）"
  }}
]
```
- 整个回复以 `[` 开头，`]` 结尾
- **禁止**在任何位置输出解释、说明、摘要、或任何非 JSON 文本
- 即使某份报告下载失败或提取为空，也必须将其加入数组，raw_text 设为 ""

## 任务步骤

1. 阅读 skill.md 的"取数配置（Fetch）"部分，理解 API 地址、方法、认证。

2. 从第 1 页开始逐页调用 API，每页 10 条。处理所有页面直到 API 返回空数据。

3. 对**每一份**报告，下载文件保存到 `{exec_dir}/`，然后提取纯文本：
   统一使用 Python 提取脚本：
   ```
   python3 /app/backend/services/src_report_extractor.py <filepath> <type>
   ```
   type 为: docx / doc / html / md
   每份报告都必须处理，**禁止跳过**，即使脚本返回空也要输出 raw_text=""

{time_filter}
## skill.md 配置
{skill_md}"""


def _extract_ai_result_text(stdout: str) -> str:
    """Extract human-readable AI output from claude CLI stdout for diagnostics."""
    try:
        outer = json.loads(stdout)
        if isinstance(outer, dict):
            result = outer.get("result", "")
            if isinstance(result, str):
                return result[:1000]
            return json.dumps(result, ensure_ascii=False)[:1000]
    except (json.JSONDecodeError, ValueError):
        pass
    return stdout[:1000]


def _parse_fetch_output(stdout: str) -> list[dict]:
    """Parse AI fetch output into report list.

    Uses bracket-matching (string-aware) for robust JSON extraction.
    """
    import re
    inner_text = stdout

    # Strategy 0: unwrap Claude structured output envelope
    try:
        envelope = json.loads(stdout)
        if isinstance(envelope, dict) and "result" in envelope:
            result_val = envelope["result"]
            inner_text = result_val if isinstance(result_val, str) else json.dumps(result_val, ensure_ascii=False)
    except (json.JSONDecodeError, ValueError):
        pass

    raw_data = None

    # Strategy 1: string-aware bracket-matching — find the first '[' and its
    # matching ']' while skipping brackets inside JSON string values. This
    # handles raw_text fields that contain unbalanced bracket characters.
    start_pos = inner_text.find("[")
    if start_pos >= 0:
        depth = 0
        end_pos = -1
        in_string = False
        escape_next = False
        for i in range(start_pos, len(inner_text)):
            c = inner_text[i]
            if escape_next:
                escape_next = False
                continue
            if in_string:
                if c == '\\':
                    escape_next = True
                elif c == '"':
                    in_string = False
            else:
                if c == '"':
                    in_string = True
                elif c == '[':
                    depth += 1
                elif c == ']':
                    depth -= 1
                    if depth == 0:
                        end_pos = i + 1
                        break
        if end_pos > start_pos:
            try:
                data = json.loads(inner_text[start_pos:end_pos])
                if isinstance(data, list):
                    raw_data = data
            except json.JSONDecodeError:
                pass

    # Strategy 2: extract from ```json ... ``` blocks
    if raw_data is None:
        json_blocks = re.findall(r"```(?:json)?\s*(\[[\s\S]*?\])\s*```", inner_text)
        for block in json_blocks:
            try:
                data = json.loads(block)
                if isinstance(data, list):
                    raw_data = data
                    break
            except json.JSONDecodeError:
                continue

    # Strategy 3: parse whole text as JSON (stripped)
    if raw_data is None:
        cleaned = re.sub(r'^```(?:json)?\s*\n?', '', inner_text.strip())
        cleaned = re.sub(r'\n?```\s*$', '', cleaned)
        cleaned = cleaned.strip()
        try:
            data = json.loads(cleaned)
            if isinstance(data, list):
                raw_data = data
            elif isinstance(data, dict):
                for key in ("reports", "items", "data", "results"):
                    if key in data and isinstance(data[key], list):
                        raw_data = data[key]
                        break
        except (json.JSONDecodeError, ValueError):
            pass

    if raw_data is None:
        logger.warning("All fetch parse strategies failed. first 500: %s", inner_text[:500])
        return []

    # Normalize to report format
    reports = []
    for item in raw_data:
        if not isinstance(item, dict):
            continue
        reports.append({
            "filename": item.get("filename", "unknown"),
            "file_type": item.get("file_type", "html"),
            "external_id": item.get("external_id", ""),
            "external_title": item.get("external_title"),
            "external_url": item.get("external_url"),
            "submitter_handle": item.get("submitter_handle"),
            "submitted_at": item.get("submitted_at"),
            "external_state": item.get("external_state"),
            "external_severity": item.get("external_severity"),
            "external_labels": item.get("external_labels"),
            "external_target": item.get("external_target"),
            "external_company": item.get("external_company"),
            "external_program": item.get("external_program"),
            "external_raw_metadata": item.get("external_raw_metadata"),
            "_sync_error": item.get("_sync_error"),
            "raw_text": item.get("raw_text", ""),
        })
    return reports


def _parse_fetched_submitted_at(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        logger.warning("Ignoring invalid fetched submitted_at value: %r", value)
        return None


def _detect_credential_need(testcase: dict, description: str) -> bool:
    """Detect if a finding likely needs manual credential input for verification.

    Only checks for explicit authentication requirements — not general keywords.
    """
    combined = json.dumps(testcase, ensure_ascii=False) + " " + description
    # Skip weak-password findings — they describe the credentials to try
    skip_types = ("弱口令", "弱密码", "weak password", "weak credential")
    if any(kw in combined.lower() for kw in skip_types):
        return False
    triggers = [
        "cookie:", "session:", "token:", "Authorization:",
        "越权", "未授权访问", "需要登录",
    ]
    return any(kw.lower() in combined.lower() for kw in triggers)


def _submit_to_audit(execution: SRCPeriodicExecution, task: SRCPeriodicTask, db: Session,
                     findings: list[SRCReportFinding] | None = None) -> int:
    """Submit verified findings to audit API, grouped by report. Retry up to 3 times per report.

    Args:
        findings: Optional pre-filtered list of findings to submit. When None,
                  queries for periodic_status='verified' (auto-submit mode).
                  When provided, uses the caller's filtered list (manual submit).
    """
    if not task.skill_md_raw:
        logger.warning("No skill.md for task %s, cannot submit to audit", task.id)
        return 0

    # Use caller-provided findings, or query for auto-submit findings
    if findings is None:
        findings = (
            db.query(SRCReportFinding)
            .filter_by(periodic_execution_id=execution.id)
            .filter(SRCReportFinding.periodic_status.in_(LEGACY_PERIODIC_VERIFIED_VALUES))
            .all()
        )

    from collections import defaultdict
    by_report = defaultdict(list)
    for f in findings:
        by_report[f.report_id].append(f)

    # Fetch report external IDs
    report_map = {}
    if by_report:
        reports = db.query(SRCReport).filter(SRCReport.id.in_(by_report.keys())).all()
        report_map = {r.id: r for r in reports}

    submitted = 0
    for report_id, report_findings in by_report.items():
        report = report_map.get(report_id)
        success = False
        for attempt in range(1, MAX_AUDIT_RETRIES + 1):
            try:
                ok = _submit_report_batch(report, report_findings, task, attempt)
                if ok:
                    success = True
                    break
            except Exception as e:
                logger.error("Audit submit attempt %d failed for report %s: %s", attempt, report_id, e)

        if success:
            for f in report_findings:
                f.periodic_status = "submitted"
                submitted += 1
        else:
            logger.warning(
                "Audit submit FAILED for report %s (%d findings) after %d attempts",
                report_id, len(report_findings), MAX_AUDIT_RETRIES,
            )

    if submitted:
        recompute_reports_by_ids(db, by_report.keys())
    db.commit()
    logger.info("Phase SUBMIT: %d/%d findings submitted (%d reports)",
                 submitted, len(findings), len(by_report))
    return submitted


def _submit_report_batch(report, findings, task: SRCPeriodicTask, attempt: int) -> bool:
    """Submit all findings from one report as a batch to the audit API."""

    findings_list = []
    for f in findings:
        findings_list.append({
            "title": f.title,
            "severity": f.severity,
            "vuln_type": f.vuln_type,
            "target_url": f.target_url,
            "description": f.description or "",
            "periodic_result": f.periodic_result,
            "verify_result": f.verify_result,
        })

    report_info = {
        "filename": report.filename if report else "unknown",
        "external_id": report.filename.replace(".html", "").replace(".txt", "") if report else "unknown",
    }

    payload = {
        "report": report_info,
        "findings": findings_list,
        "summary": {
            "total": len(findings),
            "valid": sum(1 for f in findings if f.periodic_result in (PERIODIC_VALID, "valid")),
            "false_positive": sum(1 for f in findings if f.periodic_result in (PERIODIC_FALSE_POSITIVE, "false_positive")),
            "unsupported": sum(1 for f in findings if f.periodic_result in (PERIODIC_UNSUPPORTED, "unsupported")),
        },
    }

    max_turns = get_setting("claude_src_report_max_turns", "50")
    output_format = get_setting("claude_output_format", "json")

    prompt = (
        f"根据 skill.md 的审计提交配置，将一份报告的验证结果提交到审计系统。\n\n"
        f"## skill.md 配置\n{task.skill_md_raw}\n\n"
        f"## 要提交的报告数据\n```json\n{json.dumps(payload, ensure_ascii=False, indent=2)}\n```\n\n"
        f"要求: 按 skill.md 中 audit 部分的 body_template 格式提交，输出 JSON: "
        f"{{\"submitted\": true/false, \"status_code\": <code>, \"detail\": \"...\"}}\n"
        f"仅输出 JSON。"
    )

    cmd = [
        "claude", "--print",
        "--output-format", output_format,
        "--max-turns", max_turns,
        "--allowedTools", "Bash,WebFetch",
        "--dangerously-skip-permissions",
        "-p", prompt,
    ]
    env = get_claude_env()

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env)
        stdout = result.stdout or ""

        inner_text = stdout
        try:
            outer = json.loads(stdout)
            if isinstance(outer, dict) and "result" in outer:
                inner_text = str(outer["result"])
        except (json.JSONDecodeError, ValueError):
            pass

        import re
        inner_text = re.sub(r'^```(?:json)?\s*\n?', '', inner_text.strip())
        inner_text = re.sub(r'\n?```\s*$', '', inner_text)
        inner_text = inner_text.strip()

        try:
            data = json.loads(inner_text)
            return bool(data.get("submitted"))
        except (json.JSONDecodeError, ValueError):
            pass
    except subprocess.TimeoutExpired:
        logger.error("Audit submit timeout for report %s (attempt %d)",
                      report.filename if report else "?", attempt)
    except Exception as e:
        logger.error("Audit submit error for report %s: %s",
                      report.filename if report else "?", e)

    return False
