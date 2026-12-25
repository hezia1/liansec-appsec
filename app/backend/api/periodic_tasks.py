"""Periodic SRC Verification Task API — CRUD, trigger, connectivity test, execution management."""

import json
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.services.bounty_queries import (
    has_active_effective_bounty_rule as _has_active_effective_bounty_rule,
    latest_evaluation_map as _latest_evaluation_map,
)
from backend.core.auth import get_current_user, get_user_project_ids
from backend.core.config import get_setting
from backend.core.database import get_db
from backend.core.module_permissions import require_module_http_access, require_module_write_access
from backend.core.audit import audit_logger
from backend.core.trace_context import get_trace_id
from backend.services.periodic_cancellation import (
    cancellation_requested, request_periodic_cancellation, track_periodic_operation,
)
from backend.db.models import (
    BountyEvaluation,
    BountyScoringRuleVersion,
    SRCPeriodicTask,
    SRCPeriodicExecution,
    SRCPeriodicExecutionReport,
    SRCReportFinding,
    SRCReport,
    User,
    VulnTest,
    Project,
    ProjectMember,
)
from backend.services.bounty_evaluation import (
    evaluate_src_findings_for_rule,
    filter_bounty_evaluable_findings,
)
from backend.services.src_report_status import recompute_reports_by_ids

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/periodic-tasks", tags=["periodic-tasks"], dependencies=[Depends(require_module_http_access("src_reports"))])

PERIODIC_TASKS_BASE = Path("app-data/periodic_tasks")
MAX_HISTORY_STATES = 50
MAX_HISTORY_STATE_LENGTH = 100


class HistorySyncRequest(BaseModel):
    states: list[str] | None = Field(default=None, max_length=MAX_HISTORY_STATES)
    # None = 使用 src_history_sync_batch_size 设置的每批上限（默认 50）
    max_reports: int | None = Field(default=None, ge=1, le=500)
    page_size: int = Field(default=20, ge=1, le=100)
    skip_latest: int = Field(default=0, ge=0, le=1000)
    parse_new: bool = True
    verify_mode: Literal["none"] = "none"


def _validate_history_sync_states(states: list[str] | None) -> list[str] | None:
    """形状校验（字符串/长度/去重）；合法状态集由服务层 _selected_states 裁决。"""
    if states is None:
        return None
    selected: list[str] = []
    for state in states:
        if not isinstance(state, str):
            raise HTTPException(status_code=422, detail="SRC history state must be a string")
        normalized = str(state or "").strip()
        if not normalized:
            continue
        if len(normalized) > MAX_HISTORY_STATE_LENGTH:
            raise HTTPException(
                status_code=422,
                detail=(
                    "SRC history state must be "
                    f"{MAX_HISTORY_STATE_LENGTH} characters or fewer"
                ),
            )
        if normalized not in selected:
            selected.append(normalized)
    return selected


def _validate_active_bounty_rule_version(db: Session, version_id: int) -> None:
    version = (
        db.query(BountyScoringRuleVersion)
        .filter_by(id=version_id, status="active")
        .first()
    )
    if not version:
        raise HTTPException(
            status_code=400,
            detail="Bounty rule version must exist and be active",
        )


def _money(value) -> float | None:
    return float(value) if value is not None else None


def _parse_notify_config(raw) -> dict | None:
    """解析任务 notify_config（JSON 字符串或 dict），非法输入返回 None。"""
    import json as _json

    if raw is None or raw == "":
        return None
    if isinstance(raw, dict):
        data = raw
    else:
        try:
            data = _json.loads(str(raw))
        except (TypeError, ValueError):
            raise HTTPException(
                status_code=400, detail="notify_config must be valid JSON"
            )
    if not isinstance(data, dict):
        raise HTTPException(
            status_code=400, detail="notify_config must be a JSON object"
        )
    return data


def _require_safe_webhook_url(url: str | None) -> None:
    if not url:
        return
    from backend.services.periodic_notification import validate_webhook_url

    try:
        validate_webhook_url(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _evaluation_to_dict(evaluation: BountyEvaluation | None) -> dict | None:
    if evaluation is None:
        return None
    return {
        "id": evaluation.id,
        "finding_id": evaluation.finding_id,
        "rule_version_id": evaluation.rule_version_id,
        "status": evaluation.status,
        "eligibility_result": evaluation.eligibility_result,
        "recommended_severity": evaluation.recommended_severity,
        "severity_reason": evaluation.severity_reason,
        "recommended_bounty_amount": _money(evaluation.recommended_bounty_amount),
        "bounty_range_min": _money(evaluation.bounty_range_min),
        "bounty_range_max": _money(evaluation.bounty_range_max),
        "bounty_currency": evaluation.bounty_currency,
        "bounty_position": evaluation.bounty_position,
        "bounty_reason": evaluation.bounty_reason,
        "duplicate_result": evaluation.duplicate_result,
        "duplicate_confidence": evaluation.duplicate_confidence,
        "duplicate_of_finding_id": evaluation.duplicate_of_finding_id,
        "duplicate_reason": evaluation.duplicate_reason,
        "operator_reply": evaluation.operator_reply,
        "evaluation_confidence": evaluation.evaluation_confidence,
        "final_eligibility_result": evaluation.final_eligibility_result,
        "final_severity": evaluation.final_severity,
        "final_bounty_amount": _money(evaluation.final_bounty_amount),
        "final_operator_reply": evaluation.final_operator_reply,
        "override_reason": evaluation.override_reason,
        "overridden_by": evaluation.overridden_by,
        "overridden_at": (
            evaluation.overridden_at.isoformat()
            if evaluation.overridden_at
            else None
        ),
        "evaluated_at": (
            evaluation.evaluated_at.isoformat()
            if evaluation.evaluated_at
            else None
        ),
    }


def _require_periodic_bounty_config_write(
    db: Session,
    user: User,
    *,
    project_id: int | None,
    task: SRCPeriodicTask | None = None,
) -> None:
    if user.role == "admin":
        return

    if project_id is None:
        if task is None or task.created_by == user.id:
            return
        raise HTTPException(
            status_code=403,
            detail=(
                "Only the projectless task owner or admin can update "
                "bounty config"
            ),
        )

    membership = (
        db.query(ProjectMember)
        .filter_by(project_id=project_id, user_id=user.id)
        .first()
    )
    if membership and membership.role in ("owner", "editor"):
        return
    raise HTTPException(
        status_code=403,
        detail="Requires project owner/editor or admin to write bounty config",
    )


def _require_periodic_task_write(
    db: Session,
    user: User,
    *,
    project_id: int | None,
    task: SRCPeriodicTask | None = None,
) -> None:
    require_module_write_access(db, user, "src_reports")
    if user.role == "admin":
        return

    if project_id is None:
        if task is None or task.created_by == user.id:
            return
        raise HTTPException(
            status_code=403,
            detail="Only the projectless task owner or admin can update task",
        )

    membership = (
        db.query(ProjectMember)
        .filter_by(project_id=project_id, user_id=user.id)
        .first()
    )
    if membership and membership.role in ("owner", "editor"):
        return
    raise HTTPException(
        status_code=403,
        detail="Requires project owner/editor or admin to update task",
    )


def _require_periodic_task_access(db: Session, user: User, task: SRCPeriodicTask) -> None:
    if user.role == "admin":
        return
    if task.project_id is None:
        if task.created_by == user.id:
            return
        raise HTTPException(status_code=403, detail="No access to this task")
    if task.project_id in get_user_project_ids(db, user):
        return
    raise HTTPException(status_code=403, detail="No access to this project")


def _task_capabilities(db: Session, user: User, task: SRCPeriodicTask) -> dict:
    try:
        _require_periodic_task_write(db, user, project_id=task.project_id, task=task)
    except HTTPException:
        return {"manage": False}
    return {"manage": True}


def _validate_dedup_candidate_limit(value: int | None) -> None:
    if value is not None and not (1 <= value <= 50):
        raise HTTPException(
            status_code=400,
            detail="dedup_candidate_limit_override must be between 1 and 50",
        )


def _resolve_periodic_bounty_rule_version_id(
    db: Session,
    *,
    bounty_enabled: bool,
    project_id: int | None,
    bounty_rule_version_id: int | None,
) -> int | None:
    if bounty_enabled and bounty_rule_version_id is None and project_id:
        project = db.query(Project).filter_by(id=project_id).first()
        bounty_rule_version_id = (
            project.bounty_rule_version_id if project else None
        )

    if bounty_rule_version_id is not None:
        _validate_active_bounty_rule_version(db, bounty_rule_version_id)
    return bounty_rule_version_id


def _parse_optional_json(value: str | None):
    if not value:
        return None
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        raise HTTPException(status_code=400, detail="Invalid MCP policy JSON")


def _set_if_present(obj, key: str, value):
    if value is not None or hasattr(obj, key):
        setattr(obj, key, value)


def _source_kind(task: SRCPeriodicTask) -> str:
    return getattr(task, "source_kind", None) or "skill"


def _require_src_mcp_profile_for_use(db: Session, user: User, profile_id: int):
    try:
        from backend.services.src_mcp_profiles import get_src_mcp_profile_for_use
    except ImportError:
        raise HTTPException(status_code=503, detail="SRC MCP profile service unavailable")
    return get_src_mcp_profile_for_use(db, user, profile_id)


# ---------------------------------------------------------------------------
# Task CRUD
# ---------------------------------------------------------------------------


@router.get("/options")
def periodic_task_options(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    def allowed(check, project_id):
        try:
            check(db, user, project_id=project_id)
            return True
        except HTTPException:
            return False
    accessible = get_user_project_ids(db, user)
    projects = db.query(Project).filter(Project.id.in_(accessible), Project.is_active.is_(True)).order_by(Project.name).all()
    versions = db.query(BountyScoringRuleVersion).filter_by(status="active").order_by(BountyScoringRuleVersion.rule_set_id, BountyScoringRuleVersion.version_number.desc()).all()
    return {"projects": [{"id": project.id, "name": project.name,
                          "can_write": allowed(_require_periodic_task_write, project.id),
                          "can_bounty": allowed(_require_periodic_bounty_config_write, project.id)} for project in projects],
            "rule_versions": [{"id": version.id, "rule_set_id": version.rule_set_id,
                               "version_number": version.version_number, "status": version.status} for version in versions],
            "capabilities": {"create_standalone": allowed(_require_periodic_task_write, None),
                             "configure_bounty_standalone": allowed(_require_periodic_bounty_config_write, None)}}


@router.post("")
async def create_periodic_task(
    skill_md: UploadFile | None = File(None),
    name: str = Form(...),
    project_id: int | None = Form(None),
    description: str | None = Form(None),
    source_kind: str = Form("skill"),
    mcp_credential_profile_id: int | None = Form(None),
    mcp_server_name: str | None = Form(None),
    mcp_fetch_instructions: str | None = Form(None),
    mcp_read_policy: str | None = Form(None),
    mcp_write_policy: str | None = Form(None),
    schedule_type: str = Form("daily"),
    cron_expression: str | None = Form(None),
    time_window_start: str | None = Form(None),
    time_window_end: str | None = Form(None),
    approval_mode: str = Form("auto"),
    auto_verify: bool | None = Form(None),  # Deprecated, use approval_mode
    webhook_type: str | None = Form(None),
    webhook_url: str | None = Form(None),
    notify_config: str | None = Form(None),
    bounty_enabled: bool = Form(False),
    bounty_rule_version_id: int | None = Form(None),
    dedup_candidate_limit_override: int | None = Form(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Create a new periodic SRC verification task."""
    if project_id:
        accessible = get_user_project_ids(db, user)
        if project_id not in accessible:
            raise HTTPException(status_code=403, detail="No access to this project")

    if source_kind not in ("skill", "mcp"):
        raise HTTPException(status_code=400, detail="source_kind must be skill or mcp")

    content = None
    if source_kind == "skill":
        if skill_md is None:
            raise HTTPException(status_code=400, detail="skill_md is required for source_kind=skill")
        if skill_md.filename and not skill_md.filename.endswith(".md"):
            raise HTTPException(status_code=400, detail="Config file must be a .md file")
        content = (await skill_md.read()).decode("utf-8", errors="replace")
    elif source_kind == "mcp":
        if mcp_credential_profile_id is None:
            raise HTTPException(status_code=400, detail="mcp_credential_profile_id is required for source_kind=mcp")
        _require_src_mcp_profile_for_use(db, user, mcp_credential_profile_id)

    if schedule_type not in ("hourly", "daily", "weekly", "cron"):
        raise HTTPException(status_code=400, detail=f"Invalid schedule_type: {schedule_type}")

    if schedule_type == "cron" and not cron_expression:
        raise HTTPException(status_code=400, detail="cron_expression required for schedule_type=cron")

    if webhook_type and webhook_type not in ("wecom", "feishu", "dingtalk", "custom"):
        raise HTTPException(status_code=400, detail=f"Invalid webhook_type: {webhook_type}")
    _require_safe_webhook_url(webhook_url)

    if approval_mode not in ("auto", "manual", "none"):
        raise HTTPException(status_code=400, detail=f"Invalid approval_mode: {approval_mode}. Must be auto, manual, or none")

    # Backward compat: if auto_verify is explicitly provided, derive approval_mode
    if auto_verify is not None:
        approval_mode = "auto" if auto_verify else "manual"

    if (
        bounty_enabled
        or bounty_rule_version_id is not None
        or dedup_candidate_limit_override is not None
    ):
        _require_periodic_bounty_config_write(
            db,
            user,
            project_id=project_id,
        )
    _validate_dedup_candidate_limit(dedup_candidate_limit_override)
    bounty_rule_version_id = _resolve_periodic_bounty_rule_version_id(
        db,
        bounty_enabled=bounty_enabled,
        project_id=project_id,
        bounty_rule_version_id=bounty_rule_version_id,
    )

    task = SRCPeriodicTask(
        project_id=project_id,
        name=name,
        description=description,
        skill_md_raw=content,
        schedule_type=schedule_type,
        cron_expression=cron_expression,
        time_window_start=time_window_start,
        time_window_end=time_window_end,
        approval_mode=approval_mode,
        webhook_type=webhook_type,
        notify_config=_parse_notify_config(notify_config),
        webhook_url=webhook_url,
        status="active",
        bounty_enabled=bounty_enabled,
        bounty_rule_version_id=bounty_rule_version_id,
        dedup_candidate_limit_override=dedup_candidate_limit_override,
        created_by=user.id,
    )
    _set_if_present(task, "source_kind", source_kind)
    _set_if_present(task, "mcp_credential_profile_id", mcp_credential_profile_id)
    _set_if_present(task, "mcp_server_name", mcp_server_name)
    _set_if_present(task, "mcp_fetch_instructions", mcp_fetch_instructions)
    _set_if_present(task, "mcp_read_policy", _parse_optional_json(mcp_read_policy))
    _set_if_present(task, "mcp_write_policy", _parse_optional_json(mcp_write_policy))
    db.add(task)
    db.commit()
    db.refresh(task)

    if source_kind == "skill":
        # Save skill.md to disk
        task_dir = PERIODIC_TASKS_BASE / str(task.id)
        task_dir.mkdir(parents=True, exist_ok=True)
        skill_path = task_dir / "skill.md"
        skill_path.write_text(content or "", encoding="utf-8")
        task.skill_md_path = str(skill_path)
        db.commit()

        # Promote preview fetch script if available (generated by prior connectivity test)
        from backend.services.periodic_connectivity import promote_fetch_script
        promote_fetch_script(task.id)

    # Register with scheduler
    _register_scheduler(task)

    audit_logger.log(
        action="periodic_task.create",
        user=user,
        resource_type="periodic_task",
        resource_id=str(task.id),
        details={"name": name, "schedule_type": schedule_type, "source_kind": source_kind},
    )

    return _task_to_dict(task)


@router.post("/connectivity-test")
def connectivity_test_preview(
    body: dict,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Run connectivity test without a task — for preview during task creation."""
    _require_periodic_task_write(db, user, project_id=None)
    skill_md_content = body.get("skill_md_content", "")
    if not skill_md_content:
        raise HTTPException(status_code=400, detail="skill_md_content is required")

    from backend.services.periodic_connectivity import run_connectivity_test
    result = run_connectivity_test(skill_md_content)
    return result


@router.post("/test-webhook")
def test_webhook(
    body: dict,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Send a test message to the configured webhook URL."""
    _require_periodic_task_write(db, user, project_id=None)
    webhook_type = body.get("webhook_type", "")
    webhook_url = body.get("webhook_url", "")
    if not webhook_type or not webhook_url:
        raise HTTPException(status_code=400, detail="webhook_type and webhook_url are required")
    _require_safe_webhook_url(webhook_url)

    import requests as req
    test_text = "LianSec SRC 周期验证 — 通知测试消息。如果您收到此消息，说明 Webhook 配置正确。"

    try:
        if webhook_type == "wecom":
            payload = {"msgtype": "text", "text": {"content": test_text}}
        elif webhook_type == "feishu":
            payload = {"msg_type": "text", "content": {"text": test_text}}
        elif webhook_type == "dingtalk":
            payload = {"msgtype": "text", "text": {"content": test_text}}
        else:  # custom
            payload = {"type": "test", "message": test_text}

        resp = req.post(webhook_url, json=payload, timeout=15, allow_redirects=False)
        if 300 <= resp.status_code < 400:
            return {"success": False, "detail": "Webhook redirects are not allowed for security reasons"}
        if resp.status_code < 400:
            return {"success": True, "detail": f"HTTP {resp.status_code}"}
        return {"success": False, "detail": f"HTTP {resp.status_code}: {resp.text[:200]}"}
    except req.RequestException as e:
        logger.error("Webhook test failed: %s", e)
        return {"success": False, "detail": "Webhook request failed"}


@router.get("")
async def list_periodic_tasks(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    project_id: int | None = None,
    status: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
):
    """List periodic tasks with pagination and filtering."""
    query = db.query(SRCPeriodicTask)

    if project_id:
        accessible = get_user_project_ids(db, user)
        if project_id not in accessible:
            raise HTTPException(status_code=403, detail="No access to this project")
        query = query.filter_by(project_id=project_id)
    elif user.role != "admin":
        accessible = get_user_project_ids(db, user)
        query = query.filter(
            or_(
                SRCPeriodicTask.project_id.in_(accessible),
                (SRCPeriodicTask.project_id.is_(None))
                & (SRCPeriodicTask.created_by == user.id),
            )
        )

    if status:
        query = query.filter_by(status=status)

    total = query.count()
    tasks = (
        query.order_by(SRCPeriodicTask.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    creator_ids = [t.created_by for t in tasks if t.created_by]
    creators = {}
    if creator_ids:
        users = db.query(User).filter(User.id.in_(creator_ids)).all()
        creators = {u.id: u.username for u in users}

    items = []
    for i, t in enumerate(tasks):
        d = _task_to_dict(t, creators)
        d["display_order"] = (page - 1) * page_size + i + 1
        items.append(d)

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items,
    }


@router.get("/{task_id}/reports")
def list_periodic_task_reports(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    external_state_group: str | None = None,
    external_state: str | None = None,
    source_type: str | None = None,
    query: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
):
    """List canonical SRC reports scoped to one periodic task."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_access(db, user, task)

    linked_report_ids = [
        row[0]
        for row in (
            db.query(SRCPeriodicExecutionReport.report_id)
            .filter_by(periodic_task_id=task_id)
            .distinct()
            .all()
        )
    ]
    report_query = db.query(SRCReport)
    if linked_report_ids:
        report_query = report_query.filter(
            or_(
                SRCReport.id.in_(linked_report_ids),
                SRCReport.periodic_task_id == task_id,
            )
        )
    else:
        report_query = report_query.filter(SRCReport.periodic_task_id == task_id)
    if source_type:
        report_query = report_query.filter(SRCReport.source_type == source_type)
    if external_state:
        report_query = report_query.filter(SRCReport.external_state == external_state)
    if external_state_group:
        report_query = report_query.filter(
            SRCReport.external_state_group == external_state_group
        )
    if query:
        pattern = f"%{query}%"
        report_query = report_query.filter(
            (SRCReport.filename.ilike(pattern))
            | (SRCReport.external_id.ilike(pattern))
            | (SRCReport.external_title.ilike(pattern))
            | (SRCReport.external_target.ilike(pattern))
        )

    total = report_query.count()
    reports = (
        report_query.order_by(
            SRCReport.submitted_at.desc().nullslast(),
            SRCReport.last_seen_at.desc().nullslast(),
            SRCReport.created_at.desc().nullslast(),
            SRCReport.id.desc(),
        )
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [_periodic_report_to_dict(report) for report in reports],
    }


@router.get("/{task_id}")
async def get_periodic_task(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get periodic task detail."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_access(db, user, task)

    creator_name = None
    if task.created_by:
        creator = db.query(User).filter_by(id=task.created_by).first()
        creator_name = creator.username if creator else None

    # Compute cross-execution summary
    executions = db.query(SRCPeriodicExecution).filter_by(task_id=task_id).all()
    total_executions = len(executions)
    total_reports_processed = sum(e.reports_fetched or 0 for e in executions)
    total_findings = sum(e.findings_parsed or 0 for e in executions)
    total_valid = sum(e.findings_valid or 0 for e in executions)
    total_fp = sum(e.findings_false_positive or 0 for e in executions)
    total_unsupported = sum(e.findings_unsupported or 0 for e in executions)
    total_submitted = sum(e.findings_submitted or 0 for e in executions)

    result = _task_to_dict(task, {task.created_by: creator_name} if creator_name else {})
    result["capabilities"] = _task_capabilities(db, user, task)
    result["summary"] = {
        "total_executions": total_executions,
        "total_reports_processed": total_reports_processed,
        "total_findings": total_findings,
        "total_valid": total_valid,
        "total_false_positive": total_fp,
        "total_unsupported": total_unsupported,
        "total_submitted": total_submitted,
    }

    return result


@router.put("/{task_id}")
async def update_periodic_task(
    task_id: int,
    body: dict,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Update periodic task configuration."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")

    allowed = {
        "name", "description", "schedule_type", "cron_expression",
        "time_window_start", "time_window_end", "approval_mode",
        "webhook_type", "webhook_url", "notify_config", "project_id", "bounty_enabled",
        "bounty_rule_version_id", "dedup_candidate_limit_override",
        "source_kind", "mcp_credential_profile_id", "mcp_server_name",
        "mcp_fetch_instructions", "mcp_read_policy", "mcp_write_policy",
    }
    bounty_fields = {
        "bounty_enabled",
        "bounty_rule_version_id",
        "dedup_candidate_limit_override",
    }
    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )
    if "project_id" in body and body["project_id"] != task.project_id:
        _require_periodic_task_write(
            db,
            user,
            project_id=body["project_id"],
            task=task,
        )
    if any(key in body for key in bounty_fields):
        _require_periodic_bounty_config_write(
            db,
            user,
            project_id=task.project_id,
            task=task,
        )
        target_project_id = body.get("project_id", task.project_id)
        if target_project_id != task.project_id:
            _require_periodic_bounty_config_write(
                db,
                user,
                project_id=target_project_id,
                task=task,
            )
        _validate_dedup_candidate_limit(
            body.get(
                "dedup_candidate_limit_override",
                task.dedup_candidate_limit_override,
            )
        )
        if "bounty_rule_version_id" in body and body["bounty_rule_version_id"] is None:
            body["bounty_rule_version_id"] = None
        else:
            body["bounty_rule_version_id"] = (
                _resolve_periodic_bounty_rule_version_id(
                    db,
                    bounty_enabled=body.get("bounty_enabled", task.bounty_enabled),
                    project_id=target_project_id,
                    bounty_rule_version_id=body.get(
                        "bounty_rule_version_id",
                        task.bounty_rule_version_id,
                    ),
                )
            )

    changed_schedule = False
    if "source_kind" in body and body["source_kind"] not in ("skill", "mcp"):
        raise HTTPException(status_code=400, detail="source_kind must be skill or mcp")
    target_source_kind = body.get("source_kind", _source_kind(task))
    if target_source_kind == "mcp":
        profile_id = body.get(
            "mcp_credential_profile_id",
            getattr(task, "mcp_credential_profile_id", None),
        )
        if profile_id is None:
            raise HTTPException(status_code=400, detail="mcp_credential_profile_id is required for source_kind=mcp")
        _require_src_mcp_profile_for_use(db, user, profile_id)

    if "notify_config" in body:
        body["notify_config"] = _parse_notify_config(body.get("notify_config"))
    if "webhook_url" in body:
        _require_safe_webhook_url(body.get("webhook_url"))

    for key, value in body.items():
        if key in allowed:
            old_val = getattr(task, key, None)
            setattr(task, key, value)
            if key in ("schedule_type", "cron_expression", "time_window_start", "time_window_end"):
                if old_val != value:
                    changed_schedule = True

    task.updated_at = datetime.now(timezone.utc)
    db.commit()

    if changed_schedule:
        _remove_scheduler(task_id)
        if task.status == "active":
            _register_scheduler(task)

    audit_logger.log(
        action="periodic_task.update",
        user=user,
        resource_type="periodic_task",
        resource_id=str(task_id),
    )

    return _task_to_dict(task)


@router.delete("/{task_id}")
async def delete_periodic_task(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delete periodic task and all associated data."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )

    active_execution = db.query(SRCPeriodicExecution.id).filter(
        SRCPeriodicExecution.task_id == task_id,
        SRCPeriodicExecution.status.notin_(["completed", "failed", "cancelled"]),
    ).first()
    from backend.services.periodic_cancellation import operations_active
    executions = db.query(SRCPeriodicExecution).filter_by(task_id=task_id).all()
    active_children = db.query(VulnTest.id).join(SRCReportFinding, SRCReportFinding.vuln_test_id == VulnTest.id).join(SRCPeriodicExecution, SRCPeriodicExecution.id == SRCReportFinding.periodic_execution_id).filter(SRCPeriodicExecution.task_id == task_id, VulnTest.status.in_(["pending", "running"])).first()
    unconfirmed = any((execution.status != "cancelled" and cancellation_requested(execution.id)) or operations_active(task_id, execution.id) for execution in executions)
    if active_execution or active_children or unconfirmed:
        raise HTTPException(409, "Cancel active executions and wait for stop confirmation before deleting this task")
    _remove_scheduler(task_id)

    # Clean up files
    task_dir = PERIODIC_TASKS_BASE / str(task_id)
    if task_dir.exists():
        shutil.rmtree(task_dir, ignore_errors=True)

    audit_logger.log(
        action="periodic_task.delete",
        user=user,
        resource_type="periodic_task",
        resource_id=str(task_id),
        details={"name": task.name},
    )

    # Delete in correct FK order:
    # vuln_test_findings → vuln_tests → findings → reports → executions → task

    # 0. Collect VulnTest IDs linked to this task's findings
    vuln_test_ids = (
        db.query(SRCReportFinding.vuln_test_id)
        .join(SRCReport, SRCReportFinding.report_id == SRCReport.id)
        .filter(SRCReport.periodic_task_id == task_id)
        .filter(SRCReportFinding.vuln_test_id.isnot(None))
        .all()
    )
    vt_ids = [row[0] for row in vuln_test_ids if row[0]]
    if vt_ids:
        other_references = db.query(SRCReportFinding.vuln_test_id).filter(
            SRCReportFinding.vuln_test_id.in_(vt_ids),
            SRCReportFinding.report_id.notin_(db.query(SRCReport.id).filter(SRCReport.periodic_task_id == task_id)),
        ).all()
        shared_ids = {row[0] for row in other_references}
        vt_ids = [test_id for test_id in vt_ids if test_id not in shared_ids]

    if vt_ids:
        from backend.db.models import VulnTestFinding, ProjectVulnerability

        # 1a. Clear FK from src_report_findings to vuln_tests
        db.query(SRCReportFinding).filter(
            SRCReportFinding.vuln_test_id.in_(vt_ids)
        ).update({"vuln_test_id": None}, synchronize_session=False)

        # 1a.5 Clear FK: project_vulnerabilities → vuln_tests
        db.query(ProjectVulnerability).filter(
            ProjectVulnerability.dast_verified_by_test_id.in_(vt_ids)
        ).update({"dast_verified_by_test_id": None}, synchronize_session=False)

        # 1b. Delete VulnTestFinding rows
        db.query(VulnTestFinding).filter(
            VulnTestFinding.vuln_test_id.in_(vt_ids)
        ).delete(synchronize_session=False)

        # 1c. Delete VulnTest rows
        db.query(VulnTest).filter(VulnTest.id.in_(vt_ids)).delete(synchronize_session=False)

    # 1d. Delete external actions before findings (FK order)
    from backend.db.models import SRCExternalAction
    db.query(SRCExternalAction).filter(
        SRCExternalAction.periodic_task_id == task_id
    ).delete(synchronize_session=False)

    # 2. Delete findings for this task's reports
    db.query(SRCReportFinding).filter(
        SRCReportFinding.report_id.in_(
            db.query(SRCReport.id).filter(SRCReport.periodic_task_id == task_id)
        )
    ).delete(synchronize_session=False)

    # 2.5 Delete execution-report links before reports (FK order)
    report_ids = (
        db.query(SRCReport.id).filter(SRCReport.periodic_task_id == task_id).all()
    )
    if report_ids:
        db.query(SRCPeriodicExecutionReport).filter(
            SRCPeriodicExecutionReport.report_id.in_(
                [r[0] for r in report_ids]
            )
        ).delete(synchronize_session=False)

    # 3. Delete reports
    db.query(SRCReport).filter_by(periodic_task_id=task_id).delete()

    # 4. Delete executions
    db.query(SRCPeriodicExecution).filter_by(task_id=task_id).delete()

    # 5. Delete task
    db.delete(task)
    db.commit()

    return {"message": "Periodic task deleted"}


# ---------------------------------------------------------------------------
# Task actions
# ---------------------------------------------------------------------------


@router.post("/{task_id}/trigger")
async def trigger_periodic_task(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Manually trigger a periodic task execution."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )

    if task.status not in ("active", "paused"):
        raise HTTPException(status_code=400, detail=f"Task is {task.status}, cannot trigger")

    # Check lock
    from backend.services.periodic_executor import acquire_lock, release_lock

    lock_ok = acquire_lock(task_id, db)
    if not lock_ok:
        latest_exec = (
            db.query(SRCPeriodicExecution)
            .filter_by(task_id=task_id)
            .order_by(SRCPeriodicExecution.id.desc())
            .first()
        )
        if latest_exec is not None and latest_exec.status == "submitting":
            # 提交中仅是等异步 VulnTest 收尾（管线主体已结束，锁由
            # submission poller 持有）。审核不实时，允许并行触发新一轮。
            release_lock(task_id, db)
            lock_ok = acquire_lock(task_id, db)
    if not lock_ok:
        raise HTTPException(status_code=409, detail="Task is already running — wait for current execution to complete")


    try:
        from sqlalchemy import func
        max_num = (
            db.query(func.max(SRCPeriodicExecution.execution_number))
            .filter_by(task_id=task_id)
            .scalar()
        )
        next_num = (max_num + 1) if max_num else 1
        execution = SRCPeriodicExecution(
            task_id=task_id,
            execution_number=next_num,
            status="running",
            phase="fetch",
            started_at=datetime.now(timezone.utc),
        )
        db.add(execution)
        db.commit()
        db.refresh(execution)

        from backend.tasks.periodic_task import periodic_execution_task
        periodic_execution_task.delay(execution.id, task_id, trace_id=get_trace_id())

        audit_logger.log(
            action="periodic_task.trigger",
            user=user,
            resource_type="periodic_task",
            resource_id=str(task_id),
            details={"execution_id": execution.id},
        )

        return {"execution_id": execution.id, "execution_number": execution.execution_number, "status": "dispatched"}
    except Exception:
        release_lock(task_id, db)
        raise


@router.post("/{task_id}/mcp/fetch-report")
def fetch_mcp_report(
    task_id: int,
    body: dict,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Fetch a single report from an MCP-backed SRC task and continue parsing it."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    if _source_kind(task) != "mcp":
        raise HTTPException(status_code=400, detail="Targeted MCP fetch requires source_kind=mcp")

    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )

    external_id = str(body.get("external_id") or "").strip()
    if not external_id:
        raise HTTPException(status_code=400, detail="external_id is required")
    force_refresh = bool(body.get("force_refresh", False))

    from sqlalchemy import func

    max_num = (
        db.query(func.max(SRCPeriodicExecution.execution_number))
        .filter_by(task_id=task_id)
        .scalar()
    )
    execution = SRCPeriodicExecution(
        task_id=task_id,
        execution_number=(max_num + 1) if max_num else 1,
        status="running",
        phase="fetch",
        started_at=datetime.now(timezone.utc),
    )
    _set_if_present(
        execution,
        "fetch_scope",
        {"target_external_id": external_id, "force_refresh": force_refresh},
    )
    db.add(execution)
    db.commit()
    db.refresh(execution)

    with track_periodic_operation(task_id, api_request=True):
        from backend.services.src_mcp_runner import fetch_reports_via_mcp

        if cancellation_requested(execution.id):
            return {"execution_id": execution.id, "status": "cancelling"}
        result = fetch_reports_via_mcp(
            task,
            execution,
            db,
            target_external_id=external_id,
            force_refresh=force_refresh,
        )
        if cancellation_requested(execution.id):
            return {"execution_id": execution.id, "status": "cancelling"}
        execution.reports_fetched = result.get("reports_fetched", 0)
        _set_if_present(execution, "fetched_report_ids", result.get("report_ids", []))
        _set_if_present(
            execution,
            "fetch_scope",
            {"target_external_id": external_id, "force_refresh": force_refresh},
        )
        execution.phase = "parse"
        db.commit()

        from backend.tasks.periodic_task import periodic_execution_continue_task
        periodic_execution_continue_task.delay(
            execution.id,
            task_id,
            trace_id=get_trace_id(),
            start_from_phase="parse",
        )

        audit_logger.log(
            action="periodic_task.mcp_fetch_report",
            user=user,
            resource_type="periodic_execution",
            resource_id=str(execution.id),
            details={"task_id": task_id, "external_id": external_id},
        )

        return {
            "execution_id": execution.id,
            "reports_fetched": execution.reports_fetched,
            "report_ids": getattr(execution, "fetched_report_ids", result.get("report_ids", [])),
            "fetch_scope": getattr(execution, "fetch_scope", None),
            "status": "dispatched",
        }


@router.post("/{task_id}/sync-history")
def sync_periodic_task_history(
    task_id: int,
    body: HistorySyncRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Manually backfill historical reports for an MCP-backed SRC task."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")

    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )
    if _source_kind(task) != "mcp":
        raise HTTPException(
            status_code=400,
            detail="History sync is supported for MCP periodic tasks",
        )
    selected_states = _validate_history_sync_states(body.states)

    from backend.services.periodic_executor import acquire_lock, release_lock

    if not acquire_lock(task_id, db):
        raise HTTPException(
            status_code=409,
            detail="Task is already running — wait for current execution to complete",
        )

    from backend.services.src_history_sync import sync_task_history

    with track_periodic_operation(task_id, api_request=True):
        parse_dispatched = False
        try:
            batch_limit = int(
                str(get_setting("src_history_sync_batch_size", "50") or "50")
            )
            effective_max_reports = body.max_reports or batch_limit
            try:
                result = sync_task_history(
                    db,
                    task,
                    states=selected_states,
                    max_reports=effective_max_reports,
                    page_size=body.page_size,
                    skip_latest=body.skip_latest,
                    parse_new=body.parse_new,
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            if cancellation_requested(result["execution_id"]):
                result["status"] = "cancelling"
                return result
            report_ids = result.get("report_ids", [])
            pending_parse_count = 0
            if body.parse_new and report_ids:
                pending_parse_count = (
                    db.query(SRCReport.id)
                    .filter(SRCReport.id.in_(report_ids))
                    .filter(SRCReport.parse_status.in_(("待解析", "pending")))
                    .count()
                )
            result["reports_parse_queued"] = pending_parse_count
            if pending_parse_count > 0:
                from backend.tasks.periodic_task import periodic_execution_continue_task

                periodic_execution_continue_task.delay(
                    result["execution_id"],
                    task_id,
                    trace_id=get_trace_id(),
                    start_from_phase="parse",
                )
                parse_dispatched = True
                result["status"] = "parse_dispatched"
            result["verify_mode"] = body.verify_mode
            return result
        finally:
            if not parse_dispatched:
                release_lock(task_id, db)


@router.post("/{task_id}/pause")
async def pause_periodic_task(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Pause a periodic task."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )

    task.status = "paused"
    db.commit()
    _remove_scheduler(task_id)

    audit_logger.log(
        action="periodic_task.pause",
        user=user,
        resource_type="periodic_task",
        resource_id=str(task_id),
    )

    return {"message": "Task paused", "status": "paused"}


@router.post("/{task_id}/resume")
async def resume_periodic_task(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Resume a paused periodic task."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )

    task.status = "active"
    db.commit()
    _register_scheduler(task)

    audit_logger.log(
        action="periodic_task.resume",
        user=user,
        resource_type="periodic_task",
        resource_id=str(task_id),
    )

    return {"message": "Task resumed", "status": "active"}


@router.post("/{task_id}/test-connectivity")
async def test_connectivity(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Test fetch and audit API connectivity for a periodic task."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )

    if _source_kind(task) == "mcp":
        profile_id = getattr(task, "mcp_credential_profile_id", None)
        if profile_id is None:
            raise HTTPException(
                status_code=400,
                detail="mcp_credential_profile_id is required for MCP task",
            )
        try:
            profile = _require_src_mcp_profile_for_use(db, user, profile_id)
            from backend.core.config import get_setting
            from backend.services.src_mcp_profiles import (
                resolve_src_mcp_runtime_config,
                src_mcp_profile_to_dict,
            )

            allow_private_http = (
                str(get_setting("src_mcp_allow_private_http", "false"))
                .strip()
                .lower()
                in {"1", "true", "yes", "on"}
            )
            runtime_config = resolve_src_mcp_runtime_config(
                db,
                user,
                profile,
                allow_private_http=allow_private_http,
            )
            server_names = list(
                (runtime_config.get("mcpServers") or {}).keys()
            )
            selected_server = getattr(task, "mcp_server_name", None)
            if selected_server and selected_server not in server_names:
                raise HTTPException(
                    status_code=400,
                    detail=f"MCP server not found in profile: {selected_server}",
                )
            return {
                "task_id": task_id,
                "status": "ok",
                "source_kind": "mcp",
                "overall_ok": True,
                "fetch_ok": True,
                "fetch_detail": "MCP profile resolved and task source is configured",
                "audit_ok": True,
                "audit_detail": "Writeback is human-gated; no write tool was called",
                "mcp_profile": src_mcp_profile_to_dict(profile),
                "server_names": server_names,
                "selected_server": selected_server,
            }
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not task.skill_md_raw:
        raise HTTPException(status_code=400, detail="No skill.md content found")

    from backend.tasks.periodic_task import periodic_connectivity_test_task

    result = periodic_connectivity_test_task.delay(
        task.skill_md_raw, task_id, trace_id=get_trace_id()
    )
    return {"task_id": task_id, "celery_task_id": result.id, "status": "dispatched"}


# ---------------------------------------------------------------------------
# Execution endpoints
# ---------------------------------------------------------------------------


@router.get("/{task_id}/executions")
async def list_executions(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
):
    """List execution history for a periodic task."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_access(db, user, task)

    query = db.query(SRCPeriodicExecution).filter_by(task_id=task_id)
    total = query.count()
    executions = (
        query.order_by(SRCPeriodicExecution.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [_execution_to_dict(e) for e in executions],
    }


@router.get("/{task_id}/executions/{execution_id}")
async def get_execution(
    task_id: int,
    execution_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get execution detail with findings list and VulnTest enrichment."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_access(db, user, task)

    execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id, task_id=task_id).first()
    if not execution:
        raise HTTPException(status_code=404, detail="Execution not found")

    findings = (
        db.query(SRCReportFinding)
        .filter_by(periodic_execution_id=execution_id)
        .order_by(SRCReportFinding.report_id, SRCReportFinding.id)
        .all()
    )

    # Pre-load all VulnTest records for enrichment
    vt_ids = [f.vuln_test_id for f in findings if f.vuln_test_id]
    vuln_test_map: dict[int, VulnTest] = {}
    findings_failed = 0
    if vt_ids:
        vuln_tests = db.query(VulnTest).filter(VulnTest.id.in_(vt_ids)).all()
        vuln_test_map = {vt.id: vt for vt in vuln_tests}
        # Count findings whose VulnTest crashed (failed/timeout — not completed)
        findings_failed = sum(
            1 for f in findings
            if f.vuln_test_id
            and (vt := vuln_test_map.get(f.vuln_test_id))
            and vt.status in ("failed", "timeout")
        )

    latest_evaluations = _latest_evaluation_map(db, findings)

    # Group findings by report_id with per-report display_order.
    from collections import defaultdict
    report_order = []
    findings_by_report = defaultdict(list)
    seen_report_ids = set()
    for f in findings:
        findings_by_report[f.report_id].append(f)
        if f.report_id not in seen_report_ids:
            seen_report_ids.add(f.report_id)
            report_order.append(f.report_id)

    report_map = {}
    if report_order:
        reports = db.query(SRCReport).filter(SRCReport.id.in_(report_order)).all()
        report_map = {r.id: r for r in reports}

    links = (
        db.query(SRCPeriodicExecutionReport)
        .filter_by(periodic_execution_id=execution_id, periodic_task_id=task_id)
        .order_by(SRCPeriodicExecutionReport.id.asc())
        .all()
    )
    link_report_ids = [link.report_id for link in links]
    if link_report_ids:
        linked_reports = db.query(SRCReport).filter(SRCReport.id.in_(link_report_ids)).all()
        report_map.update({r.id: r for r in linked_reports})

    report_groups = []
    if links:
        linked_report_ids_set = set()
        for link in links:
            linked_report_ids_set.add(link.report_id)
            report_findings = findings_by_report.get(link.report_id, [])
            report = report_map.get(link.report_id)
            report_groups.append(
                _execution_report_group_to_dict(
                    link,
                    report,
                    report_findings,
                    vuln_test_map,
                    latest_evaluations,
                    db,
                )
            )
        for report_id in report_order:
            if report_id in linked_report_ids_set:
                continue
            report_findings = findings_by_report[report_id]
            report = report_map.get(report_id)
            report_groups.append(
                _execution_report_group_to_dict(
                    None,
                    report,
                    report_findings,
                    vuln_test_map,
                    latest_evaluations,
                    db,
                    fallback_report_id=report_id,
                )
            )
    else:
        for report_id in report_order:
            report_findings = findings_by_report[report_id]
            report = report_map.get(report_id)
            report_groups.append(
                _execution_report_group_to_dict(
                    None,
                    report,
                    report_findings,
                    vuln_test_map,
                    latest_evaluations,
                    db,
                    fallback_report_id=report_id,
                )
            )

    # Flat findings list with per-execution display_order (backwards compatible)
    flat_findings = [
        _finding_to_dict(
            f,
            display_order=i + 1,
            vuln_test_map=vuln_test_map,
            evaluation_map=latest_evaluations,
        )
        for i, f in enumerate(findings)
    ]

    result = {
        **_execution_to_dict(execution),
        "capabilities": _task_capabilities(db, user, task),
        "findings": flat_findings,
        "report_groups": report_groups,
        "findings_failed": findings_failed,
    }
    result["capabilities"]["cancel"] = result["capabilities"]["manage"] and execution.status != "cancelled" and (
        result.get("cancel_requested", False)
        or execution.status not in {"completed", "failed", "cancelled"}
        or any(test.status in {"pending", "running"} for test in vuln_test_map.values())
    )
    return result


@router.put("/{task_id}/executions/{execution_id}/findings/{finding_id}")
async def update_finding(
    task_id: int,
    execution_id: int,
    finding_id: int,
    body: dict,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Update a finding (credentials, status, result)."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )
    execution = (
        db.query(SRCPeriodicExecution)
        .filter_by(id=execution_id, task_id=task_id)
        .first()
    )
    if not execution:
        raise HTTPException(status_code=404, detail="Execution not found")
    with track_periodic_operation(task_id, api_request=True):
        _require_execution_work_allowed(execution)

        finding = (
            db.query(SRCReportFinding)
            .filter_by(id=finding_id, periodic_execution_id=execution_id)
            .first()
        )
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")

        allowed = {
            "needs_credential", "credential_data", "periodic_status",
            "periodic_result", "test_auth_type", "test_auth_config",
            "severity", "title", "target_url", "description",
        }
        for key, value in body.items():
            if key in allowed:
                setattr(finding, key, value)

        recompute_reports_by_ids(db, [finding.report_id])
        db.commit()

        audit_logger.log(
            action="periodic_task.update_finding",
            user=user,
            resource_type="src_report_finding",
            resource_id=str(finding_id),
            details={"execution_id": execution_id},
        )

        return _finding_to_dict(finding)


def _require_execution_work_allowed(execution):
    if execution.status in {"cancelling", "cancelled"} or cancellation_requested(execution.id):
        raise HTTPException(409, "This execution is being cancelled or has been cancelled")


@router.post("/{task_id}/executions/{execution_id}/cancel")
async def cancel_periodic_execution(task_id: int, execution_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(404, "Periodic task not found")
    _require_periodic_task_write(db, user, project_id=task.project_id, task=task)
    execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id, task_id=task_id).with_for_update().populate_existing().first()
    if not execution:
        raise HTTPException(404, "Execution not found")
    if execution.status == "cancelled":
        return {"execution_id": execution.id, "status": "cancelled"}
    try:
        requested = cancellation_requested(execution.id)
        if execution.status in {"completed", "failed"} and not requested:
            from backend.services.periodic_cancellation import operations_active
            active_child = db.query(VulnTest.id).join(SRCReportFinding, SRCReportFinding.vuln_test_id == VulnTest.id).filter(SRCReportFinding.periodic_execution_id == execution.id, VulnTest.status.in_(["pending", "running"])).first()
            if not active_child and not operations_active(task_id, execution.id):
                raise HTTPException(409, "This execution has already finished")
        request_periodic_cancellation(execution.id, user.id)
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(503, "Cancellation coordination is unavailable; request was not confirmed") from exc
    execution.status = "cancelling"
    db.commit()
    try:
        from backend.tasks.periodic_task import periodic_cancel_execution_task
        confirmation = periodic_cancel_execution_task.delay(execution.id, task_id)
    except Exception as exc:
        execution.error_message = "Cancellation requested; stop confirmation was not queued. Retry cancellation."
        db.commit()
        raise HTTPException(503, "Cancellation requested but stop confirmation could not be queued; retry cancellation") from exc
    audit_logger.log(action="periodic_execution.cancel_request", user=user, resource_type="periodic_execution", resource_id=str(execution.id))
    return {"execution_id": execution.id, "status": "cancelling", "confirmation_task_id": confirmation.id}


@router.post("/{task_id}/executions/{execution_id}/continue")
async def continue_execution(
    task_id: int,
    execution_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Continue a paused execution after credentials are filled."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")

    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )

    execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id, task_id=task_id).first()
    if not execution:
        raise HTTPException(status_code=404, detail="Execution not found")
    with track_periodic_operation(task_id, api_request=True):
        _require_execution_work_allowed(execution)

        if execution.status not in ("awaiting_credentials", "completed"):
            raise HTTPException(status_code=400, detail=f"Execution is {execution.status}, not awaiting_credentials or completed")

        # DON'T change status here — the Celery task will set it to "running" itself.
        # Setting it early causes the task to see "running" instead of "awaiting_credentials"
        # and return immediately without doing any work.

        from backend.tasks.periodic_task import periodic_execution_continue_task
        periodic_execution_continue_task.delay(execution_id, task_id, trace_id=get_trace_id())

        audit_logger.log(
            action="periodic_task.continue_execution",
            user=user,
            resource_type="periodic_execution",
            resource_id=str(execution_id),
            details={"task_id": task_id},
        )

        return {"execution_id": execution_id, "status": "dispatched"}


@router.post("/{task_id}/executions/{execution_id}/submit")
async def submit_execution_findings(
    task_id: int,
    execution_id: int,
    body: dict | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Submit verified findings to audit API (for semi-auto mode or retry)."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")

    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )

    execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id, task_id=task_id).first()
    if not execution:
        raise HTTPException(status_code=404, detail="Execution not found")
    with track_periodic_operation(task_id, api_request=True):
        _require_execution_work_allowed(execution)

        finding_ids = (body or {}).get("finding_ids", [])
        if finding_ids:
            findings = (
                db.query(SRCReportFinding)
                .filter(
                    SRCReportFinding.id.in_(finding_ids),
                    SRCReportFinding.periodic_execution_id == execution_id,
                )
                .all()
            )
        else:
            findings = (
                db.query(SRCReportFinding)
                .filter_by(
                    periodic_execution_id=execution_id,
                    periodic_status="pending_submit",
                )
                .all()
            )

        if not findings:
            raise HTTPException(status_code=400, detail="No findings to submit")

        if _source_kind(task) == "mcp":
            from backend.services.periodic_executor import (
                _evaluate_bounty_for_execution,
                _should_run_rule_based_bounty,
            )
            from backend.services.src_external_actions import create_external_action_drafts

            if _should_run_rule_based_bounty(execution, task, db):
                _evaluate_bounty_for_execution(execution, task, db)
            drafted = create_external_action_drafts(db, task, execution, findings=findings)

            audit_logger.log(
                action="periodic_task.submit",
                user=user,
                resource_type="periodic_execution",
                resource_id=str(execution_id),
                details={"submitted": 0, "external_actions_drafted": drafted, "total": len(findings)},
            )

            return {
                "submitted": 0,
                "total": len(findings),
                "external_actions_drafted": drafted,
            }

        from backend.services.periodic_executor import (
            _evaluate_bounty_for_execution,
            _should_run_rule_based_bounty,
            _submit_to_audit,
        )
        submitted = _submit_to_audit(execution, task, db, findings=findings)

        if _should_run_rule_based_bounty(execution, task, db):
            _evaluate_bounty_for_execution(execution, task, db)

        audit_logger.log(
            action="periodic_task.submit",
            user=user,
            resource_type="periodic_execution",
            resource_id=str(execution_id),
            details={"submitted": submitted, "total": len(findings)},
        )

        return {"submitted": submitted, "total": len(findings)}


@router.post("/{task_id}/executions/{execution_id}/evaluate-bounty")
async def evaluate_periodic_execution_bounty(
    task_id: int,
    execution_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Evaluate all findings in a periodic execution against task rules."""
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")

    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )

    execution = (
        db.query(SRCPeriodicExecution)
        .filter_by(id=execution_id, task_id=task_id)
        .first()
    )
    if not execution:
        raise HTTPException(status_code=404, detail="Execution not found")
    with track_periodic_operation(task_id, api_request=True):
        _require_execution_work_allowed(execution)

        findings = (
            db.query(SRCReportFinding)
            .filter_by(periodic_execution_id=execution_id)
            .all()
        )
        if not findings:
            return {"evaluated": 0, "evaluation_ids": [], "skipped_unverified": 0}
        eligible_findings = filter_bounty_evaluable_findings(findings)
        skipped_unverified = len(findings) - len(eligible_findings)

        if not _has_active_effective_bounty_rule(
            db,
            eligible_findings,
            task.bounty_rule_version_id,
        ):
            if not eligible_findings:
                evaluate_src_findings_for_rule(
                    db,
                    findings,
                    task.bounty_rule_version_id,
                    candidate_limit=task.dedup_candidate_limit_override,
                )
                recompute_reports_by_ids(
                    db,
                    [finding.report_id for finding in findings],
                )
                db.commit()
                return {
                    "evaluated": 0,
                    "evaluation_ids": [],
                    "skipped_unverified": skipped_unverified,
                }
            raise HTTPException(
                status_code=400,
                detail="bounty_rule_version_id required for bounty evaluation",
            )

        evaluations = evaluate_src_findings_for_rule(
            db,
            findings,
            task.bounty_rule_version_id,
            candidate_limit=task.dedup_candidate_limit_override,
        )
        if not evaluations:
            recompute_reports_by_ids(
                db,
                [finding.report_id for finding in findings],
            )
            db.commit()
            return {
                "evaluated": 0,
                "evaluation_ids": [],
                "skipped_unverified": skipped_unverified,
            }

        recompute_reports_by_ids(
            db,
            [finding.report_id for finding in findings],
        )
        db.commit()
        evaluation_ids = [evaluation.id for evaluation in evaluations]

        audit_logger.log(
            action="periodic_task.bounty_evaluate",
            user=user,
            resource_type="periodic_execution",
            resource_id=str(execution_id),
            details={
                "task_id": task_id,
                "evaluated": len(evaluation_ids),
                "skipped_unverified": skipped_unverified,
            },
        )

        return {
            "evaluated": len(evaluation_ids),
            "evaluation_ids": evaluation_ids,
            "skipped_unverified": skipped_unverified,
        }


@router.post("/{task_id}/executions/{execution_id}/review")
async def review_execution_findings(
    task_id: int,
    execution_id: int,
    body: dict,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Review findings in manual approval mode. Approve or reject individual findings,
    then continue the pipeline (testcase -> verify -> submit).

    Body: {"finding_ids": [1,2,3], "action": "approve"|"reject"}
    """
    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_write(
        db,
        user,
        project_id=task.project_id,
        task=task,
    )

    execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id, task_id=task_id).first()
    if not execution:
        raise HTTPException(status_code=404, detail="Execution not found")
    with track_periodic_operation(task_id, api_request=True):
        _require_execution_work_allowed(execution)

        if execution.status != "awaiting_review":
            raise HTTPException(status_code=400,
                                detail=f"Execution is {execution.status}, not awaiting_review")

        finding_ids = body.get("finding_ids", [])
        action = body.get("action", "")
        if not finding_ids or not isinstance(finding_ids, list):
            raise HTTPException(status_code=400, detail="finding_ids must be a non-empty list")
        if action not in ("approve", "reject"):
            raise HTTPException(status_code=400, detail="action must be 'approve' or 'reject'")

        findings = (
            db.query(SRCReportFinding)
            .filter(
                SRCReportFinding.id.in_(finding_ids),
                SRCReportFinding.periodic_execution_id == execution_id,
            )
            .all()
        )
        if not findings:
            raise HTTPException(status_code=404, detail="No findings found")

        approved_count = 0
        rejected_count = 0
        rejected_findings = []
        for f in findings:
            if action == "approve":
                f.review_status = "已确认"
                f.periodic_status = "待验证"
                approved_count += 1
            else:
                f.review_status = "已驳回"
                f.periodic_result = "误报"
                f.periodic_status = "已验证"
                from backend.services.bounty_evaluation import clear_bounty_for_non_evaluable_finding
                clear_bounty_for_non_evaluable_finding(db, f)
                rejected_findings.append(f)
                rejected_count += 1

        recompute_reports_by_ids(db, [finding.report_id for finding in findings])
        db.commit()

        external_actions_drafted = 0
        if rejected_findings and _source_kind(task) == "mcp":
            from backend.services.src_external_actions import create_external_action_drafts

            external_actions_drafted = create_external_action_drafts(
                db,
                task,
                execution,
                findings=rejected_findings,
            )

        # Check if any findings still need review
        pending = (
            db.query(SRCReportFinding)
            .filter_by(periodic_execution_id=execution_id)
            .filter(SRCReportFinding.review_status.in_(("待复核", "pending_review")))
            .count()
        )

        audit_logger.log(
            action="periodic_task.review",
            user=user,
            resource_type="periodic_execution",
            resource_id=str(execution_id),
            details={
                "action": action,
                "finding_ids": finding_ids,
                "approved": approved_count,
                "rejected": rejected_count,
                "external_actions_drafted": external_actions_drafted,
                "pending": pending,
            },
        )

        # If all findings have been reviewed, continue pipeline
        if pending == 0:
            execution.status = "running"
            execution.phase = "testcase"
            db.commit()

            from backend.tasks.periodic_task import periodic_execution_continue_task
            periodic_execution_continue_task.delay(execution_id, task_id, trace_id=get_trace_id(),
                                                   start_from_phase="testcase")

            return {
                "action": action,
                "approved": approved_count,
                "rejected": rejected_count,
                "external_actions_drafted": external_actions_drafted,
                "pending": 0,
                "continued": True,
                "message": "All findings reviewed. Pipeline continuing to verification.",
            }

        return {
            "action": action,
            "approved": approved_count,
            "rejected": rejected_count,
            "external_actions_drafted": external_actions_drafted,
            "pending": pending,
            "continued": False,
            "message": f"{pending} finding(s) still need review.",
        }


@router.get("/{task_id}/bounty-summary")
async def get_task_bounty_summary(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Bounty overview for a periodic task — display-only stats.

    ``allocated_amount`` is the total bounty money this task has actually
    sent to the external SRC platform (sum over sent actions), project-scoped
    when the task belongs to a project. Bounty amounts themselves always come
    from rule-based evaluations; the project total_bounty budget never
    participates in scoring.
    """
    from backend.db.models import SRCExternalAction

    task = db.query(SRCPeriodicTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    _require_periodic_task_access(db, user, task)

    project = (
        db.query(Project).filter_by(id=task.project_id).first()
        if task.project_id
        else None
    )
    total_budget = (
        float(project.total_bounty)
        if (project and project.total_bounty is not None)
        else None
    )
    currency = (project.bounty_currency if project else None) or "CNY"

    sent_actions = db.query(SRCExternalAction).filter(
        SRCExternalAction.status == "sent"
    )
    if project is not None:
        project_task_ids = [
            row[0]
            for row in db.query(SRCPeriodicTask.id)
            .filter(SRCPeriodicTask.project_id == project.id)
            .all()
        ]
        sent_actions = sent_actions.filter(
            SRCExternalAction.periodic_task_id.in_(project_task_ids)
        )
        scope = "project"
    else:
        sent_actions = sent_actions.filter(
            SRCExternalAction.periodic_task_id == task_id
        )
        scope = "task"
    allocated = round(
        sum(_sent_action_amount(a) for a in sent_actions.all()), 2
    )
    remaining = (
        round(total_budget - allocated, 2) if total_budget is not None else None
    )

    return {
        "task_id": task_id,
        "bounty_enabled": task.bounty_enabled,
        "total_budget": total_budget,
        "currency": currency,
        "allocated_amount": allocated,
        "remaining_budget": remaining,
        "scope": scope,
    }


# 只有「审核确认通过」的回写才计入累计已审核赏金；误报/重复/不收录
# 等结论携带的金额（历史脏数据）不应统计。
_APPROVED_WRITEBACK_STATES = {"triaged", "approved"}


def _sent_action_amount(action) -> float:
    payload = action.approved_payload_json or action.proposal_json or {}
    if payload.get("state") not in _APPROVED_WRITEBACK_STATES:
        return 0.0
    bounty = payload.get("bounty")
    amount = bounty.get("amount") if isinstance(bounty, dict) else None
    if amount is None:
        amount = payload.get("total_bounty")
    if isinstance(amount, (int, float)):
        return float(amount)
    return 0.0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _task_to_dict(task: SRCPeriodicTask, creators: dict | None = None) -> dict:
    return {
        "id": task.id,
        "project_id": task.project_id,
        "name": task.name,
        "description": task.description,
        "source_kind": _source_kind(task),
        "has_skill_source": bool(task.skill_md_raw),
        "mcp_credential_profile_id": getattr(task, "mcp_credential_profile_id", None),
        "mcp_server_name": getattr(task, "mcp_server_name", None),
        "mcp_fetch_instructions": getattr(task, "mcp_fetch_instructions", None),
        "mcp_read_policy": getattr(task, "mcp_read_policy", None),
        "mcp_write_policy": getattr(task, "mcp_write_policy", None),
        "schedule_type": task.schedule_type,
        "cron_expression": task.cron_expression,
        "time_window_start": task.time_window_start,
        "time_window_end": task.time_window_end,
        "approval_mode": task.approval_mode,
        "auto_verify": task.approval_mode == "auto",  # Backward compat
        "webhook_type": task.webhook_type,
        "notify_config": getattr(task, "notify_config", None),
        "webhook_url": task.webhook_url,
        "status": task.status,
        "locked": task.locked,
        "last_fetched_at": task.last_fetched_at.isoformat() if task.last_fetched_at else None,
        "bounty_enabled": task.bounty_enabled,
        "bounty_rule_version_id": task.bounty_rule_version_id,
        "dedup_candidate_limit_override": (
            task.dedup_candidate_limit_override
        ),
        "created_by_name": creators.get(task.created_by) if creators and task.created_by else None,
        "created_at": task.created_at.isoformat() if task.created_at else None,
        "updated_at": task.updated_at.isoformat() if task.updated_at else None,
    }


def _execution_to_dict(e: SRCPeriodicExecution) -> dict:
    coordination_available = True
    try:
        requested = e.status in {"cancelling", "cancelled"} or cancellation_requested(e.id)
    except RuntimeError:
        requested = e.status in {"cancelling", "cancelled"}
        coordination_available = False
    return {
        "id": e.id,
        "task_id": e.task_id,
        "execution_number": e.execution_number,
        "display_order": e.execution_number,
        "status": "cancelling" if requested and e.status != "cancelled" else e.status,
        "cancel_requested": requested,
        "cancellation_coordination_available": coordination_available,
        "phase": e.phase,
        "reports_fetched": e.reports_fetched,
        "findings_parsed": e.findings_parsed,
        "findings_verified": e.findings_verified,
        "findings_valid": e.findings_valid,
        "findings_false_positive": e.findings_false_positive,
        "findings_unsupported": e.findings_unsupported,
        "findings_error": getattr(e, "findings_error", 0),
        "findings_submitted": e.findings_submitted,
        "notification_sent": e.notification_sent,
        "notification_status": e.notification_status,
        "error_message": e.error_message,
        "started_at": e.started_at.isoformat() if e.started_at else None,
        "completed_at": e.completed_at.isoformat() if e.completed_at else None,
        "created_at": e.created_at.isoformat() if e.created_at else None,
    }


def _finding_to_dict(
    f,
    display_order=None,
    vuln_test_map=None,
    evaluation_map=None,
) -> dict:
    evaluation = None
    if f.latest_bounty_evaluation_id and evaluation_map:
        evaluation = evaluation_map.get(f.latest_bounty_evaluation_id)
    result = {
        "id": f.id,
        "report_id": f.report_id,
        "title": f.title,
        "severity": f.severity,
        "vuln_type": f.vuln_type,
        "target_url": f.target_url,
        "affected_endpoint": f.affected_endpoint,
        "description": f.description,
        "suggested_steps": f.suggested_steps,
        "request_example": f.request_example,
        "review_status": f.review_status,
        "liansec_finding_status": f.liansec_finding_status,
        "test_case": json.loads(f.test_case) if f.test_case else None,
        "test_auth_type": f.test_auth_type,
        "vuln_test_id": f.vuln_test_id,
        "verify_result": f.verify_result,
        "periodic_execution_id": f.periodic_execution_id,
        "periodic_status": f.periodic_status,
        "periodic_result": f.periodic_result,
        "needs_credential": f.needs_credential,
        "credential_required": bool(f.needs_credential),
        "credential_configured": bool(f.test_auth_config or f.credential_data),
        "credential_profile_id": None,
        "credential_profile_name": None,
        "bounty_amount": float(f.bounty_amount) if f.bounty_amount is not None else None,
        "bounty_rule_version_id": f.bounty_rule_version_id,
        "latest_bounty_evaluation_id": f.latest_bounty_evaluation_id,
        "bounty_evaluation": _evaluation_to_dict(evaluation),
        "dedup_fingerprint": f.dedup_fingerprint,
        "dedup_of_finding_id": f.dedup_of_finding_id,
        "dedup_of_external_id": f.dedup_of_external_id,
        "dedup_reason": f.dedup_reason,
        "dedup_evidence_markers": f.dedup_evidence_markers,
        "dedup_status": f.dedup_status,
    }
    # Enrich with VulnTest status/error when available
    if f.vuln_test_id and vuln_test_map:
        vt = vuln_test_map.get(f.vuln_test_id)
        if vt:
            result["vuln_test_status"] = vt.status
            result["vuln_test_error"] = vt.error_message
    if display_order is not None:
        result["display_order"] = display_order
    return result


def _periodic_report_to_dict(report: SRCReport) -> dict:
    return {
        "id": report.id,
        "report_id": report.id,
        "project_id": report.project_id,
        "filename": report.filename,
        "file_type": report.file_type,
        "source_type": report.source_type or "upload",
        "periodic_task_id": report.periodic_task_id,
        "parse_status": report.parse_status,
        "findings_count": report.findings_count,
        "external_id": report.external_id,
        "report_external_id": report.external_id,
        "external_title": report.external_title,
        "report_title": report.external_title,
        "external_url": report.external_url,
        "external_source_key": report.external_source_key,
        "mcp_credential_profile_id": report.mcp_credential_profile_id,
        "external_company": report.external_company,
        "external_program": report.external_program,
        "external_state": report.external_state,
        "external_state_group": report.external_state_group,
        "external_severity": report.external_severity,
        "external_labels": report.external_labels,
        "external_target": report.external_target,
        "submitted_at": report.submitted_at.isoformat() if report.submitted_at else None,
        "sync_status": report.sync_status,
        "last_seen_at": report.last_seen_at.isoformat() if report.last_seen_at else None,
        "last_synced_at": report.last_synced_at.isoformat() if report.last_synced_at else None,
        "created_at": report.created_at.isoformat() if report.created_at else None,
    }


def _report_display_state(report, db) -> str:
    """Derive report display state: 审核中 until audit submitted, then 已审核."""
    try:
        from backend.db.models import SRCExternalAction

        sent = db.query(SRCExternalAction).filter(
            SRCExternalAction.report_id == report.id,
            SRCExternalAction.status.in_(("approved", "sent")),
        ).first()
        if sent:
            return "已审核"
    except Exception:
        pass
    return "审核中"


def _execution_report_group_to_dict(
    link: SRCPeriodicExecutionReport | None,
    report: SRCReport | None,
    report_findings: list[SRCReportFinding],
    vuln_test_map: dict | None,
    evaluation_map: dict | None,
    db,
    *,
    fallback_report_id: int | None = None,
) -> dict:
    report_id = link.report_id if link else fallback_report_id
    external_id = link.external_id if link else None
    external_state = link.external_state if link else None
    if report:
        report_id = report.id
        external_id = external_id or report.external_id
        external_state = external_state or report.external_state
    current_liansec_status = (report.liansec_status or "needs_verify") if report else None
    return {
        "report_id": report_id,
        "report_filename": report.filename if report else None,
        "report_external_id": external_id,
        "report_title": None,
        "external_state": external_state,
        "external_state_group": None,
        "external_severity": None,
        "external_target": None,
        "current_report_title": report.external_title if report else None,
        "current_external_state": report.external_state if report else None,
        "current_external_state_group": (
            report.external_state_group if report else None
        ),
        "current_external_severity": report.external_severity if report else None,
        "current_external_target": report.external_target if report else None,
        "current_liansec_status": current_liansec_status,
        "display_state": _report_display_state(report, db) if report else None,
        "current_display_severity": (
            (report.display_severity or "unknown") if report else None
        ),
        "current_display_severity_source": (
            (report.display_severity_source or "none") if report else None
        ),
        "is_new": bool(report.is_new) if report else False,
        "report_url": report.external_url if report else None,
        "current_report_url": report.external_url if report else None,
        "sync_action": link.sync_action if link else None,
        "parse_action": link.parse_action if link else None,
        "sync_reason": link.reason if link else None,
        "sync_diagnostics": link.diagnostics if link else None,
        "findings_count": len(report_findings),
        "findings": [
            _finding_to_dict(
                finding,
                display_order=i + 1,
                vuln_test_map=vuln_test_map,
                evaluation_map=evaluation_map,
            )
            for i, finding in enumerate(report_findings)
        ],
    }


def _remove_scheduler(task_id: int):
    """Remove a periodic task from the APScheduler."""
    try:
        from backend.services.scheduler import remove_periodic_task
        remove_periodic_task(task_id)
    except ImportError:
        logger.warning("Scheduler not available, skipping remove for task %s", task_id)
    except Exception as e:
        logger.warning("Failed to remove scheduler for task %s: %s", task_id, e)


def _register_scheduler(task: SRCPeriodicTask):
    """Register a periodic task with the APScheduler."""
    try:
        from backend.services.scheduler import add_periodic_task
        add_periodic_task(task)
    except ImportError:
        logger.warning("Scheduler not available, skipping register for task %s", task.id)
    except Exception as e:
        logger.warning("Failed to register scheduler for task %s: %s", task.id, e)
