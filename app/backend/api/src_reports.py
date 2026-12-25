"""SRC Report Verification API — upload, parse, verify SRC penetration test reports."""

import json
import logging
from datetime import datetime

from fastapi import APIRouter, Body, Depends, File, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from backend.services.bounty_queries import (
    has_active_effective_bounty_rule as _has_active_effective_bounty_rule,
    latest_evaluation_map as _latest_evaluation_map,
)
from backend.core.auth import get_current_user
from backend.core.database import get_db
from backend.core.audit import audit_logger
from backend.core.module_permissions import is_module_restricted_user
from backend.db.models import (
    BountyEvaluation,
    BountyScoringRuleVersion,
    ModulePermissionGroupMember,
    ModulePermissionGroupModule,
    Project,
    ProjectMember,
    SRCExternalAction,
    SRCReport,
    SRCReportFinding,
    User,
    VulnTest,
)
from backend.services.bounty_evaluation import (
    evaluate_src_findings_for_rule,
    filter_bounty_evaluable_findings,
)
from backend.services.src_report_cleanup import clear_src_report_findings_for_reparse
from backend.services.src_report_status import (
    REPORT_DUPLICATE,
    REPORT_ERROR,
    REPORT_FALSE_POSITIVE,
    REPORT_HISTORICAL,
    REPORT_NEEDS_VERIFY,
    REPORT_NEW,
    REPORT_VERIFIED,
    REPORT_VERIFYING,
    REVIEW_REJECTED,
    VERIFY_RUNNING,
    recompute_reports_by_ids,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/src-reports", tags=["src-reports"])
SRC_REPORTS_MODULE = "src_reports"
SRC_REPORTS_ROLE_RANK = {"module_viewer": 0, "module_user": 1, "module_admin": 2}
LIANSEC_STATUS_ALIASES = {
    REPORT_NEW: {"new"},
    REPORT_NEEDS_VERIFY: {"needs_verify", "pending_verify", "pending_verification"},
    REPORT_VERIFYING: {"verifying", "running"},
    REPORT_VERIFIED: {"verified"},
    REPORT_DUPLICATE: {"duplicate"},
    REPORT_FALSE_POSITIVE: {"false_positive"},
    REPORT_ERROR: {"error"},
    REPORT_HISTORICAL: {"historical"},
}
DEDUP_STATUS_ALIASES = {
    "唯一": {"unique"},
    "重复": {"duplicate"},
}


def _compat_status_values(value: str, aliases: dict[str, set[str]]) -> tuple[str, ...]:
    raw = str(value or "").strip()
    if not raw:
        return ()
    values = {raw}
    lowered = raw.lower()
    for canonical, legacy_values in aliases.items():
        if raw == canonical or lowered in legacy_values:
            values.add(canonical)
            values.update(legacy_values)
    return tuple(values)


def _finding_credential_state(finding: SRCReportFinding) -> dict:
    configured = bool(finding.test_auth_config or finding.credential_data)
    return {
        "credential_required": bool(finding.needs_credential),
        "credential_configured": configured,
        "credential_profile_id": None,
        "credential_profile_name": None,
    }


def _navigation_report_item(report: SRCReport | None) -> dict | None:
    if not report:
        return None
    return {
        "id": report.id,
        "filename": report.filename,
        "external_id": report.external_id,
        "external_title": report.external_title,
        "liansec_status": report.liansec_status,
        "display_severity": report.display_severity,
    }


def _src_reports_module_role(db: Session, user: User) -> str | None:
    if user.role == "admin":
        return "module_admin"

    rows = (
        db.query(ModulePermissionGroupModule.role)
        .join(
            ModulePermissionGroupMember,
            ModulePermissionGroupMember.group_id
            == ModulePermissionGroupModule.group_id,
        )
        .filter(
            ModulePermissionGroupMember.user_id == user.id,
            ModulePermissionGroupModule.module_key == SRC_REPORTS_MODULE,
        )
        .all()
    )
    role = None
    for (candidate,) in rows:
        if candidate not in SRC_REPORTS_ROLE_RANK:
            continue
        if (
            role is None
            or SRC_REPORTS_ROLE_RANK[candidate] > SRC_REPORTS_ROLE_RANK[role]
        ):
            role = candidate
    return role


def _has_src_reports_module_access(db: Session, user: User) -> bool:
    if user.role == "admin":
        return True
    if not is_module_restricted_user(db, user):
        return True
    return _src_reports_module_role(db, user) is not None


def _has_src_reports_module_admin(db: Session, user: User) -> bool:
    return _src_reports_module_role(db, user) == "module_admin"


def _has_src_reports_write_access(db: Session, user: User) -> bool:
    return _src_reports_module_role(db, user) != "module_viewer"


def _require_src_reports_module_access(db: Session, user: User) -> None:
    if not _has_src_reports_module_access(db, user):
        raise HTTPException(status_code=403, detail="No access to SRC Reports module")


def _require_src_reports_write_access(db: Session, user: User) -> None:
    _require_src_reports_module_access(db, user)
    if not _has_src_reports_write_access(db, user):
        raise HTTPException(
            status_code=403,
            detail="SRC Reports module write access required",
        )


def _is_legacy_unrestricted_user(db: Session, user: User) -> bool:
    return user.role != "admin" and not is_module_restricted_user(db, user)


def _src_report_project_ids(db: Session, user: User) -> list[int]:
    _require_src_reports_module_access(db, user)
    if _has_src_reports_module_admin(db, user):
        return [
            project_id
            for (project_id,) in (
                db.query(Project.id).filter_by(is_active=True).all()
            )
        ]

    return [
        project_id
        for (project_id,) in (
            db.query(ProjectMember.project_id)
            .join(Project, Project.id == ProjectMember.project_id)
            .filter(
                ProjectMember.user_id == user.id,
                Project.is_active.is_(True),
            )
            .all()
        )
    ]


def _apply_src_report_visibility(query, db: Session, user: User):
    _require_src_reports_module_access(db, user)
    if user.role == "admin":
        return query
    if _has_src_reports_module_admin(db, user):
        return query.outerjoin(Project, SRCReport.project_id == Project.id).filter(
            or_(SRCReport.project_id.is_(None), Project.is_active.is_(True))
        )

    project_ids = _src_report_project_ids(db, user)
    filters = [
        and_(
            SRCReport.created_by == user.id,
            SRCReport.project_id.is_(None),
        )
    ]
    if project_ids:
        filters.append(SRCReport.project_id.in_(project_ids))
    return query.filter(or_(*filters))


def _require_src_report_create_access(
    db: Session,
    user: User,
    project_id: int | None,
) -> None:
    _require_src_reports_module_access(db, user)
    if project_id is None:
        return

    project = db.query(Project.id).filter_by(id=project_id, is_active=True).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    if _has_src_reports_module_admin(db, user):
        return
    if project_id not in _src_report_project_ids(db, user):
        raise HTTPException(status_code=403, detail="No access to this project")


def _check_src_report_access(
    db: Session,
    user: User,
    report: SRCReport,
) -> SRCReport:
    _require_src_reports_module_access(db, user)
    if user.role == "admin":
        return report

    if report.project_id:
        project = db.query(Project.id).filter_by(
            id=report.project_id,
            is_active=True,
        ).first()
        if not project:
            raise HTTPException(status_code=404, detail="SRC report not found")

    if _has_src_reports_module_admin(db, user):
        return report
    if report.project_id is None and report.created_by == user.id:
        return report
    if report.project_id and report.project_id in _src_report_project_ids(db, user):
        return report
    raise HTTPException(status_code=403, detail="No access to this SRC report")


def _require_src_report_write_access(
    db: Session,
    user: User,
    report: SRCReport,
) -> None:
    _check_src_report_access(db, user, report)
    _require_src_reports_write_access(db, user)
    if user.role == "admin" or _has_src_reports_module_admin(db, user):
        return
    if report.project_id is None:
        if report.created_by == user.id:
            return
        raise HTTPException(status_code=403, detail="No access to this SRC report")

    membership = (
        db.query(ProjectMember)
        .filter_by(project_id=report.project_id, user_id=user.id)
        .first()
    )
    if membership and membership.role in ("owner", "editor"):
        return
    raise HTTPException(
        status_code=403,
        detail="Requires project owner/editor or admin to write SRC report",
    )


def _report_capabilities(db: Session, user: User, report: SRCReport) -> dict:
    try:
        _require_src_report_write_access(db, user, report)
    except HTTPException:
        return {"manage": False}
    return {"manage": True}


class SRCReportBountyConfigUpdate(BaseModel):
    external_id: str | None = None
    external_title: str | None = None
    external_url: str | None = None
    submitter_handle: str | None = None
    submitted_at: str | None = None
    bounty_rule_version_id: int | None = None


class SRCReportParseRequest(BaseModel):
    force: bool = False
    mode: str | None = None


class SRCReportRefreshRequest(BaseModel):
    mode: str = "metadata"
    force: bool = False


def _dt(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _src_report_external_fields(report: SRCReport, *, include_raw: bool = False) -> dict:
    fields = {
        "source_type": report.source_type or "upload",
        "periodic_task_id": report.periodic_task_id,
        "external_source_key": report.external_source_key,
        "mcp_credential_profile_id": report.mcp_credential_profile_id,
        "external_company": report.external_company,
        "external_program": report.external_program,
        "external_state": report.external_state,
        "external_state_group": report.external_state_group,
        "external_severity": report.external_severity,
        "external_labels": report.external_labels,
        "external_target": report.external_target,
        "sync_status": report.sync_status,
        "last_seen_at": _dt(report.last_seen_at),
        "last_synced_at": _dt(report.last_synced_at),
    }
    if include_raw:
        fields["external_raw_metadata"] = report.external_raw_metadata
    return fields


FINDING_STATUS_KEYS = (
    "已提取",
    "待验证",
    "验证中",
    "已复现",
    "误报",
    "重复",
    "不支持",
    "错误",
    "已修复",
)


def _finding_status_counts(findings) -> dict:
    counts = {key: 0 for key in FINDING_STATUS_KEYS}
    severity_counts = {}
    for finding in findings or []:
        status = getattr(finding, "liansec_finding_status", None) or "已提取"
        if status in counts:
            counts[status] += 1
        # also count legacy English status values under their Chinese equivalent
        elif status == "extracted":
            counts["已提取"] += 1
        elif status == "pending_verify":
            counts["待验证"] += 1
        elif status == "verifying":
            counts["验证中"] += 1
        elif status == "reproduced":
            counts["已复现"] += 1
        elif status == "false_positive":
            counts["误报"] += 1
        elif status == "duplicate":
            counts["重复"] += 1
        elif status == "unsupported":
            counts["不支持"] += 1
        elif status == "error":
            counts["错误"] += 1
        elif status == "fixed":
            counts["已修复"] += 1
        sev = str(finding.severity or "").upper()
        if sev:
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
    counts["_severity"] = severity_counts
    return counts


def _src_report_status_fields(report: SRCReport, findings=None, db: Session | None = None) -> dict:
    liansec_status = report.liansec_status or "待验证"
    review_status = getattr(report, "review_status", None)
    if not review_status:
        # Derive from findings: if all findings resolved → aggregate status
        all_findings = findings or []
        if all_findings:
            statuses = {f.review_status for f in all_findings if f.review_status}
            pending = statuses & {"待审核", "待复核", "pending", "pending_review"}
            if not pending:
                if "已确认" in statuses or "confirmed" in statuses:
                    review_status = "已确认"
                elif ("已修复" in statuses or "fixed" in statuses) \
                        and "已驳回" not in statuses and "rejected" not in statuses \
                        and "已确认" not in statuses and "confirmed" not in statuses:
                    review_status = "已修复"
                elif statuses <= {"已驳回", "rejected"}:
                    review_status = "已驳回"
                else:
                    review_status = "部分确认"
            else:
                review_status = "待审核"
        else:
            review_status = "待审核"
    # Report display state: 审核中 after fetch, 已审核 once audit is submitted.
    # Audit submission = external action sent/approved. Does NOT fall back to
    # platform external_state — that reflects the external platform, not our audit.
    display_state = "审核中"
    if db is not None:
        try:
            from backend.db.models import SRCExternalAction
            sent = db.query(SRCExternalAction).filter(
                SRCExternalAction.report_id == report.id,
                SRCExternalAction.status.in_(("approved", "sent")),
            ).first()
            if sent:
                display_state = "已审核"
        except Exception:
            pass

    return {
        "liansec_status": liansec_status,
        "review_status": review_status,
        "display_state": display_state,
        "is_new": bool(report.is_new),
        "first_seen_at": _dt(report.first_seen_at),
        "display_severity": report.display_severity or "unknown",
        "display_severity_source": report.display_severity_source or "none",
        "finding_status_counts": _finding_status_counts(findings or []),
        "needs_verify": liansec_status in ("待验证", "needs_verify"),
    }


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
        "asset_tier": evaluation.asset_tier,
        "band_factor": _money(evaluation.band_factor),
        "tier_factor": _money(evaluation.tier_factor),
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


def _parse_submitted_at(value: str | None) -> datetime | None:
    if value in (None, ""):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid submitted_at ISO timestamp",
        )


def _has_src_bounty_config_write(
    *,
    external_id: str | None = None,
    external_title: str | None = None,
    external_url: str | None = None,
    submitter_handle: str | None = None,
    submitted_at: str | None = None,
    bounty_rule_version_id: int | None = None,
) -> bool:
    return any(
        value is not None
        for value in (
            external_id,
            external_title,
            external_url,
            submitter_handle,
            submitted_at,
            bounty_rule_version_id,
        )
    )


def _require_src_bounty_config_write(
    db: Session,
    user: User,
    *,
    project_id: int | None,
    report: SRCReport | None = None,
) -> None:
    if user.role == "admin" or _has_src_reports_module_admin(db, user):
        return

    if project_id is None:
        if report is None or report.created_by == user.id:
            return
        raise HTTPException(
            status_code=403,
            detail=(
                "Only the projectless report owner or admin can update "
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


def _src_report_bounty_fields(report: SRCReport) -> dict:
    return {
        "external_id": report.external_id,
        "external_title": report.external_title,
        "external_url": report.external_url,
        "submitter_handle": report.submitter_handle,
        "submitted_at": (
            report.submitted_at.isoformat() if report.submitted_at else None
        ),
        "bounty_rule_version_id": report.bounty_rule_version_id,
    }


@router.get("/options")
def src_report_options(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    def create_allowed(project_id):
        try:
            _require_src_reports_write_access(db, user)
            _require_src_report_create_access(db, user, project_id)
            return True
        except HTTPException:
            return False
    def bounty_allowed(project_id):
        try:
            _require_src_bounty_config_write(db, user, project_id=project_id)
            return True
        except HTTPException:
            return False
    projects = db.query(Project).filter(Project.id.in_(_src_report_project_ids(db, user)), Project.is_active.is_(True)).order_by(Project.name).all()
    versions = db.query(BountyScoringRuleVersion).filter_by(status="active").order_by(BountyScoringRuleVersion.rule_set_id, BountyScoringRuleVersion.version_number.desc()).all()
    return {"projects": [{"id": project.id, "name": project.name, "can_write": create_allowed(project.id),
                          "can_bounty": bounty_allowed(project.id)} for project in projects],
            "rule_versions": [{"id": version.id, "rule_set_id": version.rule_set_id,
                               "version_number": version.version_number} for version in versions],
            "capabilities": {"create_standalone": create_allowed(None), "configure_bounty_standalone": bounty_allowed(None)}}


@router.post("/upload")
async def upload_src_report(
    file: UploadFile = File(...),
    project_id: int | None = Form(None),
    approval_mode: str | None = Form(None),
    verify_all: bool = Form(False),
    auth_type: str | None = Form(None),
    auth_config: str | None = Form(None),
    external_id: str | None = Form(None),
    external_title: str | None = Form(None),
    external_url: str | None = Form(None),
    submitter_handle: str | None = Form(None),
    submitted_at: str | None = Form(None),
    bounty_rule_version_id: int | None = Form(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Upload an SRC penetration test report."""
    _require_src_reports_write_access(db, user)
    _require_src_report_create_access(db, user, project_id)

    has_bounty_config = _has_src_bounty_config_write(
        external_id=external_id,
        external_title=external_title,
        external_url=external_url,
        submitter_handle=submitter_handle,
        submitted_at=submitted_at,
        bounty_rule_version_id=bounty_rule_version_id,
    )
    if has_bounty_config:
        _require_src_bounty_config_write(db, user, project_id=project_id)
    if bounty_rule_version_id is not None:
        _validate_active_bounty_rule_version(db, bounty_rule_version_id)
    parsed_submitted_at = _parse_submitted_at(submitted_at)

    # Detect file type from extension
    filename = file.filename or "unknown"
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ("docx", "doc", "html", "md"):
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type: .{ext}. Supported: docx, doc, html, md",
        )

    content = await file.read()

    # Extract text
    from backend.services.src_report_extractor import extract_text
    raw_text = extract_text(content, ext)
    raw_text = raw_text.replace("\x00", "")

    # Map approval_mode to verify_all for backward compat
    if approval_mode is not None:
        verify_all = (approval_mode == "auto")

    # Create SRCReport record
    report = SRCReport(
        project_id=project_id,
        filename=filename,
        file_type=ext,
        raw_text=raw_text,
        parse_status="待解析",
        findings_count=0,
        verify_all=verify_all,
        auth_type=auth_type if auth_type and auth_type != "none" else None,
        auth_config=auth_config,
        external_id=external_id,
        external_title=external_title,
        external_url=external_url,
        submitter_handle=submitter_handle,
        submitted_at=parsed_submitted_at,
        bounty_rule_version_id=bounty_rule_version_id,
        created_by=user.id,
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    audit_logger.log(
        action="src_report.upload",
        user=user,
        resource_type="src_report",
        resource_id=str(report.id),
        details={
            "filename": filename,
            "file_type": ext,
            "project_id": project_id,
            "verify_all": verify_all,
        },
    )

    # Auto-dispatch parse when verify_all is enabled (one-click mode)
    auto_dispatched = False
    if verify_all:
        report.parse_status = "解析中"
        db.commit()
        from backend.core.trace_context import get_trace_id
        from backend.tasks.src_report_task import src_report_parse_task
        src_report_parse_task.delay(report.id, trace_id=get_trace_id())
        auto_dispatched = True

    return {
        "id": report.id,
        "filename": report.filename,
        "file_type": report.file_type,
        "parse_status": report.parse_status,
        "verify_all": report.verify_all,
        "auto_parse_dispatched": auto_dispatched,
        "created_at": report.created_at.isoformat() if report.created_at else None,
        "message": "SRC report uploaded successfully"
        + (" (一键验证：已自动开始解析)" if auto_dispatched else ""),
        **_src_report_bounty_fields(report),
    }


@router.get("")
async def list_src_reports(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    project_id: int | None = None,
    source_type: str | None = None,
    periodic_task_id: int | None = None,
    mcp_profile_id: int | None = Query(None, alias="mcp_profile_id"),
    mcp_credential_profile_id: int | None = None,
    external_state: str | None = None,
    external_state_group: str | None = None,
    liansec_status: str | None = None,
    is_new: bool | None = None,
    display_severity: str | None = None,
    display_severity_source: str | None = None,
    severity: str | None = None,
    search_query: str | None = Query(None, alias="query"),
    submitter: str | None = None,
    submitted_from: str | None = None,
    submitted_to: str | None = None,
    has_findings: bool | None = None,
    dedup_status: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
):
    """List SRC reports with pagination. Excludes periodic-task reports."""
    report_query = _apply_src_report_visibility(db.query(SRCReport), db, user)

    if project_id:
        _require_src_report_create_access(db, user, project_id)
        report_query = report_query.filter_by(project_id=project_id)

    if source_type:
        if source_type == "upload":
            report_query = report_query.filter(
                (SRCReport.source_type == "upload") | (SRCReport.source_type.is_(None))
            )
        else:
            report_query = report_query.filter(SRCReport.source_type == source_type)
    if periodic_task_id is not None:
        report_query = report_query.filter(SRCReport.periodic_task_id == periodic_task_id)
    profile_id = mcp_profile_id if mcp_profile_id is not None else mcp_credential_profile_id
    if profile_id is not None:
        report_query = report_query.filter(SRCReport.mcp_credential_profile_id == profile_id)
    if external_state:
        report_query = report_query.filter(SRCReport.external_state == external_state)
    if external_state_group:
        report_query = report_query.filter(SRCReport.external_state_group == external_state_group)
    if liansec_status:
        report_query = report_query.filter(
            SRCReport.liansec_status.in_(
                _compat_status_values(liansec_status, LIANSEC_STATUS_ALIASES)
            )
        )
    if is_new is not None:
        report_query = report_query.filter(SRCReport.is_new == is_new)
    if display_severity:
        report_query = report_query.filter(SRCReport.display_severity == display_severity)
    if display_severity_source:
        report_query = report_query.filter(
            SRCReport.display_severity_source == display_severity_source
        )
    if submitter:
        report_query = report_query.filter(SRCReport.submitter_handle.ilike(f"%{submitter}%"))
    if submitted_from:
        report_query = report_query.filter(
            SRCReport.submitted_at >= _parse_submitted_at(submitted_from)
        )
    if submitted_to:
        report_query = report_query.filter(
            SRCReport.submitted_at <= _parse_submitted_at(submitted_to)
        )
    if search_query:
        pattern = f"%{search_query}%"
        report_query = report_query.filter(
            or_(
                SRCReport.filename.ilike(pattern),
                SRCReport.external_id.ilike(pattern),
                SRCReport.external_title.ilike(pattern),
                SRCReport.external_url.ilike(pattern),
                SRCReport.external_target.ilike(pattern),
                SRCReport.submitter_handle.ilike(pattern),
            )
        )
    if severity:
        severity_report_ids = (
            db.query(SRCReportFinding.report_id)
            .filter(SRCReportFinding.severity == severity)
        )
        report_query = report_query.filter(SRCReport.id.in_(severity_report_ids))
    if dedup_status:
        dedup_report_ids = (
            db.query(SRCReportFinding.report_id)
            .filter(
                SRCReportFinding.dedup_status.in_(
                    _compat_status_values(dedup_status, DEDUP_STATUS_ALIASES)
                )
            )
        )
        report_query = report_query.filter(SRCReport.id.in_(dedup_report_ids))
    if has_findings is not None:
        finding_report_ids = db.query(SRCReportFinding.report_id)
        if has_findings:
            report_query = report_query.filter(SRCReport.id.in_(finding_report_ids))
        else:
            report_query = report_query.filter(~SRCReport.id.in_(finding_report_ids))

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

    # Aggregate summary across filtered reports.
    all_report_ids = [r.id for r in report_query.all()]
    total_findings = 0
    confirmed = 0
    rejected = 0
    pending_review = 0
    edited = 0
    reproduced = 0
    failed = 0
    blocked = 0
    running = 0
    pending = 0
    if all_report_ids:
        all_findings = db.query(SRCReportFinding).filter(
            SRCReportFinding.report_id.in_(all_report_ids)
        ).all()
        total_findings = len(all_findings)
        for f in all_findings:
            if f.review_status in ("已确认", "confirmed"):
                confirmed += 1
            elif f.review_status in ("已驳回", "rejected"):
                rejected += 1
            elif f.review_status in ("已编辑", "edited"):
                edited += 1
            elif f.review_status in ("待审核", "pending", "pending_review"):
                pending_review += 1
            if f.verify_result in ("已复现", "reproduced"):
                reproduced += 1
            elif f.verify_result in ("验证失败", "failed"):
                failed += 1
            elif f.verify_result in ("已阻断", "blocked"):
                blocked += 1
            elif f.verify_result in ("验证中", "running"):
                running += 1
            elif f.verify_result in ("待验证", "pending", None):
                pending += 1

    # Fetch creator names
    creator_ids = [r.created_by for r in reports if r.created_by]
    creators = {}
    if creator_ids:
        users = db.query(User).filter(User.id.in_(creator_ids)).all()
        creators = {u.id: u.username for u in users}

    report_ids = [r.id for r in reports]
    findings_by_report: dict[int, list[SRCReportFinding]] = {report_id: [] for report_id in report_ids}
    if report_ids:
        page_findings = (
            db.query(SRCReportFinding)
            .filter(SRCReportFinding.report_id.in_(report_ids))
            .all()
        )
        for finding in page_findings:
            findings_by_report.setdefault(finding.report_id, []).append(finding)

    items = []
    for i, r in enumerate(reports):
        items.append({
            "id": r.id,
            "display_order": (page - 1) * page_size + i + 1,
            "project_id": r.project_id,
            "filename": r.filename,
            "file_type": r.file_type,
            "parse_status": r.parse_status,
            "findings_count": r.findings_count,
            "verify_all": r.verify_all,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "created_by_name": creators.get(r.created_by) if r.created_by else None,
            **_src_report_bounty_fields(r),
            **_src_report_external_fields(r),
            **_src_report_status_fields(r, findings_by_report.get(r.id, []), db),
        })

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items,
        "summary": {
            "total_reports": total,
            "total_findings": total_findings,
            "confirmed": confirmed,
            "rejected": rejected,
            "pending_review": pending_review,
            "edited": edited,
            "reproduced": reproduced,
            "failed": failed,
            "blocked": blocked,
            "running": running,
            "pending": pending,
        },
    }


@router.get("/{report_id}/navigation")
async def get_src_report_navigation(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Return previous/next SRC reports within the same operator work-queue scope."""
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _check_src_report_access(db, user, report)

    scoped = db.query(SRCReport).filter(SRCReport.id != report_id)
    if report.project_id is None:
        scoped = scoped.filter(SRCReport.project_id.is_(None))
        scoped = scoped.filter(SRCReport.created_by == report.created_by)
    else:
        scoped = scoped.filter(SRCReport.project_id == report.project_id)

    if report.periodic_task_id is None:
        scoped = scoped.filter(SRCReport.periodic_task_id.is_(None))
    else:
        scoped = scoped.filter(SRCReport.periodic_task_id == report.periodic_task_id)

    previous_report = (
        scoped.filter(SRCReport.id < report_id)
        .order_by(SRCReport.id.desc())
        .first()
    )
    next_report = (
        scoped.filter(SRCReport.id > report_id)
        .order_by(SRCReport.id.asc())
        .first()
    )
    return {
        "previousReport": _navigation_report_item(previous_report),
        "nextReport": _navigation_report_item(next_report),
    }


@router.get("/{report_id}")
async def get_src_report(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get full SRC report detail with findings and summary stats."""
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _check_src_report_access(db, user, report)

    findings = db.query(SRCReportFinding).filter_by(report_id=report_id).all()

    # Summary stats
    total = len(findings)
    confirmed = sum(1 for f in findings if f.review_status in ("已确认", "confirmed"))
    rejected = sum(1 for f in findings if f.review_status in ("已驳回", "rejected"))
    pending_review = sum(1 for f in findings if f.review_status in ("待审核", "pending"))
    edited = sum(1 for f in findings if f.review_status in ("已编辑", "edited"))
    fixed = sum(1 for f in findings if f.review_status in ("已修复", "fixed"))
    reproduced = sum(1 for f in findings if f.verify_result in ("已复现", "reproduced"))
    failed = sum(1 for f in findings if f.verify_result in ("验证失败", "failed"))
    blocked = sum(1 for f in findings if f.verify_result in ("已阻断", "blocked"))
    running = sum(1 for f in findings if f.verify_result in ("验证中", "running"))

    # Fetch creator name
    creator_name = None
    if report.created_by:
        creator = db.query(User).filter_by(id=report.created_by).first()
        creator_name = creator.username if creator else None

    latest_evaluations = _latest_evaluation_map(db, findings)

    return {
        "id": report.id,
        "capabilities": _report_capabilities(db, user, report),
        "project_id": report.project_id,
        "filename": report.filename,
        "file_type": report.file_type,
        "raw_text": report.raw_text,
        "parse_status": report.parse_status,
        "findings_count": report.findings_count,
        "verify_all": report.verify_all,
        "auth_type": report.auth_type,
        "created_by_name": creator_name,
        "created_at": report.created_at.isoformat() if report.created_at else None,
        **_src_report_bounty_fields(report),
        **_src_report_external_fields(report, include_raw=True),
        **_src_report_status_fields(report, findings, db),
        "summary": {
            "total": total,
            "confirmed": confirmed,
            "rejected": rejected,
            "pending": pending_review,
            "edited": edited,
            "fixed": fixed,
            "reproduced": reproduced,
            "failed": failed,
            "blocked": blocked,
            "running": running,
        },
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "vuln_type": f.vuln_type,
                "target_url": f.target_url,
                "affected_endpoint": f.affected_endpoint,
                "description": f.description,
                "suggested_steps": f.suggested_steps,
                "request_example": f.request_example,
                "review_status": f.review_status,
                "test_case": json.loads(f.test_case) if f.test_case else None,
                "test_auth_type": f.test_auth_type,
                "vuln_test_id": f.vuln_test_id,
                "verify_result": f.verify_result,
                "liansec_finding_status": f.liansec_finding_status,
                "external_finding_id": f.external_finding_id,
                "external_finding_url": f.external_finding_url,
                "dedup_status": f.dedup_status,
                "dedup_of_finding_id": f.dedup_of_finding_id,
                "dedup_of_external_id": f.dedup_of_external_id,
                "dedup_reason": f.dedup_reason,
                "dedup_evidence_markers": f.dedup_evidence_markers,
                "bounty_rule_version_id": f.bounty_rule_version_id,
                "latest_bounty_evaluation_id": f.latest_bounty_evaluation_id,
                "bounty_evaluation": _evaluation_to_dict(
                    latest_evaluations.get(f.latest_bounty_evaluation_id)
                ),
                "needs_credential": f.needs_credential,
                **_finding_credential_state(f),
                "periodic_execution_id": f.periodic_execution_id,
                "periodic_status": f.periodic_status,
            }
            for f in findings
        ],
    }


@router.post("/{report_id}/acknowledge")
async def acknowledge_src_report(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _require_src_report_write_access(db, user, report)

    report.is_new = False
    db.commit()
    return {"status": "ok", "is_new": False}



def _report_effective_rule_version_id(db, report) -> int | None:
    """报告评估版本解析:周期任务当前绑定优先,报告快照兜底(手动上传)。"""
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

@router.post("/{report_id}/evaluate-bounty")
async def evaluate_src_report_bounty(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Evaluate all findings in an SRC report against bounty scoring rules."""
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _require_src_report_write_access(db, user, report)

    _require_src_bounty_config_write(
        db,
        user,
        project_id=report.project_id,
        report=report,
    )

    findings = db.query(SRCReportFinding).filter_by(report_id=report_id).all()
    if not findings:
        return {"evaluated": 0, "evaluation_ids": [], "skipped_unverified": 0}
    eligible_findings = filter_bounty_evaluable_findings(findings)
    skipped_unverified = len(findings) - len(eligible_findings)
    effective_rule_version_id = _report_effective_rule_version_id(db, report)

    if not _has_active_effective_bounty_rule(
        db,
        eligible_findings,
        effective_rule_version_id,
    ):
        if not eligible_findings:
            evaluate_src_findings_for_rule(
                db,
                findings,
                effective_rule_version_id,
            )
            recompute_reports_by_ids(db, [report.id])
            db.commit()
            return {
                "evaluated": 0,
                "evaluation_ids": [],
                "skipped_unverified": skipped_unverified,
            }
        raise HTTPException(
            status_code=400,
            detail="Bounty rule version is required",
        )

    evaluations = evaluate_src_findings_for_rule(
        db,
        findings,
        effective_rule_version_id,
    )
    if not evaluations:
        recompute_reports_by_ids(db, [report.id])
        db.commit()
        return {
            "evaluated": 0,
            "evaluation_ids": [],
            "skipped_unverified": skipped_unverified,
        }

    recompute_reports_by_ids(db, [report.id])
    db.commit()
    evaluation_ids = [evaluation.id for evaluation in evaluations]

    audit_logger.log(
        action="src_report.bounty_evaluate",
        user=user,
        resource_type="src_report",
        resource_id=str(report.id),
        details={
            "evaluated": len(evaluation_ids),
            "skipped_unverified": skipped_unverified,
        },
    )

    return {
        "evaluated": len(evaluation_ids),
        "evaluation_ids": evaluation_ids,
        "skipped_unverified": skipped_unverified,
    }


@router.patch("/{report_id}/bounty-config")
async def update_src_report_bounty_config(
    report_id: int,
    body: SRCReportBountyConfigUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Update external SRC metadata and bounty rule config for a report."""
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _require_src_report_write_access(db, user, report)

    _require_src_bounty_config_write(
        db,
        user,
        project_id=report.project_id,
        report=report,
    )

    changes = body.model_dump(exclude_unset=True)
    if (
        "bounty_rule_version_id" in changes
        and changes["bounty_rule_version_id"] is not None
    ):
        _validate_active_bounty_rule_version(
            db,
            changes["bounty_rule_version_id"],
        )
    if "submitted_at" in changes:
        changes["submitted_at"] = _parse_submitted_at(changes["submitted_at"])

    for key, value in changes.items():
        setattr(report, key, value)

    recompute_reports_by_ids(db, [report.id])
    db.commit()
    db.refresh(report)

    audit_logger.log(
        action="src_report.bounty_config_update",
        user=user,
        resource_type="src_report",
        resource_id=str(report.id),
        details={
            "fields": list(changes.keys()),
            "bounty_rule_version_id": report.bounty_rule_version_id,
        },
    )

    return {
        "id": report.id,
        "project_id": report.project_id,
        "filename": report.filename,
        **_src_report_bounty_fields(report),
    }


@router.delete("/{report_id}")
async def delete_src_report(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delete an SRC report.

    未完成审核（无已发送回写）的报告可删除——会先清理关联的未发送回写草稿、
    去重档案与赏金评估等附属行；
    已发送回写（sent/sending）的报告不允许删除，需先处理外部平台记录；
    报告内有漏洞被其他报告的重复漏洞指向（去重原件）时不允许删除，
    需先清理相关漏洞。
    """
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _require_src_report_write_access(db, user, report)

    finding_ids = [f.id for f in report.findings]

    if finding_ids:
        referencing = (
            db.query(SRCReportFinding)
            .filter(
                SRCReportFinding.dedup_of_finding_id.in_(finding_ids),
                SRCReportFinding.report_id != report.id,
            )
            .count()
        )
        if referencing:
            raise HTTPException(
                status_code=400,
                detail=(
                    "该报告内有漏洞与其他报告有重复"
                    f"（被 {referencing} 条重复漏洞指向），请先清理相关漏洞"
                ),
            )

    filters = [SRCExternalAction.report_id == report.id]
    if finding_ids:
        filters.append(SRCExternalAction.finding_id.in_(finding_ids))
    actions = db.query(SRCExternalAction).filter(or_(*filters)).all()

    if any(a.status in ("sent", "sending") for a in actions):
        raise HTTPException(
            status_code=400,
            detail="报告已完成审核回写（已发送），不允许删除",
        )
    for a in actions:
        db.delete(a)

    # 清理本报告 findings 的附属行（去重档案/赏金评估/评估指针等），
    # 否则级联删除会撞外键约束。
    clear_src_report_findings_for_reparse(db, report_id)

    audit_logger.log(
        action="src_report.delete",
        user=user,
        resource_type="src_report",
        resource_id=str(report_id),
        details={"filename": report.filename},
    )

    db.delete(report)
    db.commit()
    return {"message": "SRC report deleted"}


@router.post("/{report_id}/parse")
async def parse_src_report(
    report_id: int,
    body: SRCReportParseRequest | None = Body(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Dispatch AI parsing of the uploaded SRC report."""
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _require_src_report_write_access(db, user, report)

    reparse = bool(body and (body.force or body.mode == "reparse"))

    if report.parse_status in ("解析中", "running") and not reparse:
        return {"status": report.parse_status, "message": "Parse already in progress"}

    if reparse:
        clear_src_report_findings_for_reparse(db, report_id)
        report.findings_count = 0
        report.parse_status = "待解析"
        db.flush()

    report.parse_status = "解析中"
    recompute_reports_by_ids(db, [report.id])
    db.commit()

    from backend.core.trace_context import get_trace_id
    from backend.tasks.src_report_task import src_report_parse_task
    src_report_parse_task.delay(report_id, trace_id=get_trace_id())

    audit_logger.log(
        action="src_report.parse",
        user=user,
        resource_type="src_report",
        resource_id=str(report_id),
    )

    return {"status": "dispatched", "message": "AI parsing queued"}


@router.post("/{report_id}/refresh")
def refresh_src_report(
    report_id: int,
    body: SRCReportRefreshRequest | None = Body(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Refresh one MCP-backed periodic SRC report from its external source."""
    request = body or SRCReportRefreshRequest()
    if request.mode not in ("metadata", "content"):
        raise HTTPException(status_code=400, detail="mode must be metadata or content")

    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _require_src_report_write_access(db, user, report)
    if (report.source_type or "upload") != "periodic" or not report.periodic_task_id:
        raise HTTPException(status_code=400, detail="Refresh requires a periodic SRC report")
    if not report.external_id:
        raise HTTPException(status_code=400, detail="Refresh requires external_id")

    from backend.api.periodic_tasks import _require_periodic_task_write, _source_kind
    from backend.db.models import SRCPeriodicExecution, SRCPeriodicTask
    from sqlalchemy import func

    task = db.query(SRCPeriodicTask).filter_by(id=report.periodic_task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    if _source_kind(task) != "mcp":
        raise HTTPException(status_code=400, detail="Refresh requires an MCP periodic task")
    _require_periodic_task_write(db, user, project_id=task.project_id, task=task)

    max_num = (
        db.query(func.max(SRCPeriodicExecution.execution_number))
        .filter_by(task_id=task.id)
        .scalar()
    )
    execution = SRCPeriodicExecution(
        task_id=task.id,
        execution_number=(max_num + 1) if max_num else 1,
        status="running",
        phase="fetch",
        started_at=datetime.utcnow(),
        fetch_scope={
            "target_external_id": report.external_id,
            "force_refresh": bool(request.force),
            "refresh_mode": request.mode,
        },
    )
    db.add(execution)
    db.commit()
    db.refresh(execution)

    from backend.services.src_mcp_runner import fetch_reports_via_mcp

    result = fetch_reports_via_mcp(
        task,
        execution,
        db,
        target_external_id=report.external_id,
        force_refresh=bool(request.force or request.mode == "content"),
        metadata_only=request.mode == "metadata",
        queue_parse=request.mode == "content",
    )
    execution.reports_fetched = result.get("reports_fetched", 0)
    execution.phase = "parse" if request.mode == "content" else "done"
    execution.status = "completed" if request.mode == "metadata" else "running"
    execution.completed_at = datetime.utcnow() if request.mode == "metadata" else None
    recompute_reports_by_ids(db, result.get("report_ids", []))
    db.commit()

    if request.mode == "content":
        from backend.core.trace_context import get_trace_id
        from backend.tasks.periodic_task import periodic_execution_continue_task

        periodic_execution_continue_task.delay(
            execution.id,
            task.id,
            trace_id=get_trace_id(),
            start_from_phase="parse",
        )

    audit_logger.log(
        action="src_report.refresh",
        user=user,
        resource_type="src_report",
        resource_id=str(report_id),
        details={"mode": request.mode, "execution_id": execution.id},
    )

    return {
        "status": "completed" if request.mode == "metadata" else "dispatched",
        "execution_id": execution.id,
        "mode": request.mode,
        "report_ids": result.get("report_ids", []),
        "reports_updated": result.get("reports_updated", 0),
        "reports_unchanged": result.get("reports_unchanged", 0),
        "reports_content_changed": result.get("reports_content_changed", 0),
    }


@router.put("/{report_id}/findings/{finding_id}")
async def update_src_finding(
    report_id: int,
    finding_id: int,
    body: dict,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Update a single SRC finding (review_status, title, severity, etc.)."""
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _require_src_report_write_access(db, user, report)

    finding = (
        db.query(SRCReportFinding)
        .filter_by(id=finding_id, report_id=report_id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    # Update allowed fields
    allowed_fields = {
        "review_status", "title", "severity", "vuln_type",
        "target_url", "description", "test_auth_type", "test_auth_config",
        "needs_credential", "credential_data",
    }
    previous_review_status = finding.review_status
    for key, value in body.items():
        if key in allowed_fields:
            if key == "review_status":
                value = {
                    "confirmed": "已确认",
                    "rejected": "已驳回",
                    "pending": "待审核",
                    "pending_review": "待复核",
                    "fixed": "已修复",
                    "edited": "已编辑",
                }.get(value, value)
            setattr(finding, key, value)
    if finding.review_status in (REVIEW_REJECTED, "rejected"):
        finding.periodic_result = finding.periodic_result or "误报"
        finding.periodic_status = finding.periodic_status or "已验证"
        from backend.services.bounty_evaluation import clear_bounty_for_non_evaluable_finding
        clear_bounty_for_non_evaluable_finding(db, finding)
    elif finding.review_status in ("已确认", "confirmed"):
        # Trigger bounty when operator manually confirms a finding.
        # The VulnTest callback already handles the automated path; this
        # covers the manual review case (semi-auto mode or one-off uploads).
        from backend.services.src_manual_bounty import _trigger_bounty_for_finding
        _trigger_bounty_for_finding(db, finding)

    report.is_new = False
    recompute_reports_by_ids(db, [report.id])
    db.commit()

    external_actions_drafted = 0
    if (
        previous_review_status not in ("已驳回", "rejected")
        and finding.review_status in ("已驳回", "rejected")
        and report.periodic_task_id
    ):
        from backend.api.periodic_tasks import _source_kind
        from backend.db.models import SRCPeriodicExecution, SRCPeriodicTask
        from backend.services.src_external_actions import create_external_action_drafts

        task = db.query(SRCPeriodicTask).filter_by(id=report.periodic_task_id).first()
        if task and _source_kind(task) == "mcp":
            execution = None
            if finding.periodic_execution_id:
                execution = (
                    db.query(SRCPeriodicExecution)
                    .filter_by(id=finding.periodic_execution_id, task_id=task.id)
                    .first()
                )
            external_actions_drafted = create_external_action_drafts(
                db,
                task,
                execution,
                findings=[finding],
            )

    audit_logger.log(
        action="src_report.update_finding",
        user=user,
        resource_type="src_report_finding",
        resource_id=str(finding_id),
        details={
            "report_id": report_id,
            "external_actions_drafted": external_actions_drafted,
        },
    )

    return {
        "message": "Finding updated",
        "external_actions_drafted": external_actions_drafted,
    }


@router.delete("/{report_id}/findings/{finding_id}")
async def delete_src_finding(
    report_id: int,
    finding_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delete a single finding from the SRC report."""
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _require_src_report_write_access(db, user, report)

    finding = (
        db.query(SRCReportFinding)
        .filter_by(id=finding_id, report_id=report_id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    db.delete(finding)
    report.findings_count = max(0, (report.findings_count or 1) - 1)
    recompute_reports_by_ids(db, [report.id])
    db.commit()

    audit_logger.log(
        action="src_report.delete_finding",
        user=user,
        resource_type="src_report_finding",
        resource_id=str(finding_id),
        details={"report_id": report_id},
    )

    return {"message": "Finding deleted"}


@router.post("/{report_id}/generate-drafts")
def generate_external_action_drafts(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Generate (or re-activate cancelled) external action drafts for a report."""
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    _require_src_report_write_access(db, user, report)

    from backend.services.src_external_actions import create_external_action_drafts
    from backend.db.models import SRCPeriodicTask

    task = db.query(SRCPeriodicTask).filter_by(id=report.periodic_task_id).first()
    if not task:
        raise HTTPException(status_code=400, detail="Report has no associated periodic task")

    findings = db.query(SRCReportFinding).filter_by(report_id=report_id).all()
    if not findings:
        return {"drafted": 0}

    drafted = create_external_action_drafts(db, task, execution=None, findings=findings)
    return {"drafted": drafted}


@router.post("/{report_id}/findings/{finding_id}/reverify")
async def reverify_src_finding(
    report_id: int,
    finding_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    raise HTTPException(410, "旧动态验证已删除，请在渗透测试工作区创建任务")


@router.post("/{report_id}/recompute-status")
def recompute_src_report_status(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Recompute report-level liansec_status and review_status from findings."""
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _require_src_report_write_access(db, user, report)

    from backend.services.src_report_status import recompute_report_status
    recompute_report_status(db, report)
    db.commit()

    findings = db.query(SRCReportFinding).filter_by(report_id=report_id).all()
    return {
        "message": "Status recomputed",
        **_src_report_status_fields(report, findings, db),
    }


@router.post("/{report_id}/submit")
async def submit_src_report(
    report_id: int,
    body: dict | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    raise HTTPException(410, "旧动态验证已删除，请在渗透测试工作区创建任务")


@router.get("/{report_id}/download")
async def download_src_report(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Download the reproduction verification report as HTML."""
    report = db.query(SRCReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="SRC report not found")
    _check_src_report_access(db, user, report)

    findings = db.query(SRCReportFinding).filter_by(report_id=report_id).all()

    # Load VulnTest findings for evidence
    from backend.db.models import VulnTestFinding
    vuln_findings_map = {}
    for f in findings:
        if f.vuln_test_id:
            vf_list = (
                db.query(VulnTestFinding)
                .filter_by(vuln_test_id=f.vuln_test_id)
                .all()
            )
            if vf_list:
                vuln_findings_map[f.id] = [
                    {"title": vf.title, "severity": vf.severity,
                     "description": vf.description, "evidence": vf.evidence,
                     "evidence_files": vf.evidence_files,
                     "recommendation": vf.recommendation,
                     "verified": vf.verified}
                    for vf in vf_list
                ]

    creator_name = None
    if report.created_by:
        creator = db.query(User).filter_by(id=report.created_by).first()
        creator_name = creator.username if creator else None

    from backend.services.src_report_download import generate_download_report
    html_content = generate_download_report(
        report,
        findings,
        creator_name or "Unknown",
        vuln_findings_map,
    )

    from fastapi.responses import Response
    download_filename = f"SRC_Verification_Report_{report_id}.html"
    return Response(
        content=html_content,
        media_type="text/html",
        headers={
            "Content-Disposition": f'attachment; filename="{download_filename}"',
        },
    )
