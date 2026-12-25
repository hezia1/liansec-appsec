"""External report import and AI assessment API."""

import json
import logging

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.database import get_db
from backend.core.audit import audit_logger
from backend.core.module_permissions import is_module_restricted_user
from backend.db.models import (
    ImportedReport,
    ImportedFinding,
    ModulePermissionGroupMember,
    ModulePermissionGroupModule,
    Project,
    ProjectMember,
    User,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/reports", tags=["reports"])
REPORTS_MODULE = "reports"
REPORTS_ROLE_RANK = {"module_viewer": 0, "module_user": 1, "module_admin": 2}


def _reports_module_role(db: Session, user: User) -> str | None:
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
            ModulePermissionGroupModule.module_key == REPORTS_MODULE,
        )
        .all()
    )
    role = None
    for (candidate,) in rows:
        if candidate not in REPORTS_ROLE_RANK:
            continue
        if role is None or REPORTS_ROLE_RANK[candidate] > REPORTS_ROLE_RANK[role]:
            role = candidate
    return role


def _has_reports_module_access(db: Session, user: User) -> bool:
    if user.role == "admin":
        return True
    if not is_module_restricted_user(db, user):
        return True
    return _reports_module_role(db, user) is not None


def _has_reports_module_admin(db: Session, user: User) -> bool:
    return _reports_module_role(db, user) == "module_admin"


def _has_reports_write_access(db: Session, user: User) -> bool:
    return _reports_module_role(db, user) != "module_viewer"


def _require_reports_module_access(db: Session, user: User) -> None:
    if not _has_reports_module_access(db, user):
        raise HTTPException(status_code=403, detail="No access to Reports module")


def _require_reports_write_access(db: Session, user: User) -> None:
    _require_reports_module_access(db, user)
    if not _has_reports_write_access(db, user):
        raise HTTPException(status_code=403, detail="Reports module write access required")


def _is_legacy_unrestricted_user(db: Session, user: User) -> bool:
    return user.role != "admin" and not is_module_restricted_user(db, user)


def _reports_project_ids(db: Session, user: User) -> list[int]:
    _require_reports_module_access(db, user)
    if _has_reports_module_admin(db, user):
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


def _apply_report_visibility(query, db: Session, user: User):
    _require_reports_module_access(db, user)
    if user.role == "admin" or _is_legacy_unrestricted_user(db, user):
        return query
    if _has_reports_module_admin(db, user):
        return query.outerjoin(Project, ImportedReport.project_id == Project.id).filter(
            or_(ImportedReport.project_id.is_(None), Project.is_active.is_(True))
        )

    project_ids = _reports_project_ids(db, user)
    filters = [
        and_(
            ImportedReport.uploaded_by == user.id,
            ImportedReport.project_id.is_(None),
        )
    ]
    if project_ids:
        filters.append(ImportedReport.project_id.in_(project_ids))
    return query.filter(or_(*filters))


def _require_report_create_access(
    db: Session,
    user: User,
    project_id: int | None,
) -> None:
    _require_reports_module_access(db, user)
    if project_id is None:
        return

    project = db.query(Project.id).filter_by(id=project_id, is_active=True).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    if (
        _has_reports_module_admin(db, user)
        or _is_legacy_unrestricted_user(db, user)
    ):
        return
    if project_id not in _reports_project_ids(db, user):
        raise HTTPException(status_code=403, detail="No access to this project")


def _check_report_access(
    db: Session,
    user: User,
    report: ImportedReport,
) -> ImportedReport:
    _require_reports_module_access(db, user)
    if user.role == "admin" or _is_legacy_unrestricted_user(db, user):
        return report

    if report.project_id:
        project = db.query(Project.id).filter_by(
            id=report.project_id,
            is_active=True,
        ).first()
        if not project:
            raise HTTPException(status_code=404, detail="Report not found")

    if _has_reports_module_admin(db, user):
        return report
    if report.project_id is None and report.uploaded_by == user.id:
        return report
    if report.project_id and report.project_id in _reports_project_ids(db, user):
        return report
    raise HTTPException(status_code=403, detail="No access to this report")


@router.get("/options")
def imported_report_options(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _require_reports_module_access(db, user)
    query = db.query(Project).filter_by(is_active=True)
    if not (_has_reports_module_admin(db, user) or _is_legacy_unrestricted_user(db, user)):
        query = query.filter(Project.id.in_(_reports_project_ids(db, user)))
    return {"projects": [{"id": project.id, "name": project.name} for project in query.order_by(Project.name).all()],
            "capabilities": {"import": _has_reports_write_access(db, user)}}


@router.post("/import")
async def import_report(
    file: UploadFile = File(...),
    project_id: int | None = Form(None),
    source: str | None = Form(None),
    ticket_no: str | None = Form(None),
    deploy_desc: str | None = Form(None),
    auto_analyze: bool = Form(False),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Import an external security report (supports JSON and PDF).

    For PDF files, auto-detects JFrog Xray Security Export format.
    Set auto_analyze=true to immediately queue async AI assessment after import.
    """
    _require_reports_write_access(db, user)
    _require_report_create_access(db, user, project_id)

    content = await file.read()
    filename = file.filename or "unknown"
    is_pdf = filename.lower().endswith(".pdf") or (
        file.content_type and "pdf" in file.content_type
    )

    if is_pdf:
        findings, source_name, metadata, raw_str = _parse_pdf_report(content, source)
    else:
        findings, source_name, metadata, raw_str = _parse_json_report(content, source)

    # Store report
    report = ImportedReport(
        project_id=project_id,
        source=source_name,
        filename=filename,
        raw_data=raw_str,
        findings_count=len(findings),
        ticket_no=ticket_no.strip() if ticket_no else None,
        deploy_desc=deploy_desc.strip() if deploy_desc else None,
        uploaded_by=user.id,
    )
    db.add(report)
    db.flush()

    # Store findings
    for f in findings:
        db_finding = ImportedFinding(
            report_id=report.id,
            title=f.get("title", ""),
            severity=f.get("severity", "MEDIUM"),
            description=f.get("description", ""),
            cve_id=f.get("cve_id"),
            package_name=f.get("package_name"),
            package_version=f.get("package_version"),
            fix_version=f.get("fix_version"),
            raw_json=f.get("raw_json"),
        )
        db.add(db_finding)

    db.commit()
    db.refresh(report)

    audit_logger.log(
        action="report.import",
        user=user,
        resource_type="report",
        resource_id=str(report.id),
        details={"source": source_name, "filename": filename, "findings_count": len(findings)},
    )

    result = {
        "id": report.id,
        "source": source_name,
        "findings_count": len(findings),
        "message": f"Imported {len(findings)} findings from {source_name}",
    }

    if metadata:
        result["metadata"] = metadata

    # Auto-analyze: dispatch async Celery task
    if auto_analyze and findings:
        report.analyze_status = "pending"
        db.commit()

        deployment_context = None
        if deploy_desc:
            deployment_context = {"notes": deploy_desc.strip()}

        from backend.core.trace_context import get_trace_id
        from backend.tasks.report_analyze_task import report_analyze_task
        report_analyze_task.delay(
            report.id,
            deployment_context=deployment_context,
            trace_id=get_trace_id(),
        )
        result["analyze_status"] = "pending"
        result["message"] += ". AI assessment queued."

    return result


@router.post("/{report_id}/analyze")
async def analyze_report(
    report_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Queue async AI assessment on an imported report.

    Returns immediately with status=pending. Poll GET /api/reports/{id} for results.

    Optional JSON body:
    {
        "deployment_context": {
            "network": "internal",
            "access": "vpn_only",
            "exposed_ports": ["443"],
            "environment": "production",
            "notes": "内网系统，VPN访问，仅暴露web端口"
        }
    }
    """
    report = db.query(ImportedReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    _check_report_access(db, user, report)
    _require_reports_write_access(db, user)

    # Prevent duplicate analysis
    if report.analyze_status in ("pending", "running"):
        return {
            "id": report.id,
            "analyze_status": report.analyze_status,
            "analyze_progress": report.analyze_progress,
            "message": "Analysis already in progress",
        }

    # Parse optional deployment context (from request body or saved deploy_desc)
    deployment_context = None
    try:
        body = await request.json()
        deployment_context = body.get("deployment_context")
    except Exception:
        pass
    if not deployment_context and report.deploy_desc:
        deployment_context = {"notes": report.deploy_desc}

    # Queue Celery task
    report.analyze_status = "pending"
    report.analyze_progress = 0
    report.analyze_error = None
    db.commit()

    from backend.core.trace_context import get_trace_id
    from backend.tasks.report_analyze_task import report_analyze_task
    report_analyze_task.delay(
        report_id,
        deployment_context=deployment_context,
        trace_id=get_trace_id(),
    )

    audit_logger.log(
        action="report.analyze",
        user=user,
        resource_type="report",
        resource_id=str(report_id),
        details={"deployment_context": deployment_context},
    )

    return {
        "id": report.id,
        "analyze_status": "pending",
        "message": "AI assessment queued. Poll GET /api/reports/{id} for results.",
    }


@router.get("/{report_id}/status")
async def get_report_analyze_status(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Poll analysis status (lightweight endpoint for frontend polling)."""
    report = db.query(ImportedReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    _check_report_access(db, user, report)

    result = {
        "id": report.id,
        "analyze_status": report.analyze_status,
        "analyze_progress": report.analyze_progress,
        "ai_verdict": report.ai_verdict,
    }

    if report.analyze_status == "failed":
        result["analyze_error"] = report.analyze_error

    if report.analyze_status == "completed" and report.ai_assessment:
        try:
            assessment = json.loads(report.ai_assessment)
            result["summary"] = assessment.get("summary")
            result["risk_level"] = assessment.get("risk_level")
            result["conditions"] = assessment.get("conditions", [])
            result["block_reasons"] = assessment.get("block_reasons", [])
            result["priority_distribution"] = assessment.get("priority_distribution", {})
        except (json.JSONDecodeError, TypeError):
            pass

    return result


@router.get("")
async def list_reports(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    project_id: int | None = None,
    source: str | None = None,
    ticket_no: str | None = None,
    ai_verdict: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
):
    """List imported reports."""
    query = _apply_report_visibility(db.query(ImportedReport), db, user)

    if project_id:
        _require_report_create_access(db, user, project_id)
        query = query.filter_by(project_id=project_id)
    if source:
        query = query.filter_by(source=source)
    if ticket_no:
        query = query.filter(ImportedReport.ticket_no.ilike(f"%{ticket_no}%"))
    if ai_verdict:
        query = query.filter_by(ai_verdict=ai_verdict)

    total = query.count()
    reports = (
        query.order_by(ImportedReport.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": r.id,
                "project_id": r.project_id,
                "source": r.source,
                "filename": r.filename,
                "findings_count": r.findings_count,
                "ai_verdict": r.ai_verdict,
                "analyze_status": r.analyze_status,
                "analyze_progress": r.analyze_progress,
                "ticket_no": r.ticket_no,
                "deploy_desc": r.deploy_desc,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in reports
        ],
    }


@router.delete("/{report_id}")
async def delete_report(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delete an imported report and its findings."""
    report = db.query(ImportedReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    _check_report_access(db, user, report)
    _require_reports_write_access(db, user)

    audit_logger.log(
        action="report.delete",
        user=user,
        resource_type="report",
        resource_id=str(report_id),
        details={"filename": report.filename, "source": report.source},
    )

    db.delete(report)
    db.commit()
    return {"message": "Report deleted"}


@router.get("/{report_id}")
async def get_report(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get report details with findings and assessment."""
    report = db.query(ImportedReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    _check_report_access(db, user, report)

    findings = db.query(ImportedFinding).filter_by(report_id=report_id).all()

    assessment = None
    if report.ai_assessment:
        try:
            assessment = json.loads(report.ai_assessment)
        except json.JSONDecodeError:
            assessment = {"raw": report.ai_assessment}

    # Extract metadata from raw_data if available
    metadata = None
    if report.raw_data:
        try:
            raw = json.loads(report.raw_data)
            if "metadata" in raw:
                metadata = raw["metadata"]
        except (json.JSONDecodeError, TypeError):
            pass

    return {
        "id": report.id,
        "project_id": report.project_id,
        "source": report.source,
        "filename": report.filename,
        "findings_count": report.findings_count,
        "ai_verdict": report.ai_verdict,
        "ai_assessment": assessment,
        "analyze_status": report.analyze_status,
        "analyze_progress": report.analyze_progress,
        "ticket_no": report.ticket_no,
        "deploy_desc": report.deploy_desc,
        "metadata": metadata,
        "created_at": report.created_at.isoformat() if report.created_at else None,
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "description": f.description,
                "cve_id": f.cve_id,
                "package_name": f.package_name,
                "package_version": f.package_version,
                "fix_version": f.fix_version,
                "ai_priority": f.ai_priority,
                "ai_reason": f.ai_reason,
            }
            for f in findings
        ],
    }


def _parse_pdf_report(content: bytes, source: str | None) -> tuple:
    """Parse PDF report. Returns (findings, source_name, metadata, raw_str)."""
    try:
        from backend.importers.jfrog_xray_pdf import parse_jfrog_xray_pdf
    except ImportError:
        raise HTTPException(
            status_code=400,
            detail="PDF parsing requires pdfplumber. Install with: pip install pdfplumber",
        )

    try:
        result = parse_jfrog_xray_pdf(content)
    except Exception as e:
        logger.error(f"PDF parsing failed: {e}")
        raise HTTPException(status_code=400, detail=f"Failed to parse PDF: {e}")

    # Use deduplicated findings (same CVE across multiple components merged)
    findings = result.get("deduped_findings", [])
    metadata = result.get("metadata", {})
    source_name = source or "jfrog_xray"

    # Store metadata + raw findings count as raw_data
    raw_str = json.dumps({
        "metadata": metadata,
        "total_rows": len(result.get("findings", [])),
        "deduped_count": len(findings),
    })

    return findings, source_name, metadata, raw_str


def _parse_json_report(content: bytes, source: str | None) -> tuple:
    """Parse JSON report. Returns (findings, source_name, metadata, raw_str)."""
    try:
        raw_str = content.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="File is not valid UTF-8 text or PDF")

    try:
        raw_data = json.loads(raw_str)
    except json.JSONDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON file. For PDF reports, use a .pdf file extension.",
        )

    from backend.importers.base import detect_and_parse
    detected_source, findings = detect_and_parse(raw_data)
    source_name = source or detected_source

    return findings, source_name, None, raw_str
