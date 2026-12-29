"""Statistics and trends API."""

import json
import logging
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, get_user_project_ids
from backend.core.database import get_db
from backend.db.models import ScanTask, ScanFinding, ImportedReport, ImportedFinding, Project, ProjectVulnerability, User, VulnTest, VulnTestFinding

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api", tags=["stats"])


@router.get("/projects/{project_id}/trends")
async def project_trends(
    project_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    limit: int = Query(20, ge=1, le=100),
):
    """Return severity distribution for the last N scans of a project."""
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="No access")

    scans = (
        db.query(ScanTask)
        .filter_by(project_id=project_id, status="completed")
        .order_by(ScanTask.completed_at.desc())
        .limit(limit)
        .all()
    )

    from backend.services.risk_rollup import per_scan, task_counts
    observations = per_scan(db,scans)
    trends = []
    for scan in reversed(scans):  # chronological order
        summary = json.loads(scan.summary) if scan.summary else {}
        if scan.id in observations:
            summary.update(task_counts(observations[scan.id]))
        trends.append({
            "scan_id": scan.id,
            "date": scan.completed_at.isoformat() if scan.completed_at else None,
            "total": summary.get("total", 0),
            "critical": summary.get("critical", 0),
            "high": summary.get("high", 0),
            "medium": summary.get("medium", 0),
            "low": summary.get("low", 0),
            "info": summary.get("info", 0),
        })

    return {"project_id": project_id, "trends": trends}


@router.get("/stats/overview")
async def global_overview(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Global statistics overview."""
    accessible = get_user_project_ids(db, user)

    # Total scans
    total_scans = db.query(ScanTask).filter(ScanTask.project_id.in_(accessible)).count()
    completed_scans = db.query(ScanTask).filter(
        ScanTask.project_id.in_(accessible), ScanTask.status == "completed"
    ).count()
    failed_scans = db.query(ScanTask).filter(
        ScanTask.project_id.in_(accessible), ScanTask.status == "failed"
    ).count()

    # Average duration
    avg_duration = (
        db.query(func.avg(ScanTask.duration_ms))
        .filter(ScanTask.project_id.in_(accessible), ScanTask.status == "completed")
        .scalar()
    )

    from backend.services.risk_rollup import overview
    rollup, _ = overview(db, accessible)
    severity_counts = rollup["severity_counts"]

    # Imported reports count
    total_imported_reports = db.query(ImportedReport).count()
    total_imported_findings = db.query(ImportedFinding).count()

    # Vuln tests / synced pentest findings count
    total_vuln_tests = db.query(VulnTest).filter(VulnTest.project_id.in_(accessible)).count()
    legacy_vt_findings = (
        db.query(VulnTestFinding)
        .join(VulnTest)
        .filter(VulnTest.project_id.in_(accessible))
        .count()
    )
    synced_pentest_findings = (
        db.query(ProjectVulnerability)
        .filter(
            ProjectVulnerability.project_id.in_(accessible),
            ProjectVulnerability.source == "pentest",
            ProjectVulnerability.is_fp.isnot(True),
        )
        .count()
    )
    total_vuln_test_findings = legacy_vt_findings + synced_pentest_findings

    # Recent 7 days activity
    seven_days_ago = datetime.utcnow() - timedelta(days=7)
    recent_scans = (
        db.query(ScanTask)
        .filter(ScanTask.project_id.in_(accessible), ScanTask.created_at >= seven_days_ago)
        .count()
    )

    # Active projects (scanned in last 30 days)
    thirty_days_ago = datetime.utcnow() - timedelta(days=30)
    active_projects = (
        db.query(func.count(func.distinct(ScanTask.project_id)))
        .filter(ScanTask.project_id.in_(accessible), ScanTask.created_at >= thirty_days_ago)
        .scalar()
    )

    return {
        "total_scans": total_scans,
        "completed_scans": completed_scans,
        "failed_scans": failed_scans,
        "avg_duration_ms": int(avg_duration) if avg_duration else None,
        "findings_by_severity": severity_counts,
        "risk_counts": rollup["risk_counts"],
        "total_open": rollup["total_open"],
        "recent_7d_scans": recent_scans,
        "active_projects": active_projects,
        "total_projects": len(accessible),
        "total_imported_reports": total_imported_reports,
        "total_imported_findings": total_imported_findings,
        "total_vuln_tests": total_vuln_tests,
        "total_vuln_test_findings": total_vuln_test_findings,
    }


@router.get("/stats/project-summaries")
async def project_summaries(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Per-project summary for dashboard cards."""
    accessible = get_user_project_ids(db, user)
    projects = (
        db.query(Project)
        .filter(Project.is_active == True, Project.id.in_(accessible))
        .all()
    )

    from backend.services.risk_rollup import overview
    from backend.services.risk_scoring import get_all_project_risks

    project_ids = [p.id for p in projects]
    if not project_ids:
        return []

    _, by_project = overview(db, project_ids)

    scan_counts = dict(
        db.query(ScanTask.project_id, func.count(ScanTask.id))
        .filter(ScanTask.project_id.in_(project_ids))
        .group_by(ScanTask.project_id)
        .all()
    )
    scan_rank = func.row_number().over(
        partition_by=ScanTask.project_id,
        order_by=(ScanTask.created_at.desc(), ScanTask.id.desc()),
    )
    latest_scan_subq = (
        db.query(
            ScanTask.project_id.label("project_id"),
            ScanTask.created_at.label("created_at"),
            ScanTask.status.label("status"),
            scan_rank.label("rn"),
        )
        .filter(ScanTask.project_id.in_(project_ids))
        .subquery()
    )
    last_scans = {
        row.project_id: (row.created_at, row.status)
        for row in db.query(
            latest_scan_subq.c.project_id,
            latest_scan_subq.c.created_at,
            latest_scan_subq.c.status,
        )
        .filter(latest_scan_subq.c.rn == 1)
        .all()
    }

    try:
        risks_by_project = {item["project_id"]: item for item in get_all_project_risks(db, project_ids)}
    except Exception:
        logger.exception("Bulk project risk calculation failed in project_summaries")
        risks_by_project = {}

    result = []
    for p in projects:
        severity_counts = by_project[p.id]["severity_counts"]
        total_open = by_project[p.id]["total_open"]
        total_scans = scan_counts.get(p.id, 0)
        last_scan_at, last_scan_status = last_scans.get(p.id, (None, None))
        risk = risks_by_project.get(p.id, {"score": 0, "grade": "A", "sast": {}, "sca": {}, "vuln_test": {}})

        result.append({
            "id": p.id,
            "name": p.name,
            "language": p.language,
            "framework": p.framework,
            "total_scans": total_scans,
            "open_findings": severity_counts,
            "risk_counts": by_project[p.id]["risk_counts"],
            "total_open": total_open,
            "last_scan_at": last_scan_at.isoformat() if last_scan_at else None,
            "last_scan_status": last_scan_status,
            "risk_score": risk.get("score", 0),
            "risk_grade": risk.get("grade", "A"),
            "risk_sast": round(risk.get("sast", {}).get("sub_score", 0), 1),
            "risk_sca": round(risk.get("sca", {}).get("sub_score", 0), 1),
            "risk_vuln_test": round(risk.get("vuln_test", {}).get("sub_score", 0), 1),
        })

    # Sort: highest risk score first
    result.sort(key=lambda x: x["risk_score"], reverse=True)
    return result
