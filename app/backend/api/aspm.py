"""ASPM Dashboard API — global risk posture, trends, top vulnerabilities."""

import json
import logging
from heapq import nsmallest
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import String, cast, func, distinct, or_
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, get_user_project_ids
from backend.core.database import get_db
from backend.core.module_permissions import has_module_access, require_module_http_access
from backend.db.models import (
    AuditLog, Project, ProjectMember, ProjectSlaSnapshot, ProjectVulnerability, ScanFinding,
    ScanTask, User, VulnerabilitySlaReminder,
)
from backend.services.vulnerability_sla import NOTICE_HOURS, SLA_DAYS, open_deadlines
from backend.services.risk_scoring import calculate_project_risk, get_all_project_risks

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/aspm", tags=["aspm"])


@router.get("/sla", dependencies=[Depends(require_module_http_access("dashboard"))])
def sla_overview(
    days: int = Query(30, ge=7, le=90),
    limit: int = Query(50, ge=1, le=200),
    mine: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Return current remediation deadlines and recorded daily project observations."""
    accessible = get_user_project_ids(db, user)
    projects = dict(db.query(Project.id, Project.name).filter(Project.id.in_(accessible), Project.is_active.is_(True)))
    now = datetime.utcnow()
    owned = set()
    if user.role in {"admin", "user"} and has_module_access(db, user, "projects"):
        owned = {pid for (pid,) in db.query(ProjectMember.project_id).filter(
            ProjectMember.user_id == user.id, ProjectMember.role.in_(("owner", "editor")),
            ProjectMember.project_id.in_(projects),
        )}
    reminders = VulnerabilitySlaReminder
    received = {(vid, deadline, stage): created for vid, deadline, stage, created in (
        db.query(reminders.vulnerability_id, reminders.due_at, reminders.stage, reminders.created_at)
        .join(ProjectVulnerability, ProjectVulnerability.id == reminders.vulnerability_id)
        .filter(reminders.recipient_id == user.id, ProjectVulnerability.project_id.in_(owned),
                or_(ProjectVulnerability.status == "open", ProjectVulnerability.status.is_(None)))
    )}
    counts = {"due_soon": 0, "overdue": 0}

    def rows():
        for vuln, severity, due, stage in open_deadlines(db, projects, now):
            notified = received.get((vuln.id, due, stage))
            if mine and notified is None:
                continue
            counts[stage] += 1
            yield {"id": vuln.id, "project_id": vuln.project_id, "project_name": projects[vuln.project_id],
                   "branch": vuln.branch, "title": vuln.title, "severity": severity, "stage": stage,
                   "due_at": due.isoformat()+"Z", "reminded_at": notified.isoformat()+"Z" if notified else None}

    entries = nsmallest(limit, rows(), key=lambda item: (item["due_at"], item["id"]))
    snapshot = ProjectSlaSnapshot
    trend = (
        db.query(snapshot.day, func.sum(snapshot.due_soon), func.sum(snapshot.overdue), func.sum(snapshot.disposed))
        .filter(snapshot.project_id.in_(projects), snapshot.day >= (now.date() - timedelta(days=days-1)).isoformat())
        .group_by(snapshot.day).order_by(snapshot.day)
    )
    cutoff = datetime.combine(now.date() - timedelta(days=days-1), datetime.min.time())
    dispositions = (
        db.query(AuditLog, ProjectVulnerability.project_id, ProjectVulnerability.title)
        .join(ProjectVulnerability, AuditLog.resource_id == cast(ProjectVulnerability.id, String))
        .filter(AuditLog.action == "vulnerability.status", AuditLog.resource_type == "project_vulnerability",
                AuditLog.timestamp >= cutoff, ProjectVulnerability.project_id.in_(projects))
        .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).limit(limit)
    )
    return {"items": entries, "counts": counts, "days_by_severity": SLA_DAYS, "notice_hours": NOTICE_HOURS,
            "actions": [{"project_name": projects[pid], "title": title, "actor": event.username,
                         "timestamp": event.timestamp.isoformat()+"Z", **json.loads(event.details)}
                        for event, pid, title in dispositions],
            "trend": [{"day": day, "due_soon": soon, "overdue": late, "disposed": disposed}
                      for day, soon, late, disposed in trend]}


@router.get("/overview")
async def aspm_overview(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Global security posture overview."""
    accessible = get_user_project_ids(db, user)

    # Basic counts
    total_projects = len(accessible)
    total_scans = db.query(ScanTask).filter(ScanTask.project_id.in_(accessible)).count()

    from backend.services.risk_rollup import overview
    rollup, _ = overview(db, accessible)
    severity_dist = rollup["severity_counts"]
    total_open_findings = rollup["total_open"]

    # Risk score distribution
    risks = get_all_project_risks(db, accessible)
    grade_dist = {"A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
    for r in risks:
        grade_dist[r["grade"]] = grade_dist.get(r["grade"], 0) + 1

    avg_score = sum(r["score"] for r in risks) / len(risks) if risks else 0

    return {
        "total_projects": total_projects,
        "total_scans": total_scans,
        "total_open_findings": total_open_findings,
        "risk_counts":rollup["risk_counts"],
        "severity_distribution": severity_dist,
        "avg_risk_score": round(avg_score, 1),
        "grade_distribution": grade_dist,
    }


@router.get("/projects/risk")
async def project_risk_ranking(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    limit: int = Query(20, ge=1, le=100),
):
    """Project risk ranking sorted by risk score descending."""
    accessible = get_user_project_ids(db, user)
    risks = get_all_project_risks(db, accessible)
    return {"projects": risks[:limit]}


@router.get("/trends")
async def global_trends(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    days: int = Query(30, ge=7, le=90),
):
    """Global finding trends over time (daily aggregation)."""
    accessible = get_user_project_ids(db, user)
    start_date = datetime.utcnow() - timedelta(days=days)

    scans = (
        db.query(ScanTask)
        .filter(
            ScanTask.project_id.in_(accessible),
            ScanTask.status == "completed",
            ScanTask.completed_at >= start_date,
        )
        .order_by(ScanTask.completed_at.asc())
        .all()
    )

    from backend.services.risk_rollup import per_scan, task_counts
    observations = per_scan(db,scans)
    daily = {}
    latest = {}
    for scan in scans:
        if scan.completed_at:
            day = scan.completed_at.strftime("%Y-%m-%d")
            daily[day] = daily.get(day,0)+1
            selected = latest.setdefault(day,{})
            for f in observations.get(scan.id,[]):
                key = (scan.project_id,scan.branch or "unknown",scan.pr_id,scan.skill_used,
                       f.source,f.fingerprint or ("row",f.id))
                selected[key] = f
    for day,n in daily.items():
        counts = task_counts(latest[day].values())
        daily[day] = dict(date=day, scans=n, total_findings=counts.pop("total"), **counts)

    return {"days": days, "trends": list(daily.values())}


@router.get("/vulns/top")
async def top_vulnerabilities(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    limit: int = Query(20, ge=1, le=50),
):
    """Top CVEs across all projects (by frequency)."""
    accessible = get_user_project_ids(db, user)

    from backend.services.risk_rollup import canonical, describe
    from backend.services.result_integrity import severity_order
    from types import SimpleNamespace
    P = ProjectVulnerability
    rows = canonical(db.query(P).filter(P.project_id.in_(accessible), P.status=="open",
                     P.cve_id.isnot(None),P.cve_id!="",P.is_fp.isnot(True)).all())
    labels = describe(db,rows,details=False)
    groups = {}
    for v in rows:
        if labels[v.id]["risk_category"] != "已排除":
            groups.setdefault(v.cve_id,[]).append(v)
    findings = []
    for key, group in sorted(groups.items(), key=lambda kv:(-len(kv[1]), kv[0]))[:limit]:
        top = min(group, key=lambda x:(severity_order(x.adjusted_severity or x.severity),x.id))
        findings.append(SimpleNamespace(cve_id=key, severity=top.adjusted_severity or top.severity,
            title=top.title, package_name=top.package_name, occurrence_count=len(group),
            affected_projects=len({x.project_id for x in group})))

    return {
        "vulns": [
            {
                "cve_id": f.cve_id,
                "severity": f.severity,
                "title": f.title,
                "package_name": f.package_name,
                "occurrence_count": f.occurrence_count,
                "affected_projects": f.affected_projects,
            }
            for f in findings
        ]
    }
