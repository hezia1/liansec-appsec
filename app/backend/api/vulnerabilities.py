"""Project vulnerability lifecycle API."""

import json
import logging
from datetime import datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import case, func, or_

from backend.core.auth import get_current_user, get_user_project_ids, require_project_role
from backend.core.audit import audit_logger
from backend.core.module_permissions import require_module_write_access
from backend.core.database import get_db
from backend.core.trace_context import get_trace_id
from backend.core.license_entitlements import (
    LicenseBlocked,
    consume_quota,
    preflight_quota,
    require_entitlement,
)
from backend.core.license_errors import as_http_exception
from backend.db.models import (
    ProjectVulnerability, ScanFinding, VulnSnapshot, User, VulnTestFinding,
    ImportedFinding, ImportedReport, AuditLog, AttackChainStep, SkillPatchProposal,
)
from backend.api.findings import _sync_pv_to_findings
from backend.services.package_credential_resolver import redact_package_secret_text
from backend.services.sast_findings_formatter import resolve_sast_verification_pv_ids, is_sast_verification_candidate, is_sca_vulnerability
from backend.services.grc_auth import (
    GRCReadPrincipal,
    get_grc_read_principal,
    grc_accessible_project_ids,
    require_grc_project_read,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])

# Project-prefixed router for actions that operate on a specific project's
# vulnerability set (e.g. manual merge of duplicate rows). Lives in this
# module so the merge logic stays next to other vuln-CRUD code.
project_vuln_router = APIRouter(prefix="/api/projects", tags=["vulnerabilities"])


class StatusUpdate(BaseModel):
    status: str  # suppressed / accepted_risk / open
    reason: str | None = None


class BatchStatusUpdate(BaseModel):
    vuln_ids: list[int]
    status: str  # suppressed / accepted_risk / open
    reason: str | None = None


class SeverityAdjustment(BaseModel):
    adjusted_severity: str  # CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL
    reason: str


class BatchSeverityAdjustment(BaseModel):
    vuln_ids: list[int]
    adjusted_severity: str
    reason: str


class FalsePositiveRequest(BaseModel):
    reason: str | None = None


class RetestRequest(BaseModel):
    project_id: int
    branch: str = "main"
    vuln_ids: list[int] | str  # list of IDs or "all_open"


def _effective_severity_expr():
    value = func.upper(func.coalesce(ProjectVulnerability.adjusted_severity, ProjectVulnerability.severity))
    return case((value == "INFO", "INFORMATIONAL"), else_=value)


def _effective_severity_value(vuln):
    value = str(vuln.adjusted_severity or vuln.severity or "UNKNOWN").upper()
    return "INFORMATIONAL" if value == "INFO" else value


def _filter_values(raw: str | None, *, upper: bool = False) -> list[str]:
    return [value.upper() if upper else value for item in (raw or "").split(",") if (value := item.strip())]


@router.get("")
async def list_vulnerabilities(
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
    project_id: int = Query(...),
    branch: str = Query("main"),
    status: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    search: str | None = None,
    is_fp: bool | None = Query(None),
    include_fp: bool = Query(False),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    """List project vulnerabilities with filters and pagination.

    Severity, status, source support comma-separated multi-values, e.g. severity=CRITICAL,HIGH.
    """
    accessible = grc_accessible_project_ids(db, principal, None)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")

    query = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id, branch=branch)
    )
    from backend.services.risk_rollup import ledger_query
    query = ledger_query(query)
    for raw, column, upper in [(status, ProjectVulnerability.status, False), (severity, _effective_severity_expr(), True), (source, ProjectVulnerability.source, False)]:
        values = _filter_values(raw, upper=upper)
        if values:
            query = query.filter(column.in_(values))
    if search:
        like_pat = f"%{search}%"
        query = query.filter(
            ProjectVulnerability.title.ilike(like_pat)
            | ProjectVulnerability.file_path.ilike(like_pat)
        )

    # is_fp filtering: by default exclude FP PVs
    # is_fp=true  → only show FP PVs
    # is_fp=false / not set + include_fp=false → exclude FP PVs (default)
    # include_fp=true → show all (no filter)
    if is_fp is True:
        query = query.filter(ProjectVulnerability.is_fp == True)  # noqa: E712
    elif not include_fp:
        query = query.filter(ProjectVulnerability.is_fp.isnot(True))  # noqa: E712

    total = query.count()
    vulns = (
        query.order_by(
            # CRITICAL first
            case(
                (_effective_severity_expr() == "CRITICAL", 0),
                (_effective_severity_expr() == "HIGH", 1),
                (_effective_severity_expr() == "MEDIUM", 2),
                (_effective_severity_expr() == "LOW", 3),
                else_=4,
            ),
            ProjectVulnerability.first_seen_at.desc(),
            ProjectVulnerability.id.desc(),
        )
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    from backend.services.risk_rollup import describe
    labels = describe(db, vulns)
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [dict(_vuln_to_dict(v), **labels[v.id]) for v in vulns],
    }


@router.get("/summary")
async def vulnerability_summary(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    project_id: int = Query(...),
    branch: str = Query("main"),
):
    """Aggregated counts by status and severity for a project+branch."""
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")

    base = db.query(ProjectVulnerability).filter_by(project_id=project_id, branch=branch)

    from backend.services.risk_rollup import canonical, describe, repeat_counts, summary
    rows = canonical(base.all())
    data = summary(rows,describe(db,rows,details=False),repeat_counts(db,rows))
    status_counts = {s:sum(v.status==s and not v.is_fp for v in rows)
                     for s in ("open","fixed","suppressed","accepted_risk")}
    false_positive_count = sum(bool(v.is_fp) for v in rows)

    return {
        "project_id": project_id,
        "branch": branch,
        "status_counts": status_counts,
        **data,
        "false_positive_count": false_positive_count,
    }


@router.get("/branches")
async def vulnerability_branches(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    project_id: int = Query(...),
):
    """List all branches that have vulnerability records for a project."""
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")

    rows = (
        db.query(ProjectVulnerability.branch)
        .filter_by(project_id=project_id)
        .distinct()
        .all()
    )
    return [r[0] for r in rows]


@router.get("/sources")
async def vulnerability_sources(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    project_id: int = Query(...),
):
    """List all distinct source values for a project's vulnerabilities."""
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")

    rows = (
        db.query(ProjectVulnerability.source)
        .filter_by(project_id=project_id)
        .filter(ProjectVulnerability.source.isnot(None))
        .distinct()
        .all()
    )
    return [r[0] for r in rows]


@router.get("/trend")
async def vulnerability_trend(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    project_id: int = Query(...),
    branch: str = Query("main"),
    days: int = Query(90, ge=1, le=365),
):
    """Vulnerability trend data for charts (timeline + scan deltas)."""
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")

    since = datetime.utcnow() - timedelta(days=days)
    snapshots = (
        db.query(VulnSnapshot)
        .filter(
            VulnSnapshot.project_id == project_id,
            VulnSnapshot.branch == branch,
            VulnSnapshot.created_at >= since,
        )
        .order_by(VulnSnapshot.created_at.asc())
        .all()
    )

    timeline = []
    scan_deltas = []
    for s in snapshots:
        date_str = s.created_at.strftime("%Y-%m-%d") if s.created_at else None
        timeline.append({
            "date": date_str,
            "open_total": s.open_total,
            "scan_id": s.scan_task_id,
        })
        scan_deltas.append({
            "scan_id": s.scan_task_id,
            "date": date_str,
            "scan_mode": s.scan_mode,
            "new": s.new_count,
            "fixed": s.fixed_count,
        })

    return {"timeline": timeline, "scan_deltas": scan_deltas}


def _collect_merged_from_ids(db: Session, vuln_id: int) -> list[int]:
    """Return loser ids from audit_logs vulnerability.merge entries for this vuln."""
    entries = db.query(AuditLog).filter(
        AuditLog.action == "vulnerability.merge",
        AuditLog.resource_type == "vulnerability",
        AuditLog.resource_id == str(vuln_id),
    ).order_by(AuditLog.timestamp.asc()).all()
    merged_ids: list[int] = []
    for e in entries:
        if not e.details:
            continue
        try:
            payload = json.loads(e.details)
        except (ValueError, TypeError):
            logger.warning(f"malformed audit_log.details for vuln {vuln_id}, entry {e.id}")
            continue
        if not isinstance(payload, dict):
            continue
        for raw in payload.get("merged_ids", []) or []:
            try:
                merged_ids.append(int(raw))
            except (ValueError, TypeError):
                continue
    return sorted(set(merged_ids))


def _merged_fingerprints(db: Session, vuln_id: int) -> set[str]:
    entries = db.query(AuditLog.details).filter(AuditLog.action == "vulnerability.merge", AuditLog.resource_id == str(vuln_id), AuditLog.resource_type == "vulnerability").all()
    fingerprints = set()
    for (details,) in entries:
        try:
            payload = json.loads(details or "{}")
            if isinstance(payload, dict):
                fingerprints.update(value for value in payload.get("merged_fingerprints", []) if isinstance(value, str) and value)
        except (ValueError, TypeError):
            continue
    return fingerprints


@router.get("/export")
async def export_vulnerability_report(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    project_id: int = Query(...),
    branch: str = Query("main"),
    status: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    search: str | None = None,
    include_fp: bool = True,
):
    """Export full vulnerability report with finding details as Markdown."""
    from backend.db.models import Project

    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")

    project = db.query(Project).filter_by(id=project_id).first()
    project_name = project.name if project else str(project_id)

    from backend.services.risk_rollup import ledger_query
    query = ledger_query(db.query(ProjectVulnerability).filter_by(project_id=project_id, branch=branch))
    for raw, column, upper in [(status, ProjectVulnerability.status, False), (severity, _effective_severity_expr(), True), (source, ProjectVulnerability.source, False)]:
        values = _filter_values(raw, upper=upper)
        if values:
            query = query.filter(column.in_(values))
    if search:
        query = query.filter(or_(ProjectVulnerability.title.ilike(f"%{search}%"), ProjectVulnerability.file_path.ilike(f"%{search}%")))
    if not include_fp:
        query = query.filter(ProjectVulnerability.is_fp.isnot(True))
    requested_sources = {value.lower() for value in _filter_values(source)}

    sca_source_filter = or_(
        ProjectVulnerability.source.in_(["sca", "grype"]),
        ProjectVulnerability.source_class == "sca",
    )
    includes_sca_source = bool(
        requested_sources.intersection({"sca", "grype"})
        or query.filter(sca_source_filter).first()
    )
    if includes_sca_source:
        try:
            require_entitlement(
                db,
                "sca",
                context={
                    "entry_point": "vulnerability_export",
                    "project_id": project_id,
                    "source": source,
                },
            )
        except LicenseBlocked as exc:
            raise as_http_exception(exc)

    vulns = (
        query.order_by(
            case(
                (_effective_severity_expr() == "CRITICAL", 0),
                (_effective_severity_expr() == "HIGH", 1),
                (_effective_severity_expr() == "MEDIUM", 2),
                (_effective_severity_expr() == "LOW", 3),
                else_=4,
            ),
            ProjectVulnerability.first_seen_at.desc(),
            ProjectVulnerability.id.desc(),
        )
        .all()
    )

    from backend.services.risk_rollup import canonical, describe, repeat_counts, summary
    vulns = canonical(vulns)
    records = describe(db,vulns)
    counts = summary(vulns,records,repeat_counts(db,vulns))
    status_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    for v in vulns:
        status_counts[v.status] = status_counts.get(v.status, 0) + 1
        sev = _effective_severity_value(v)
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    now = datetime.utcnow()
    lines: list[str] = []
    lines.append(f"# Vulnerability Report — {project_name} / {branch}")
    lines.append(f"\nGenerated: {now.strftime('%Y-%m-%d %H:%M:%S UTC')}\n")

    # Summary
    lines.append("## Summary\n")
    lines.append(f"- 去重台账 {len(vulns)} 条，待处理 {counts['total_open']} 条")
    for label,n in counts["risk_counts"].items():
        lines.append(f"- {label} {n} 条")
    severity_counts = {k.upper():n for k,n in counts["severity_counts"].items()}
    for s in ["open", "fixed", "suppressed", "accepted_risk"]:
        if status_counts.get(s, 0) > 0:
            lines.append(f"- **{s.replace('_', ' ').title()}**: {status_counts[s]}")
    lines.append("")

    lines.append("## 待处理风险等级\n")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if severity_counts.get(sev, 0) > 0:
            lines.append(f"| {sev} | {severity_counts[sev]} |")
    lines.append("")

    # Overview table
    lines.append("## Vulnerability List\n")
    lines.append("| # | Severity | Status | Source | Title | File | Age |")
    lines.append("|---|----------|--------|--------|-------|------|-----|")
    for i, v in enumerate(vulns, 1):
        age = (now - v.first_seen_at).days if v.first_seen_at else 0
        title_short = (v.title or "")[:80]
        file_short = (v.file_path or "-")[:50]
        lines.append(f"| {i} | {_effective_severity_value(v)} | {v.status} | {v.source} | {title_short} | {file_short} | {age}d |")
    lines.append("")

    # Batch-load latest findings once to eliminate N+1 queries inside the loop.
    latest_finding_ids = [v.latest_finding_id for v in vulns if v.latest_finding_id]
    finding_map = {}
    if latest_finding_ids:
        finding_map = {
            f.id: f
            for f in db.query(ScanFinding).filter(ScanFinding.id.in_(latest_finding_ids)).all()
        }

    # Detailed findings
    lines.append("---\n")
    lines.append("## Detailed Findings\n")

    for i, v in enumerate(vulns, 1):
        age = (now - v.first_seen_at).days if v.first_seen_at else 0
        lines.append(f"### {i}. [{_effective_severity_value(v)}] {v.title or 'Untitled'}\n")
        import html
        lines.append(f"- 统计分类 {records[v.id]['risk_category']}")
        for key, value in records[v.id].get("review_note",{}).items():
            lines.append(f"- {key} {html.escape(value).replace(chr(10),' ')}")
        lines.append(f"- **Status**: {v.status}")
        if v.adjusted_severity:
            lines.append(f"- **Original Severity**: {v.severity}")
        lines.append(f"- **Source**: {v.source}")
        if v.file_path:
            lines.append(f"- **File**: `{v.file_path}`")
        if v.cwe_id:
            lines.append(f"- **CWE**: {v.cwe_id}")
        if v.cve_id:
            lines.append(f"- **CVE**: {v.cve_id}")
        if v.package_name:
            lines.append(f"- **Package**: {v.package_name}")
        lines.append(f"- **First Seen**: {v.first_seen_at.strftime('%Y-%m-%d') if v.first_seen_at else '-'}")
        lines.append(f"- **Last Seen**: {v.last_seen_at.strftime('%Y-%m-%d') if v.last_seen_at else '-'}")
        lines.append(f"- **Age**: {age} days")
        if v.fixed_at:
            lines.append(f"- **Fixed At**: {v.fixed_at.strftime('%Y-%m-%d')}")
        if v.suppressed_reason:
            lines.append(f"- **Suppression Reason**: {v.suppressed_reason}")
        lines.append("")

        # Attach finding details if available
        if v.latest_finding_id:
            finding = finding_map.get(v.latest_finding_id)
            if finding:
                if finding.description:
                    lines.append("**Description:**\n")
                    lines.append(f"{finding.description}\n")
                if finding.vulnerable_code:
                    lines.append("**Vulnerable Code:**\n")
                    lines.append(f"```\n{finding.vulnerable_code}\n```\n")
                if finding.recommendation:
                    lines.append("**Recommendation:**\n")
                    lines.append(f"{finding.recommendation}\n")

        lines.append("---\n")

    from fastapi.responses import Response
    from urllib.parse import quote
    content = "\n".join(lines)
    filename = f"vuln_report_{project_name}_{branch}_{now.strftime('%Y%m%d')}.md"
    return Response(
        content=content,
        media_type="text/markdown",
        headers={"Content-Disposition": "attachment; filename=liansec-vulnerabilities.md; filename*=UTF-8''" + quote(filename, safe="")},
    )


@router.get("/{vuln_id}")
async def get_vulnerability(
    vuln_id: int,
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    """Get vulnerability detail including the latest finding data."""
    vuln = db.query(ProjectVulnerability).filter_by(id=vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    require_grc_project_read(db, principal, vuln.project_id, module_key=None)

    from backend.services.risk_rollup import describe
    result = dict(_vuln_to_dict(vuln), **describe(db,[vuln])[vuln.id])
    result["merged_from_ids"] = _collect_merged_from_ids(db, vuln.id)

    # Attach latest finding detail
    if vuln.latest_finding_id:
        finding = db.query(ScanFinding).filter_by(id=vuln.latest_finding_id).first()
        if finding:
            result["finding_detail"] = {
                "description": finding.description,
                "recommendation": finding.recommendation,
                "vulnerable_code": finding.vulnerable_code,
                "raw_json": finding.raw_json,
            }

    # Fallback for imported audit reports (no ScanFinding linked)
    if "finding_detail" not in result and vuln.source == "audit-report":
        imported = (
            db.query(ImportedFinding)
            .join(ImportedReport, ImportedFinding.report_id == ImportedReport.id)
            .filter(
                ImportedReport.project_id == vuln.project_id,
                ImportedFinding.title == vuln.title,
            )
            .first()
        )
        if imported:
            result["finding_detail"] = {
                "description": imported.description,
                "recommendation": None,
                "vulnerable_code": None,
                "raw_json": imported.raw_json,
            }

    # History: all scan_findings with same fingerprint in this project
    history_findings = (
        db.query(ScanFinding)
        .filter(ScanFinding.fingerprint.in_({vuln.fingerprint} | _merged_fingerprints(db, vuln.id)))
        .join(ScanFinding.scan_task)
        .filter_by(project_id=vuln.project_id, branch=vuln.branch)
        .order_by(ScanFinding.created_at.desc())
        .limit(20)
        .all()
    )
    result["history"] = [
        {
            "scan_id": f.scan_task_id,
            "severity": f.severity,
            "source": f.source,
            "created_at": f.created_at.isoformat() if f.created_at else None,
        }
        for f in history_findings
    ]

    return result


@router.post("/{vuln_id}/false-positive")
async def mark_false_positive(
    vuln_id: int,
    body: FalsePositiveRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Mark a vulnerability as false positive.

    Sets is_fp=True, saves current status for later restore, changes status
    to suppressed. Cannot mark fixed PVs.
    """
    vuln = db.query(ProjectVulnerability).filter_by(id=vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    require_module_write_access(db, user, "projects")
    require_project_role(db, user, vuln.project_id, min_role="editor")

    if vuln.status == "fixed":
        raise HTTPException(status_code=400, detail="Cannot mark a fixed vulnerability as false positive")

    if vuln.is_fp:
        raise HTTPException(status_code=409, detail="Already marked as false positive")

    previous_status = vuln.status
    vuln.status_before_fp = previous_status
    vuln.is_fp = True
    vuln.fp_marked_by = user.id
    vuln.fp_marked_at = datetime.utcnow()
    vuln.fp_reason = body.reason
    vuln.status = "suppressed"

    # PR-J: sync PV state to all findings before commit
    _sync_pv_to_findings(db, vuln, branch=vuln.branch)

    db.commit()

    audit_logger.log(
        action="vulnerability.false_positive_mark",
        user=user,
        resource_type="vulnerability",
        resource_id=str(vuln.id),
        details={
            "reason": body.reason,
            "project_id": vuln.project_id,
            "previous_status": previous_status,
        },
    )

    return _vuln_to_dict(vuln)


@router.delete("/{vuln_id}/false-positive")
async def unmark_false_positive(
    vuln_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Remove false positive marking from a vulnerability.

    Restores the status to what it was before FP marking (status_before_fp),
    or falls back to 'open' if no saved status.
    """
    vuln = db.query(ProjectVulnerability).filter_by(id=vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    require_module_write_access(db, user, "projects")
    require_project_role(db, user, vuln.project_id, min_role="editor")

    if not vuln.is_fp:
        raise HTTPException(status_code=409, detail="Not marked as false positive")

    restored_status = vuln.status_before_fp or "open"
    vuln.is_fp = False
    vuln.status = restored_status
    vuln.status_before_fp = None
    vuln.fp_marked_by = None
    vuln.fp_marked_at = None
    vuln.fp_reason = None
    # Clear suppression fields since FP auto-set them
    vuln.suppressed_by = None
    vuln.suppressed_at = None
    vuln.suppressed_reason = None

    # PR-J: sync PV state to all findings before commit
    _sync_pv_to_findings(db, vuln, branch=vuln.branch)

    db.commit()

    audit_logger.log(
        action="vulnerability.false_positive_unmark",
        user=user,
        resource_type="vulnerability",
        resource_id=str(vuln.id),
        details={
            "restored_status": restored_status,
            "project_id": vuln.project_id,
        },
    )

    return _vuln_to_dict(vuln)


def _record_status_transition(db, vuln, user, previous):
    if previous == vuln.status:
        return
    db.add(AuditLog(
        user_id=user.id, username=user.username, action="vulnerability.status",
        resource_type="project_vulnerability", resource_id=str(vuln.id), trace_id=get_trace_id(),
        details=json.dumps({"previous":previous,"status":vuln.status,
                            "reason":redact_package_secret_text(vuln.suppressed_reason) if vuln.suppressed_reason else None}),
    ))


@router.patch("/{vuln_id}/status")
async def update_vulnerability_status(
    vuln_id: int,
    body: StatusUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Suppress, accept risk, or reopen a vulnerability."""
    vuln = db.query(ProjectVulnerability).filter_by(id=vuln_id).with_for_update().first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    require_module_write_access(db, user, "projects")
    require_project_role(db, user, vuln.project_id, min_role="editor")

    allowed = {"open", "suppressed", "accepted_risk"}
    if body.status not in allowed:
        raise HTTPException(status_code=400, detail=f"Status must be one of: {allowed}")

    # C3 defense: is_fp PVs cannot change status except to suppressed (FP unmark goes through DELETE endpoint)
    if vuln.is_fp and body.status != "suppressed":
        raise HTTPException(
            status_code=409,
            detail="Vulnerability is marked as false positive. Unmark FP first.",
        )

    previous = vuln.status
    vuln.status = body.status
    if body.status in ("suppressed", "accepted_risk"):
        vuln.suppressed_by = user.id
        vuln.suppressed_at = datetime.utcnow()
        vuln.suppressed_reason = body.reason
    else:
        # Reopening
        vuln.suppressed_by = None
        vuln.suppressed_at = None
        vuln.suppressed_reason = None
        vuln.fixed_by_scan_id = None
        vuln.fixed_at = None

    # PR-J: sync PV state to all findings before commit
    _sync_pv_to_findings(db, vuln, branch=vuln.branch)

    _record_status_transition(db, vuln, user, previous)
    db.commit()
    return _vuln_to_dict(vuln)


@router.post("/batch-status")
async def batch_update_status(
    body: BatchStatusUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Batch whitelist / accept risk / reopen vulnerabilities."""
    allowed = {"open", "suppressed", "accepted_risk"}
    if body.status not in allowed:
        raise HTTPException(status_code=400, detail=f"Status must be one of: {allowed}")

    require_module_write_access(db, user, "projects")
    if not body.vuln_ids:
        raise HTTPException(status_code=400, detail="Select at least one vulnerability")
    accessible = get_user_project_ids(db, user)
    vulns = (
        db.query(ProjectVulnerability)
        .filter(ProjectVulnerability.id.in_(body.vuln_ids))
        .order_by(ProjectVulnerability.id)
        .with_for_update()
        .all()
    )

    if len({v.id for v in vulns}) != len(set(body.vuln_ids)):
        raise HTTPException(status_code=404, detail="Selected vulnerabilities no longer exist; refresh the list")
    # Check every project before mutating any row; mixed batches are atomic.
    for project_id in sorted({vuln.project_id for vuln in vulns}):
        require_module_write_access(db, user, "projects")
        require_project_role(db, user, project_id, min_role="editor")

    updated = 0
    skipped: list[int] = []
    for vuln in vulns:
        if vuln.project_id not in accessible:
            continue
        # M4 defense: skip is_fp PVs (batch cannot bypass FP protection)
        if vuln.is_fp and body.status != "suppressed":
            skipped.append(vuln.id)
            continue
        previous = vuln.status
        vuln.status = body.status
        if body.status in ("suppressed", "accepted_risk"):
            vuln.suppressed_by = user.id
            vuln.suppressed_at = datetime.utcnow()
            vuln.suppressed_reason = body.reason
        else:
            vuln.suppressed_by = None
            vuln.suppressed_at = None
            vuln.suppressed_reason = None
            vuln.fixed_by_scan_id = None
            vuln.fixed_at = None
        _record_status_transition(db, vuln, user, previous)
        updated += 1

    # PR-J: sync PV state to all findings before commit (deduplicate by fingerprint)
    synced_fps = set()
    for vuln in vulns:
        if vuln.project_id in accessible and vuln.fingerprint and vuln.fingerprint not in synced_fps:
            _sync_pv_to_findings(db, vuln, branch=vuln.branch)
            synced_fps.add(vuln.fingerprint)

    db.commit()
    return {"updated": updated, "skipped": skipped}


@router.patch("/{vuln_id}/adjust-severity")
async def adjust_severity(
    vuln_id: int,
    body: SeverityAdjustment,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Downgrade (or restore) a vulnerability's effective severity.

    Unlike suppression, the vuln stays open and counts toward gate checks
    at the adjusted severity level.
    """
    valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
    severity = body.adjusted_severity.upper()
    if severity not in valid:
        raise HTTPException(status_code=400, detail=f"severity must be one of: {valid}")

    vuln = db.query(ProjectVulnerability).filter_by(id=vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    require_module_write_access(db, user, "projects")
    require_project_role(db, user, vuln.project_id, min_role="editor")

    # If adjusted_severity matches original, treat as "restore" (clear adjustment)
    if severity == (vuln.severity or "").upper():
        vuln.adjusted_severity = None
        vuln.adjust_reason = None
        vuln.adjusted_by = None
        vuln.adjusted_at = None
    else:
        vuln.adjusted_severity = severity
        vuln.adjust_reason = body.reason
        vuln.adjusted_by = user.id
        vuln.adjusted_at = datetime.utcnow()

    db.commit()
    return _vuln_to_dict(vuln)


@router.post("/batch-adjust-severity")
async def batch_adjust_severity(
    body: BatchSeverityAdjustment,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Batch adjust severity for multiple vulnerabilities."""
    valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
    severity = body.adjusted_severity.upper()
    if severity not in valid:
        raise HTTPException(status_code=400, detail=f"severity must be one of: {valid}")

    require_module_write_access(db, user, "projects")
    if not body.vuln_ids:
        raise HTTPException(status_code=400, detail="Select at least one vulnerability")
    accessible = get_user_project_ids(db, user)
    vulns = (
        db.query(ProjectVulnerability)
        .filter(ProjectVulnerability.id.in_(body.vuln_ids))
        .all()
    )

    if len({v.id for v in vulns}) != len(set(body.vuln_ids)):
        raise HTTPException(status_code=404, detail="Selected vulnerabilities no longer exist; refresh the list")
    # Check every project before mutating any row; mixed batches are atomic.
    for project_id in sorted({vuln.project_id for vuln in vulns}):
        require_module_write_access(db, user, "projects")
        require_project_role(db, user, project_id, min_role="editor")

    updated = 0
    for vuln in vulns:
        if vuln.project_id not in accessible:
            continue
        if severity == (vuln.severity or "").upper():
            vuln.adjusted_severity = None
            vuln.adjust_reason = None
            vuln.adjusted_by = None
            vuln.adjusted_at = None
        else:
            vuln.adjusted_severity = severity
            vuln.adjust_reason = body.reason
            vuln.adjusted_by = user.id
            vuln.adjusted_at = datetime.utcnow()
        updated += 1

    db.commit()
    return {"updated": updated}


@router.post("/retest")
async def trigger_retest(
    body: RetestRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Trigger a retest scan for selected vulnerabilities."""
    from backend.db.models import Project, ScanTask
    from backend.core.task_dispatcher import dispatch_scan

    require_module_write_access(db, user, "projects")
    require_module_write_access(db, user, "scans")
    require_project_role(db, user, body.project_id, min_role="editor")
    if body.vuln_ids != "all_open":
        if not isinstance(body.vuln_ids, list) or not body.vuln_ids:
            raise HTTPException(status_code=400, detail="Select at least one vulnerability or use all_open")
        selected = db.query(ProjectVulnerability).filter(ProjectVulnerability.id.in_(body.vuln_ids)).all()
        if len({v.id for v in selected}) != len(set(body.vuln_ids)):
            raise HTTPException(status_code=404, detail="Selected vulnerabilities no longer exist; refresh the list")
        if any(v.project_id != body.project_id or v.branch != body.branch for v in selected):
            raise HTTPException(status_code=400, detail="Selected vulnerabilities must belong to this project and branch")

    accessible = get_user_project_ids(db, user)
    if body.project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")

    project = db.query(Project).filter_by(id=body.project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    # Resolve vuln_ids. Retest is SAST-driven DAST verification, so SCA
    # dependency rows are intentionally excluded even if the UI selected them.
    import json
    resolved_ids = resolve_sast_verification_pv_ids(
        db,
        project_id=body.project_id,
        branch=body.branch,
        vuln_ids=body.vuln_ids,
    )
    if not resolved_ids:
        detail = (
            f"No DAST-eligible SAST vulnerabilities on branch '{body.branch}'"
            if body.vuln_ids == "all_open"
            else "No DAST-eligible SAST vulnerabilities selected"
        )
        raise HTTPException(status_code=400, detail=detail)

    try:
        preflight_quota(
            db,
            {"sast_verify": 1},
            context={
                "entry_point": "vulnerability_retest",
                "project_id": body.project_id,
            },
        )
    except LicenseBlocked as exc:
        raise as_http_exception(exc)

    task = ScanTask(
        project_id=body.project_id,
        status="pending",
        trigger_type="api",
        scan_type="sast",
        scan_mode="retest",
        branch=body.branch,
        retest_vuln_ids=json.dumps(resolved_ids),
        triggered_by=user.username,
    )
    try:
        db.add(task)
        db.flush()
        consume_quota(
            db,
            {"sast_verify": 1},
            reason="scan_create",
            task_type="scan",
            task_ids={"sast_verify": [task.id]},
            project_id=body.project_id,
            request_id=f"vulnerability_retest:{task.id}",
            created_by=user.id if user else None,
            metadata={
                "entry_point": "vulnerability_retest",
                "scan_mode": "retest",
            },
        )
        db.commit()
        db.refresh(task)
    except LicenseBlocked as exc:
        db.rollback()
        raise as_http_exception(exc)
    except Exception:
        db.rollback()
        raise

    scan_request_dict = {
        "project_name": project.name,
        "scan_type": "sast",
        "scan_mode": "retest",
        "branch": body.branch,
        "vuln_ids": resolved_ids,
    }

    dispatch_scan(
        task_id=task.id,
        project_name=project.name,
        scan_request_dict=scan_request_dict,
        background_tasks=background_tasks,
    )

    return {
        "task_id": task.id,
        "status": "queued",
        "message": f"Retest scan queued for {len(resolved_ids)} vulnerabilities",
    }


class MergeRequest(BaseModel):
    branch: str
    keep_id: int
    merge_ids: list[int]


_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "INFORMATIONAL": 0}


def _highest_severity(rows: list[ProjectVulnerability]) -> str | None:
    sevs = [r.severity for r in rows if r.severity]
    if not sevs:
        return None
    return max(sevs, key=lambda s: _SEVERITY_RANK.get((s or "").upper(), -1))


@project_vuln_router.post("/{project_id}/vulnerabilities/merge")
async def merge_vulnerabilities(
    project_id: int,
    body: MergeRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Manually merge duplicate ProjectVulnerability rows.

    Use case: AI scans sometimes report the same underlying vuln with slightly
    different titles/descriptions, and the algorithmic fingerprint cannot
    catch every variation. This endpoint lets an editor merge confirmed
    duplicates into a single row, transferring history and FK references.

    Body:
      - branch: branch the vulns belong to (must match all rows)
      - keep_id: the ProjectVulnerability.id to keep
      - merge_ids: list of ProjectVulnerability.id to merge into keep_id

    Behavior (single transaction):
      1. Validate keep_id + merge_ids belong to project_id + branch
      2. Refuse if any row is suppressed (avoid silently merging away an
         intentionally-hidden item)
      3. Re-point vuln_test_findings.linked_vuln_id → keep_id
      4. Merge fields onto keep_id (min first_seen, max last_seen, highest
         severity, status='open' if any open else most-recent status)
      5. Append "Merged from [ids]" note to keep.adjust_reason for audit
      6. Delete the merge_ids rows
      7. Write audit_log action='vulnerability.merge'

    The keeper's title / description / file_path / cwe_id are preserved
    as-is — the user has already chosen which row's wording to keep.
    """
    require_module_write_access(db, user, "projects")
    require_project_role(db, user, project_id, min_role="editor")

    if body.keep_id in body.merge_ids:
        raise HTTPException(status_code=400, detail="keep_id cannot appear in merge_ids")
    if not body.merge_ids:
        raise HTTPException(status_code=400, detail="merge_ids must contain at least one id")

    all_ids = [body.keep_id] + body.merge_ids
    rows = (
        db.query(ProjectVulnerability)
        .filter(ProjectVulnerability.id.in_(all_ids))
        .all()
    )
    if len(rows) != len(all_ids):
        found = {r.id for r in rows}
        missing = [i for i in all_ids if i not in found]
        raise HTTPException(status_code=404, detail=f"Vulnerability not found: {missing}")

    # Validate same project + same branch + non-suppressed.
    for r in rows:
        if r.project_id != project_id:
            raise HTTPException(
                status_code=400,
                detail=f"Vulnerability {r.id} belongs to project {r.project_id}, not {project_id}",
            )
        if r.branch != body.branch:
            raise HTTPException(
                status_code=400,
                detail=f"Vulnerability {r.id} branch={r.branch} does not match {body.branch}",
            )
        if r.status == "suppressed" or r.is_fp:
            raise HTTPException(
                status_code=409,
                detail=f"Vulnerability {r.id} is suppressed; un-suppress before merging",
            )
        # SCA rows have a different fingerprint scheme; cross-source merge is dangerous.
        if is_sca_vulnerability(r):
            raise HTTPException(
                status_code=400,
                detail=f"Vulnerability {r.id} is SCA-sourced; cannot merge SCA rows",
            )

    keeper = next(r for r in rows if r.id == body.keep_id)
    losers = [r for r in rows if r.id != body.keep_id]
    loser_ids = [r.id for r in losers]
    merged_ids = set(loser_ids)
    fingerprints = {r.fingerprint for r in rows}
    for row in rows:
        fingerprints.update(_merged_fingerprints(db, row.id))
        if row.id != keeper.id:
            merged_ids.update(_collect_merged_from_ids(db, row.id))

    try:
        # Re-point all FK refs from losers to keeper.
        db.query(VulnTestFinding).filter(
            VulnTestFinding.linked_vuln_id.in_(loser_ids)
        ).update({"linked_vuln_id": keeper.id}, synchronize_session=False)
        db.query(AttackChainStep).filter(AttackChainStep.vuln_id.in_(loser_ids)).update({"vuln_id": keeper.id}, synchronize_session=False)
        db.query(SkillPatchProposal).filter(SkillPatchProposal.project_vulnerability_id.in_(loser_ids)).update({"project_vulnerability_id": keeper.id}, synchronize_session=False)

        # Merge fields.
        first_seens = [r.first_seen_at for r in rows if r.first_seen_at]
        last_seens = [r.last_seen_at for r in rows if r.last_seen_at]
        if first_seens:
            keeper.first_seen_at = min(first_seens)
            # Pick the row that owns the min for the FK reference
            earliest = min(
                (r for r in rows if r.first_seen_at),
                key=lambda r: r.first_seen_at,
            )
            keeper.first_seen_scan_id = earliest.first_seen_scan_id
        if last_seens:
            keeper.last_seen_at = max(last_seens)
            latest = max(
                (r for r in rows if r.last_seen_at),
                key=lambda r: r.last_seen_at,
            )
            keeper.last_seen_scan_id = latest.last_seen_scan_id
        sev = _highest_severity(rows)
        if sev:
            keeper.severity = sev

        # status: open wins, otherwise take most-recent status
        statuses = {r.status for r in rows}
        if "open" in statuses:
            keeper.status = "open"
            keeper.fixed_at = None
            keeper.fixed_by_scan_id = None
        else:
            most_recent = max(rows, key=lambda r: r.last_seen_at or datetime.min)
            keeper.status = most_recent.status
            keeper.fixed_at = most_recent.fixed_at
            keeper.fixed_by_scan_id = most_recent.fixed_by_scan_id

        # Audit trail in adjust_reason.
        merge_note = (
            f"[Merged from {loser_ids} by {user.username} on {datetime.utcnow().isoformat()}]"
        )
        keeper.adjust_reason = (
            f"{keeper.adjust_reason}\n{merge_note}" if keeper.adjust_reason else merge_note
        )
        keeper.updated_at = datetime.utcnow()

        # Delete losers.
        db.query(ProjectVulnerability).filter(
            ProjectVulnerability.id.in_(loser_ids)
        ).delete(synchronize_session=False)

        # Alias history and the merge commit together; original findings remain intact.
        from backend.core.trace_context import get_trace_id
        db.add(AuditLog(timestamp=datetime.utcnow(), user_id=user.id, username=user.username,
                        action="vulnerability.merge", resource_type="vulnerability", resource_id=str(keeper.id),
                        details=json.dumps({"branch": body.branch, "merged_ids": sorted(merged_ids), "project_id": project_id, "merged_fingerprints": sorted(fingerprints)}),
                        success=True, trace_id=get_trace_id()))

        db.commit()
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        logger.exception(f"merge_vulnerabilities failed: {e}")
        raise HTTPException(status_code=500, detail=f"Merge failed: {e}")

    db.refresh(keeper)
    response = _vuln_to_dict(keeper)
    response["merged_from_ids"] = _collect_merged_from_ids(db, keeper.id)
    return response


def _vuln_to_dict(v: ProjectVulnerability) -> dict:
    now = datetime.utcnow()
    age_days = (now - v.first_seen_at).days if v.first_seen_at else 0
    latest_finding = getattr(v, "latest_finding", None)
    description = latest_finding.description if latest_finding else None
    recommendation = latest_finding.recommendation if latest_finding else None
    return {
        "id": v.id,
        "project_id": v.project_id,
        "branch": v.branch,
        "fingerprint": v.fingerprint,
        "status": v.status,
        "severity": v.severity,
        "title": v.title,
        "description": redact_package_secret_text(description) if description else None,
        "recommendation": (
            redact_package_secret_text(recommendation) if recommendation else None
        ),
        "file_path": v.file_path,
        "cwe_id": v.cwe_id,
        "cve_id": v.cve_id,
        "package_name": v.package_name,
        "package_version": v.package_version,
        "source": v.source,
        "source_class": getattr(v, "source_class", None),
        "skill_used": getattr(v, "skill_used", None),
        "age_days": age_days,
        "first_seen_at": v.first_seen_at.isoformat() if v.first_seen_at else None,
        "last_seen_at": v.last_seen_at.isoformat() if v.last_seen_at else None,
        "fixed_at": v.fixed_at.isoformat() if v.fixed_at else None,
        "first_seen_scan_id": v.first_seen_scan_id,
        "last_seen_scan_id": v.last_seen_scan_id,
        "fixed_by_scan_id": v.fixed_by_scan_id,
        "suppressed_reason": v.suppressed_reason,
        "adjusted_severity": getattr(v, "adjusted_severity", None),
        "adjust_reason": getattr(v, "adjust_reason", None),
        "adjusted_by": getattr(v, "adjusted_by", None),
        "adjusted_at": v.adjusted_at.isoformat() if getattr(v, "adjusted_at", None) else None,
        "effective_severity": _effective_severity_value(v),
        "retest_eligible": is_sast_verification_candidate(v),
        "merge_eligible": v.status != "suppressed" and not v.is_fp and not is_sca_vulnerability(v),
        "dast_verified_at": v.dast_verified_at.isoformat() if getattr(v, 'dast_verified_at', None) else None,
        "dast_verified_by_test_id": getattr(v, 'dast_verified_by_test_id', None),
        # PR-D1: tested-state tristate (Bug #4)
        "dast_tested_at": v.dast_tested_at.isoformat() if v.dast_tested_at else None,
        "dast_tested_by_test_id": v.dast_tested_by_test_id,
        "dast_verdict": v.dast_verdict,
        # PR-I: false positive marking (Bug #6)
        "is_fp": v.is_fp or False,
        "fp_source": getattr(v, "fp_source", None),
        "fp_reason": getattr(v, "fp_reason", None),
        "status_before_fp": getattr(v, "status_before_fp", None) if (getattr(v, "is_fp", None)) else None,
    }
