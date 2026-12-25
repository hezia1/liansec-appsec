"""Finding lifecycle API — suppress, accept risk, reopen, search, FP marking, PV sync."""

import logging
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, get_user_project_ids, require_project_role
from backend.core.audit import audit_logger
from backend.core.module_permissions import require_module_write_access
from backend.core.database import get_db
from backend.db.models import ProjectVulnerability, ScanFinding, ScanTask, User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/findings", tags=["findings"])


class FindingStatusUpdate(BaseModel):
    status: str  # open | suppressed | accepted_risk
    reason: str | None = None


class FindingFalsePositiveRequest(BaseModel):
    reason: str | None = None


# ── Change 1: shared sync function ──────────────────────────


def _sync_pv_to_findings(
    db: Session,
    pv: ProjectVulnerability,
    branch: str | None = None,
):
    """Batch-sync PV state to all ScanFindings with the same fingerprint.

    Finds findings by joining ScanFinding → ScanTask where
    ScanTask.project_id == pv.project_id and ScanFinding.fingerprint == pv.fingerprint.
    If branch is not None, also filters by ScanTask.branch.

    Syncs: status, suppressed_by/at/reason, is_fp, fp_source.
    For reopen (status='open'): clears suppressed_by/at/reason.
    Uses ORM query (no raw SQL) for SQLite compatibility.
    Calls db.flush() but NOT db.commit() — caller controls transaction boundary.
    """
    query = (
        db.query(ScanFinding)
        .join(ScanTask, ScanFinding.scan_task_id == ScanTask.id)
        .filter(
            ScanTask.project_id == pv.project_id,
            ScanFinding.fingerprint == pv.fingerprint,
        )
    )
    if branch is not None:
        query = query.filter(ScanTask.branch == branch)

    findings = query.all()
    for f in findings:
        f.status = pv.status
        f.is_fp = pv.is_fp or False
        f.fp_source = getattr(pv, "fp_source", None)
        if pv.status in ("suppressed", "accepted_risk"):
            f.suppressed_by = pv.suppressed_by
            f.suppressed_at = pv.suppressed_at
            f.suppressed_reason = pv.suppressed_reason
        else:
            # Reopen — clear suppression fields
            f.suppressed_by = None
            f.suppressed_at = None
            f.suppressed_reason = None

    db.flush()


# ── Change 2: finding status → PV sync ─────────────────────


@router.patch("/{finding_id}/status")
async def update_finding_status(
    finding_id: int,
    req: FindingStatusUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Update finding status (suppress / accept risk / reopen).

    Delegates to PV (single source of truth), then syncs all same-fp findings.
    If PV does not exist yet, auto-creates it (M2).
    """
    finding = db.query(ScanFinding).filter_by(id=finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    task = db.query(ScanTask).filter_by(id=finding.scan_task_id).first()
    if task:
        require_module_write_access(db, user, "scans")
        require_project_role(db, user, task.project_id, min_role="editor")

    allowed = ("open", "suppressed", "accepted_risk")
    if req.status not in allowed:
        raise HTTPException(status_code=400, detail=f"Status must be one of: {allowed}")

    # Ensure fingerprint is set
    fp = finding.fingerprint or _finding_fingerprint(finding)
    finding.fingerprint = fp

    project_id = task.project_id if task else None
    branch = task.branch if task else None

    if not project_id or not fp:
        # Cannot sync without project_id/fingerprint — just update finding directly
        finding.status = req.status
        if req.status in ("suppressed", "accepted_risk"):
            finding.suppressed_by = user.id
            finding.suppressed_at = datetime.utcnow()
            finding.suppressed_reason = req.reason
        else:
            finding.suppressed_by = None
            finding.suppressed_at = None
            finding.suppressed_reason = None
        db.commit()
        return {"id": finding.id, "status": finding.status}

    # Find PV by fingerprint + project_id + branch
    pv_query = db.query(ProjectVulnerability).filter_by(
        project_id=project_id, fingerprint=fp,
    )
    pv = pv_query.first()

    if pv:
        # C3: fixed PV cannot be suppressed/accepted
        if pv.status == "fixed":
            raise HTTPException(
                status_code=400,
                detail="Cannot change status of a fixed vulnerability via findings",
            )
        # Update PV (source of truth)
        pv.status = req.status
        if req.status in ("suppressed", "accepted_risk"):
            pv.suppressed_by = user.id
            pv.suppressed_at = datetime.utcnow()
            pv.suppressed_reason = req.reason
        else:
            pv.suppressed_by = None
            pv.suppressed_at = None
            pv.suppressed_reason = None
            pv.fixed_by_scan_id = None
            pv.fixed_at = None
        # Sync all same-fp findings
        _sync_pv_to_findings(db, pv, branch=branch)
    else:
        # M2: PV doesn't exist — auto-create with SAVEPOINT (C6)
        from backend.services.vuln_reconciler import compute_source_class
        source_class = compute_source_class(finding.source)
        savepoint = db.begin_nested()
        try:
            pv = ProjectVulnerability(
                project_id=project_id,
                branch=branch or "main",
                fingerprint=fp,
                status=req.status,
                severity=(finding.severity or "MEDIUM").upper(),
                title=finding.title,
                file_path=finding.file_path,
                cwe_id=finding.cwe_id,
                cve_id=finding.cve_id,
                package_name=finding.package_name,
                source=finding.source,
                source_class=source_class,
                skill_used=task.skill_used if task else None,
                pr_id=task.pr_id if task else None,
                first_seen_at=datetime.utcnow(),
                last_seen_at=datetime.utcnow(),
                latest_finding_id=finding.id,
                suppressed_by=user.id if req.status in ("suppressed", "accepted_risk") else None,
                suppressed_at=datetime.utcnow() if req.status in ("suppressed", "accepted_risk") else None,
                suppressed_reason=req.reason,
            )
            db.add(pv)
            db.flush()
            savepoint.commit()
        except IntegrityError:
            savepoint.rollback()
            # Concurrent creation — re-query
            pv = db.query(ProjectVulnerability).filter_by(
                project_id=project_id, fingerprint=fp,
            ).first()
            if pv:
                pv.status = req.status
                if req.status in ("suppressed", "accepted_risk"):
                    pv.suppressed_by = user.id
                    pv.suppressed_at = datetime.utcnow()
                    pv.suppressed_reason = req.reason
                else:
                    pv.suppressed_by = None
                    pv.suppressed_at = None
                    pv.suppressed_reason = None
        # Sync all same-fp findings
        _sync_pv_to_findings(db, pv, branch=branch)

    db.commit()

    action_map = {
        "suppressed": "finding.suppress",
        "accepted_risk": "finding.accept_risk",
        "open": "finding.reopen",
    }
    audit_logger.log(
        action=action_map.get(req.status, "finding.status_change"),
        user=user,
        resource_type="finding",
        resource_id=str(finding_id),
        details={"new_status": req.status, "reason": req.reason, "severity": finding.severity},
    )

    return {"id": finding.id, "status": finding.status}


# ── Change 3: ScanFinding FP endpoints ──────────────────────


@router.post("/{finding_id}/false-positive")
async def mark_finding_false_positive(
    finding_id: int,
    body: FindingFalsePositiveRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Mark a finding as false positive. Delegates to PV then syncs all findings."""
    finding = db.query(ScanFinding).filter_by(id=finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    task = db.query(ScanTask).filter_by(id=finding.scan_task_id).first()
    if task:
        require_module_write_access(db, user, "scans")
        require_project_role(db, user, task.project_id, min_role="editor")

    if finding.is_fp:
        raise HTTPException(status_code=409, detail="Already marked as false positive")

    fp = finding.fingerprint or _finding_fingerprint(finding)
    finding.fingerprint = fp

    project_id = task.project_id if task else None
    branch = task.branch if task else None

    if not project_id or not fp:
        finding.is_fp = True
        finding.fp_source = "user"
        finding.status = "suppressed"
        db.commit()
        return {"id": finding.id, "is_fp": True}

    # Find PV
    pv = db.query(ProjectVulnerability).filter_by(
        project_id=project_id, fingerprint=fp,
    ).first()

    if pv:
        # S7: fixed PV cannot be FP-marked
        if pv.status == "fixed":
            raise HTTPException(
                status_code=400,
                detail="Cannot mark a fixed vulnerability as false positive",
            )
        if pv.is_fp:
            raise HTTPException(status_code=409, detail="PV already marked as false positive")
        # Update PV
        pv.status_before_fp = pv.status
        pv.is_fp = True
        pv.fp_source = "user"
        pv.fp_marked_by = user.id
        pv.fp_marked_at = datetime.utcnow()
        pv.fp_reason = body.reason
        pv.status = "suppressed"
        pv.suppressed_by = user.id
        pv.suppressed_at = datetime.utcnow()
        pv.suppressed_reason = body.reason
    else:
        # Auto-create PV with FP status
        from backend.services.vuln_reconciler import compute_source_class
        source_class = compute_source_class(finding.source)
        savepoint = db.begin_nested()
        try:
            pv = ProjectVulnerability(
                project_id=project_id,
                branch=branch or "main",
                fingerprint=fp,
                status="suppressed",
                severity=(finding.severity or "MEDIUM").upper(),
                title=finding.title,
                file_path=finding.file_path,
                cwe_id=finding.cwe_id,
                cve_id=finding.cve_id,
                package_name=finding.package_name,
                source=finding.source,
                source_class=source_class,
                skill_used=task.skill_used if task else None,
                pr_id=task.pr_id if task else None,
                is_fp=True,
                fp_source="user",
                fp_marked_by=user.id,
                fp_marked_at=datetime.utcnow(),
                fp_reason=body.reason,
                status_before_fp="open",
                suppressed_by=user.id,
                suppressed_at=datetime.utcnow(),
                suppressed_reason=body.reason,
                first_seen_at=datetime.utcnow(),
                last_seen_at=datetime.utcnow(),
                latest_finding_id=finding.id,
            )
            db.add(pv)
            db.flush()
            savepoint.commit()
        except IntegrityError:
            savepoint.rollback()
            pv = db.query(ProjectVulnerability).filter_by(
                project_id=project_id, fingerprint=fp,
            ).first()
            if pv and not pv.is_fp:
                pv.status_before_fp = pv.status
                pv.is_fp = True
                pv.fp_source = "user"
                pv.fp_marked_by = user.id
                pv.fp_marked_at = datetime.utcnow()
                pv.fp_reason = body.reason
                pv.status = "suppressed"

    # Update this finding
    finding.is_fp = True
    finding.fp_source = "user"
    finding.status = "suppressed"

    # Sync all same-fp findings
    _sync_pv_to_findings(db, pv, branch=branch)
    db.commit()

    audit_logger.log(
        action="finding.false_positive_mark",
        user=user,
        resource_type="finding",
        resource_id=str(finding_id),
        details={"reason": body.reason, "severity": finding.severity},
    )

    return {"id": finding.id, "is_fp": True}


@router.delete("/{finding_id}/false-positive")
async def unmark_finding_false_positive(
    finding_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Remove false positive marking from a finding. Restores PV status."""
    finding = db.query(ScanFinding).filter_by(id=finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    task = db.query(ScanTask).filter_by(id=finding.scan_task_id).first()
    if task:
        require_module_write_access(db, user, "scans")
        require_project_role(db, user, task.project_id, min_role="editor")

    if not finding.is_fp:
        raise HTTPException(status_code=409, detail="Not marked as false positive")

    fp = finding.fingerprint or _finding_fingerprint(finding)
    finding.fingerprint = fp

    project_id = task.project_id if task else None
    branch = task.branch if task else None

    if project_id and fp:
        pv = db.query(ProjectVulnerability).filter_by(
            project_id=project_id, fingerprint=fp,
        ).first()
        if pv and pv.is_fp:
            restored_status = pv.status_before_fp or "open"
            pv.is_fp = False
            pv.fp_source = None
            pv.status = restored_status
            pv.status_before_fp = None
            pv.fp_marked_by = None
            pv.fp_marked_at = None
            pv.fp_reason = None
            pv.suppressed_by = None
            pv.suppressed_at = None
            pv.suppressed_reason = None
            _sync_pv_to_findings(db, pv, branch=branch)

    # Update this finding regardless
    finding.is_fp = False
    finding.fp_source = None
    if project_id and fp:
        pv = db.query(ProjectVulnerability).filter_by(
            project_id=project_id, fingerprint=fp,
        ).first()
        finding.status = pv.status if pv else "open"
    else:
        finding.status = "open"
    finding.suppressed_by = None
    finding.suppressed_at = None
    finding.suppressed_reason = None

    db.commit()

    audit_logger.log(
        action="finding.false_positive_unmark",
        user=user,
        resource_type="finding",
        resource_id=str(finding_id),
        details={"restored_status": finding.status},
    )

    return {"id": finding.id, "is_fp": False, "status": finding.status}


# ── Change 6: ScanFinding search with is_fp filter ──────────


@router.get("")
async def search_findings(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    project_id: int | None = None,
    severity: str | None = None,
    status: str | None = None,
    source: str | None = None,
    is_fp: bool | None = Query(None),
    fp_source: str | None = None,
    include_fp: bool = Query(False),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    """Global finding search with filters.

    is_fp filtering:
    - is_fp=true  → only show FP findings
    - include_fp=true → show all (no filter)
    - default → exclude is_fp=True findings
    """
    accessible = get_user_project_ids(db, user)

    query = (
        db.query(ScanFinding)
        .join(ScanTask, ScanFinding.scan_task_id == ScanTask.id)
        .filter(ScanTask.project_id.in_(accessible))
    )

    if project_id:
        if project_id not in accessible:
            raise HTTPException(status_code=403, detail="No access to this project")
        query = query.filter(ScanTask.project_id == project_id)
    from sqlalchemy import case, func
    F, T = ScanFinding, ScanTask
    ranked = query.with_entities(F.id.label("owner"),func.row_number().over(
        partition_by=(T.project_id, T.branch, T.skill_used,T.pr_id,F.source,F.fingerprint,
                      case((F.fingerprint.is_(None) | (F.fingerprint==""),F.id),else_=0)),
        order_by=(T.id.desc(),F.id.desc())).label("position")).subquery()
    query = query.filter(F.id.in_(db.query(ranked.c.owner).filter(ranked.c.position==1)))
    if severity:
        query = query.filter(ScanFinding.severity == severity.upper())
    if status:
        query = query.filter(ScanFinding.status == status)
    if source:
        query = query.filter(ScanFinding.source == source)

    # is_fp filtering
    if is_fp is True:
        query = query.filter(ScanFinding.is_fp == True)  # noqa: E712
    elif not include_fp:
        query = query.filter(ScanFinding.is_fp != True)  # noqa: E712

    if fp_source:
        query = query.filter(ScanFinding.fp_source == fp_source)

    total = query.count()
    findings = query.order_by(ScanFinding.id.desc()).offset((page - 1) * page_size).limit(page_size).all()
    from backend.services.risk_rollup import explanation
    from backend.services.result_quality import review_map
    from backend.services.result_scope import verdict,json_object
    from sqlalchemy.orm import selectinload
    tasks = db.query(T).options(selectinload(T.findings)).filter(T.id.in_(
        {f.scan_task_id for f in findings if f.source=="ai"}))
    extra = {}
    for task in tasks:
        reviews = json_object(json_object(task.summary).get("audit_completion")).get("finding_reviews")
        attribution = review_map(task.findings,reviews)
        for finding in task.findings:
            if finding.id in attribution:
                label = verdict(finding,attribution)
                extra[finding.id] = {"result_scope":label}
                if label in ("待复核","未完成检查"):
                    extra[finding.id]["review_note"] = explanation(*attribution[finding.id])

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [dict(_finding_to_dict(f),**extra.get(f.id,{})) for f in findings],
    }


# Single source of truth for fingerprint algorithm — see vuln_reconciler.py.
from backend.services.vuln_reconciler import (  # noqa: E402,F401
    compute_fingerprint,
    compute_sca_fingerprint,
)


def _finding_fingerprint(f: ScanFinding) -> str:
    """Source-aware fingerprint for a ScanFinding row (PR-AB C1)."""
    if (f.source or "").lower() == "grype":
        _id_for_fp = f.cve_id or f.advisory_id or ""
        _pkg_for_fp = f.package_name or ""
        _ver_for_fp = f.package_version or ""
        return compute_sca_fingerprint(_id_for_fp, _pkg_for_fp, _ver_for_fp)
    return compute_fingerprint(f.file_path, f.cwe_id, f.line_number, f.title)


# ── Change 5: rewrite carry_forward_suppressions ────────────


def carry_forward_suppressions(db: Session, scan_task_id: int, project_id: int):
    """Carry forward PV state and previous finding state to current scan findings.

    Dual-source merge (M3):
      1. Look up PV by fingerprint + project_id → inherit PV status/is_fp/fp_source
      2. PV not found → fallback to previous scan same-fp finding status
      3. Neither → keep open

    Called BEFORE reconciler in the scan pipeline (M6).
    """
    current_findings = db.query(ScanFinding).filter_by(scan_task_id=scan_task_id).all()
    if not current_findings:
        return

    # Get the current scan task for branch info
    current_task = db.query(ScanTask).filter_by(id=scan_task_id).first()
    branch = current_task.branch if current_task else None

    # --- Source 1: PV state ---
    # Build a map of fingerprint → PV for all PVs in this project
    pv_map = {}
    pvs = db.query(ProjectVulnerability).filter_by(project_id=project_id, branch=branch or "unknown").all()
    for pv in pvs:
        if pv.fingerprint:
            pv_map[pv.fingerprint] = pv

    # --- Source 2: previous scan finding state ---
    prev_scan = (
        db.query(ScanTask)
        .filter(
            ScanTask.project_id == project_id,
            ScanTask.id != scan_task_id,
            ScanTask.branch == branch,
            ScanTask.status == "completed",
        )
        .order_by(ScanTask.id.desc())
        .first()
    )
    prev_finding_map = {}
    if prev_scan:
        prev_findings = db.query(ScanFinding).filter_by(scan_task_id=prev_scan.id).all()
        for f in prev_findings:
            fp = f.fingerprint or _finding_fingerprint(f)
            prev_finding_map[fp] = f

    carried = 0
    for f in current_findings:
        fp = f.fingerprint or _finding_fingerprint(f)
        f.fingerprint = fp  # Ensure fingerprint is set

        pv = pv_map.get(fp)
        if pv:
            # PV is the primary source — inherit its state
            if pv.status in ("suppressed", "accepted_risk"):
                f.status = pv.status
                f.suppressed_by = pv.suppressed_by
                f.suppressed_reason = pv.suppressed_reason
                f.suppressed_at = datetime.utcnow()
                carried += 1
            if pv.is_fp:
                f.is_fp = True
                f.fp_source = getattr(pv, "fp_source", None) or "unknown"
                f.status = pv.status or "suppressed"
                carried += 1
        elif fp in prev_finding_map:
            # Fallback to previous scan finding
            prev_f = prev_finding_map[fp]
            if prev_f.status in ("suppressed", "accepted_risk"):
                f.status = prev_f.status
                f.suppressed_by = prev_f.suppressed_by
                f.suppressed_reason = f"[Carried forward] {prev_f.suppressed_reason or ''}"
                f.suppressed_at = datetime.utcnow()
                carried += 1
            if prev_f.is_fp:
                f.is_fp = True
                f.fp_source = getattr(prev_f, "fp_source", None) or "unknown"
                f.status = prev_f.status or "suppressed"
                carried += 1

    if carried:
        db.flush()
        logger.info(f"Carried forward {carried} state entries to scan {scan_task_id}")


# ── Helpers ──────────────────────────────────────────────────


def _finding_to_dict(f: ScanFinding) -> dict:
    return {
        "id": f.id,
        "scan_task_id": f.scan_task_id,
        "source": f.source,
        "title": f.title,
        "severity": f.severity,
        "file_path": f.file_path,
        "line_number": f.line_number,
        "description": f.description,
        "recommendation": f.recommendation,
        "vulnerable_code": f.vulnerable_code,
        "cwe_id": f.cwe_id,
        "cve_id": f.cve_id,
        "package_name": f.package_name,
        "is_fp": f.is_fp,
        "fp_source": getattr(f, "fp_source", None),
        "priority": f.priority,
        "status": f.status or "open",
        "suppressed_reason": f.suppressed_reason,
        "fingerprint": f.fingerprint,
        "raw_json": f.raw_json,
    }
