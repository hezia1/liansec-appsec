"""HTML report download and public report share APIs."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.config import get_setting
from backend.core.database import get_db
from backend.db.models import User, ReportShare
from backend.core.audit import audit_logger
from backend.services.html_report_renderer import render_html_report
from backend.services.report_share_service import (
    AgentScanVaultError,
    build_batch_share_rows,
    build_report_payload,
    find_valid_report_share,
    get_or_create_report_share,
    mark_share_accessed,
    normalize_report_filters,
    parse_report_filters,
    resolve_report_target,
    rows_to_csv,
    _decrypt_token,
    _public_report_url,
)

router = APIRouter(prefix="/api/report-shares", tags=["report-shares"])
MAX_BATCH_SHARE_ITEMS = 200


class ReportShareRequest(BaseModel):
    report_type: str
    resource_id: int | None = None
    project_id: int | None = None
    branch: str | None = None
    severities: list[str] | str | None = None


class BatchShareRequest(BaseModel):
    items: list[ReportShareRequest]


def _base_url(request: Request) -> str:
    configured = str(get_setting("service_url", "") or "").strip().rstrip("/")
    if configured:
        return configured
    forwarded_proto = request.headers.get("x-forwarded-proto")
    scheme = forwarded_proto or request.url.scheme
    forwarded_host = request.headers.get("x-forwarded-host")
    host = forwarded_host or request.headers.get("host") or request.url.netloc
    return f"{scheme}://{host}"


def _vault_error(exc: AgentScanVaultError) -> HTTPException:
    return HTTPException(
        status_code=503,
        detail=f"Report sharing vault is not configured: {exc}",
    )


@router.post("")
def create_report_share(
    req: ReportShareRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    target = resolve_report_target(
        db,
        user,
        req.report_type,
        req.resource_id,
        req.project_id,
        req.branch,
    )
    filters = normalize_report_filters(req.severities)
    try:
        share, url, reused = get_or_create_report_share(
            db,
            target,
            user.id,
            _base_url(request),
            filters,
        )
    except AgentScanVaultError as exc:
        raise _vault_error(exc) from exc
    return {
        "report_type": share.report_type,
        "resource_id": share.resource_id,
        "project_id": share.project_id,
        "branch": share.branch,
        "filters": filters.as_payload(),
        "share_url": url,
        "reused": reused,
    }


def _owned_share(db: Session, user: User, share_id: int) -> ReportShare:
    share = db.query(ReportShare).filter_by(id=share_id).first()
    if not share:
        raise HTTPException(404, "Report share not found")
    if user.role != "admin" and share.created_by != user.id:
        raise HTTPException(403, "Only the creator or admin can manage this share")
    resolve_report_target(db, user, share.report_type, share.resource_id, share.project_id, share.branch)
    return share


@router.get("")
def list_report_shares(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=200),
    db: Session = Depends(get_db), user: User = Depends(get_current_user),
):
    query = db.query(ReportShare)
    if user.role != "admin":
        query = query.filter(ReportShare.created_by == user.id)
    visible = []
    for share in query.order_by(ReportShare.created_at.desc(), ReportShare.id.desc()).all():
        try:
            resolve_report_target(db, user, share.report_type, share.resource_id, share.project_id, share.branch)
        except HTTPException as exc:
            if exc.status_code in {403, 404}:
                continue
            raise
        visible.append(share)
    return {"total": len(visible), "page": page, "page_size": page_size,
            "items": [{"id": share.id, "report_type": share.report_type,
                       "resource_id": share.resource_id, "project_id": share.project_id,
                       "branch": share.branch, "created_by": share.created_by,
                       "created_at": share.created_at, "revoked_at": share.revoked_at,
                       "status": "revoked" if share.revoked_at else "active",
                       "expires_at": None, "access_count": share.access_count,
                       "last_accessed_at": share.last_accessed_at}
                      for share in visible[(page-1)*page_size:page*page_size]]}


@router.get("/{share_id}/link")
def get_owned_share_link(share_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    share = _owned_share(db, user, share_id)
    if share.revoked_at:
        raise HTTPException(409, "This report share has been revoked")
    try:
        token = _decrypt_token(share.token_ciphertext)
    except AgentScanVaultError as exc:
        raise _vault_error(exc) from exc
    except Exception as exc:
        raise HTTPException(409, "Stored share link cannot be recovered; create a new share") from exc
    return {"share_url": _public_report_url(_base_url(request), token)}


@router.delete("/{share_id}")
def revoke_owned_share(share_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    share = _owned_share(db, user, share_id)
    if not share.revoked_at:
        share.revoked_at = datetime.utcnow()
        db.commit()
        audit_logger.log(action="report_share.revoke", user=user, resource_type="report_share", resource_id=str(share.id))
    return {"id": share.id, "revoked_at": share.revoked_at, "status": "revoked"}


@router.post("/batch.csv")
def create_batch_report_shares(
    req: BatchShareRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if not req.items:
        raise HTTPException(status_code=400, detail="items is required")
    if len(req.items) > MAX_BATCH_SHARE_ITEMS:
        raise HTTPException(
            status_code=400,
            detail=f"Batch share supports at most {MAX_BATCH_SHARE_ITEMS} items",
        )
    try:
        rows = build_batch_share_rows(
            db,
            user,
            [item.model_dump() for item in req.items],
            _base_url(request),
        )
    except AgentScanVaultError as exc:
        raise _vault_error(exc) from exc
    return Response(
        content=rows_to_csv(rows),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=report-share-links.csv"},
    )


@router.get("/html", response_class=HTMLResponse)
def download_html_report(
    report_type: str = Query(...),
    resource_id: int | None = Query(None),
    project_id: int | None = Query(None),
    branch: str | None = Query(None),
    severities: list[str] | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    target = resolve_report_target(db, user, report_type, resource_id, project_id, branch)
    filters = normalize_report_filters(severities)
    return HTMLResponse(render_html_report(build_report_payload(db, target, filters)))


@router.get("/public/{token}/data")
def get_public_report_data(token: str, db: Session = Depends(get_db)):
    share = find_valid_report_share(db, token)
    if not share:
        raise HTTPException(status_code=404, detail="Report share not found")
    target = resolve_report_target(
        db,
        None,
        share.report_type,
        share.resource_id,
        share.project_id,
        share.branch,
    )
    filters = parse_report_filters(share.filters_json)
    payload = build_report_payload(db, target, filters)
    payload["filters"] = filters.as_payload()
    payload["share"] = {
        "report_type": share.report_type,
        "resource_id": share.resource_id,
        "project_id": share.project_id,
        "branch": share.branch,
        "created_at": share.created_at.isoformat() if share.created_at else None,
        "last_accessed_at": share.last_accessed_at.isoformat() if share.last_accessed_at else None,
        "access_count": share.access_count or 0,
    }
    mark_share_accessed(db, share)
    db.commit()
    return payload


@router.get("/public/{token}", response_class=HTMLResponse)
def view_public_report(token: str, db: Session = Depends(get_db)):
    share = find_valid_report_share(db, token)
    if not share:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="Report share not found")
    target = resolve_report_target(
        db,
        None,
        share.report_type,
        share.resource_id,
        share.project_id,
        share.branch,
    )
    filters = parse_report_filters(share.filters_json)
    mark_share_accessed(db, share)
    db.commit()
    return HTMLResponse(render_html_report(build_report_payload(db, target, filters)))
