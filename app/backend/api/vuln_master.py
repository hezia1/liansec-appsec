"""VulnMaster control-plane APIs."""

import os
import secrets

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.core.audit import audit_logger
from backend.core.auth import get_current_user, require_role
from backend.core.database import get_db
from backend.db.models import User
from backend.services.vuln_master_capabilities import (
    resolve_vuln_master_capabilities,
)
from backend.services.vuln_master_sso import (
    VulnMasterSsoError,
    consume_vuln_master_sso_code,
    issue_vuln_master_sso_code,
)

router = APIRouter(prefix="/api/vuln-master", tags=["vuln-master"])


class VulnMasterSsoExchangeRequest(BaseModel):
    nonce: str | None = None


class VulnMasterSsoConsumeRequest(BaseModel):
    sso_code: str


class VulnMasterAuditEvent(BaseModel):
    action: str
    resource_type: str = "vuln_master"
    resource_id: str | None = None
    details: dict[str, str] = Field(default_factory=dict)
    success: bool = True


@router.get("/capabilities")
def get_capabilities(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return resolve_vuln_master_capabilities(db, user)


@router.get("/status")
def get_status(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    capabilities = resolve_vuln_master_capabilities(db, user)
    return {
        "enabled": capabilities["enabled"],
        "url": capabilities["url"],
        "features": capabilities["features"],
        "reasons": capabilities["reasons"],
    }


@router.post("/admin/reconcile")
def reconcile_vuln_master(
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    return {
        "status": "accepted",
        "capabilities": resolve_vuln_master_capabilities(db, user),
    }


@router.post("/sso/exchange")
def exchange_sso(
    body: VulnMasterSsoExchangeRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        return issue_vuln_master_sso_code(
            db,
            user,
            request=request,
            nonce=body.nonce,
        )
    except VulnMasterSsoError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/sso/consume")
def consume_sso(
    body: VulnMasterSsoConsumeRequest,
    x_vulnmaster_sidecar_secret: str = Header(default=""),
    db: Session = Depends(get_db),
):
    try:
        return consume_vuln_master_sso_code(
            db,
            body.sso_code,
            sidecar_secret=x_vulnmaster_sidecar_secret,
        )
    except VulnMasterSsoError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/audit")
def record_sidecar_audit(
    body: VulnMasterAuditEvent,
    x_vulnmaster_sidecar_secret: str = Header(default=""),
):
    expected = os.getenv("VULNMASTER_SIDECAR_SECRET", "").strip()
    if not expected or not secrets.compare_digest(
        x_vulnmaster_sidecar_secret,
        expected,
    ):
        raise HTTPException(status_code=403, detail="invalid_sidecar_secret")
    audit_logger.log(
        action=body.action,
        resource_type=body.resource_type,
        resource_id=body.resource_id or "",
        details=body.details,
        success=body.success,
    )
    return {"status": "recorded"}
