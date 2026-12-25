"""License API."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.database import get_db
from backend.core.license import activate_license, get_license_info
from backend.core.license_entitlements import (
    LicenseBlocked,
    adjust_quota_usage,
    preflight_quota,
)
from backend.core.license_errors import as_http_exception
from backend.db.models import User

router = APIRouter(prefix="/api/license", tags=["license"])


class ActivateRequest(BaseModel):
    license_key: str


class PreflightRequest(BaseModel):
    units: dict[str, int]
    context: dict = Field(default_factory=dict)


class QuotaAdjustmentRequest(BaseModel):
    module: str
    delta: int
    note: str | None = None


def _require_active_user(user: User):
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Inactive user")


def _require_admin(user: User):
    _require_active_user(user)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")


@router.get("")
async def get_license(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get current license status."""
    _require_active_user(user)
    return get_license_info(db) or {"active": False, "message": "No active license"}


@router.post("/preflight")
async def preflight(
    body: PreflightRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Check whether requested license units are available."""
    _require_active_user(user)
    try:
        return preflight_quota(db, body.units, context=body.context)
    except LicenseBlocked as e:
        raise as_http_exception(e)


@router.post("/quota-adjustments")
async def adjust_quota(
    body: QuotaAdjustmentRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Apply an audited admin correction to used license quota."""
    _require_admin(user)
    raise HTTPException(status_code=410, detail="Local edition has no commercial quota adjustments")


@router.post("/activate")
async def activate(
    body: ActivateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Activate a license key (admin only)."""
    _require_admin(user)

    raise HTTPException(status_code=410, detail="Local edition does not require activation")
