"""User management API endpoints."""

import hashlib
import logging
import secrets
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, require_role
from backend.core.audit import audit_logger
from backend.core.database import get_db
from backend.core.license_entitlements import check_platform_user_limit
from backend.core.license_errors import LicenseBlocked, as_http_exception
from backend.db.models import ProjectApiKey, User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/users", tags=["users"])


class UserCreate(BaseModel):
    username: str
    password: str | None = None
    role: str = "viewer"  # admin / viewer


class UserUpdate(BaseModel):
    role: str | None = None
    password: str | None = None
    is_active: bool | None = None


class PersonalApiKeyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    expires_days: int | None = Field(default=None, ge=1, le=3650)


class PersonalApiKeySummary(BaseModel):
    id: int
    name: str
    is_active: bool
    key_prefix: str
    expires_at: datetime | None
    is_expired: bool
    created_at: datetime | None


class PersonalApiKeyCreated(BaseModel):
    id: int
    name: str
    key: str
    expires_at: datetime | None
    message: str


class ApiKeyRevokeResponse(BaseModel):
    message: str


def _hash_password(password: str) -> str:
    from backend.core.auth import hash_password
    return hash_password(password)


@router.get("/me")
def get_me(user: User = Depends(get_current_user)):
    """Get current user info."""
    return _user_to_dict(user)


@router.get("/me/api-keys", response_model=list[PersonalApiKeySummary])
def list_personal_api_keys(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """List only the current user's personal API keys."""
    keys = (
        db.query(ProjectApiKey)
        .filter_by(
            project_id=None,
            key_type="personal",
            created_by=user.username,
        )
        .order_by(ProjectApiKey.created_at.desc())
        .all()
    )
    now = datetime.utcnow()
    return [
        {
            "id": key.id,
            "name": key.name,
            "is_active": key.is_active,
            "key_prefix": key.key_hash[:8] + "...",
            "expires_at": (
                key.expires_at.isoformat() if key.expires_at else None
            ),
            "is_expired": key.expires_at < now if key.expires_at else False,
            "created_at": (
                key.created_at.isoformat() if key.created_at else None
            ),
        }
        for key in keys
    ]


@router.post("/me/api-keys", response_model=PersonalApiKeyCreated)
def create_personal_api_key(
    body: PersonalApiKeyCreate,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Create a personal key that inherits the current user's permissions."""
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="API key name is required")
    raw_key = f"vxu_{secrets.token_urlsafe(32)}"
    expires_at = (
        datetime.utcnow() + timedelta(days=body.expires_days)
        if body.expires_days
        else None
    )
    api_key = ProjectApiKey(
        project_id=None,
        key_hash=hashlib.sha256(raw_key.encode()).hexdigest(),
        name=name,
        is_active=True,
        expires_at=expires_at,
        created_by=user.username,
        key_type="personal",
    )
    db.add(api_key)
    db.commit()
    db.refresh(api_key)
    response.headers["Cache-Control"] = "no-store"
    audit_logger.log(
        action="personal_apikey.create",
        user=user,
        resource_type="personal_api_key",
        resource_id=str(api_key.id),
        details={"name": name, "expires_days": body.expires_days},
        request=request,
    )
    return {
        "id": api_key.id,
        "name": api_key.name,
        "key": raw_key,
        "expires_at": expires_at.isoformat() if expires_at else None,
        "message": "Save this key — it will not be shown again.",
    }


@router.delete(
    "/me/api-keys/{key_id}",
    response_model=ApiKeyRevokeResponse,
)
def revoke_personal_api_key(
    key_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Revoke one personal key owned by the current user."""
    api_key = (
        db.query(ProjectApiKey)
        .filter_by(
            id=key_id,
            project_id=None,
            key_type="personal",
            created_by=user.username,
        )
        .first()
    )
    if not api_key:
        raise HTTPException(status_code=404, detail="API key not found")
    api_key.is_active = False
    db.commit()
    audit_logger.log(
        action="personal_apikey.revoke",
        user=user,
        resource_type="personal_api_key",
        resource_id=str(api_key.id),
        details={"name": api_key.name},
        request=request,
    )
    return {"message": "API key revoked"}


@router.get("")
def list_users(
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """List all users (admin only)."""
    users = db.query(User).all()
    return [_user_to_dict(u) for u in users]


@router.post("")
def create_user(
    req: UserCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Create a new user (admin only)."""
    existing = db.query(User).filter_by(username=req.username).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"User '{req.username}' already exists")

    if req.role not in ("admin", "viewer"):
        raise HTTPException(status_code=400, detail="Role must be 'admin' or 'viewer'")

    try:
        check_platform_user_limit(
            db,
            requested_new=1,
            context={"entry_point": "user_create"},
        )
    except LicenseBlocked as exc:
        raise as_http_exception(exc)

    new_user = User(
        username=req.username,
        role=req.role,
        password_hash=_hash_password(req.password) if req.password else None,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    audit_logger.log(action="user.create", user=user, resource_type="user", resource_id=str(new_user.id), details={"username": req.username, "role": req.role})

    return _user_to_dict(new_user)


@router.put("/{user_id}")
def update_user(
    user_id: int,
    req: UserUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    """Update a user (admin only)."""
    target = db.query(User).filter_by(id=user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")

    if req.role is not None:
        if req.role not in ("admin", "viewer"):
            raise HTTPException(status_code=400, detail="Role must be 'admin' or 'viewer'")
        target.role = req.role
    if req.password is not None:
        target.password_hash = _hash_password(req.password)
    if req.is_active is not None:
        if req.is_active and not getattr(target, "is_active", True):
            try:
                check_platform_user_limit(
                    db,
                    requested_new=1,
                    context={"entry_point": "user_reenable"},
                )
            except LicenseBlocked as exc:
                raise as_http_exception(exc)
        target.is_active = req.is_active

    db.commit()
    db.refresh(target)

    audit_logger.log(action="user.update", user=user, resource_type="user", resource_id=str(user_id), details={"fields": list(req.model_dump(exclude_unset=True).keys())})

    return _user_to_dict(target)


def _user_to_dict(u: User) -> dict:
    return {
        "id": u.id,
        "username": u.username,
        "role": u.role,
        "is_active": getattr(u, "is_active", True),
        "created_at": u.created_at.isoformat() if u.created_at else None,
    }
