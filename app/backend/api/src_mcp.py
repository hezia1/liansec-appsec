"""SRC MCP profile API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.config import get_setting
from backend.core.database import get_db
from backend.core.module_permissions import require_module_http_access
from backend.db.models import CredentialProfile, SRCExternalAction, SRCPeriodicTask, User
from backend.services.src_mcp_profiles import (
    SRCMCPProfileAccessError,
    SRCMCPProfileError,
    create_src_mcp_profile,
    get_src_mcp_profile_for_use,
    preview_src_mcp_profile,
    resolve_src_mcp_runtime_config,
    src_mcp_profile_to_dict,
    update_src_mcp_profile,
)

router = APIRouter(prefix="/api/src-mcp", tags=["src-mcp"], dependencies=[Depends(require_module_http_access("src_reports"))])


class SRCMCPPreviewRequest(BaseModel):
    config_json: str
    allow_private_http: bool | None = None


class SRCMCPProfileRequest(BaseModel):
    name: str
    config_json: str
    provided_bindings: dict[str, str] = Field(default_factory=dict)
    admin_shared: bool = False
    allow_private_http: bool | None = None


class SRCMCPProfileUpdate(BaseModel):
    name: str | None = None
    config_json: str | None = None
    provided_bindings: dict[str, str] | None = None
    admin_shared: bool | None = None
    allow_private_http: bool | None = None


def _setting_bool(key: str, default: bool) -> bool:
    raw = str(get_setting(key, str(default).lower())).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _allow_private_http(requested: bool | None) -> bool:
    if requested is not None:
        return requested
    return _setting_bool("src_mcp_allow_private_http", False)


def _error_response(exc: Exception) -> HTTPException:
    if isinstance(exc, SRCMCPProfileAccessError):
        return HTTPException(status_code=403, detail=str(exc))
    return HTTPException(status_code=400, detail=str(exc))


def _query_visible_profiles(db: Session, user: User):
    query = db.query(CredentialProfile).filter_by(kind="src_mcp")
    if getattr(user, "role", None) == "admin":
        profiles = query.order_by(CredentialProfile.id.desc()).all()
        return [
            profile
            for profile in profiles
            if profile.created_by == user.id
            or bool((profile.config or {}).get("admin_shared"))
        ]
    return (
        query.filter(CredentialProfile.created_by == user.id)
        .order_by(CredentialProfile.id.desc())
        .all()
    )


@router.post("/profiles/preview")
def preview_profile(
    req: SRCMCPPreviewRequest,
    user: User = Depends(get_current_user),
):
    del user
    try:
        return preview_src_mcp_profile(
            req.config_json,
            allow_private_http=_allow_private_http(req.allow_private_http),
        )
    except SRCMCPProfileError as exc:
        raise _error_response(exc) from exc


@router.post("/profiles")
def create_profile(
    req: SRCMCPProfileRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        profile = create_src_mcp_profile(
            db,
            user,
            req.name,
            req.config_json,
            req.provided_bindings,
            admin_shared=req.admin_shared,
            allow_private_http=_allow_private_http(req.allow_private_http),
        )
    except (SRCMCPProfileAccessError, SRCMCPProfileError) as exc:
        raise _error_response(exc) from exc
    return src_mcp_profile_to_dict(profile)


@router.get("/profiles")
def list_profiles(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return [
        src_mcp_profile_to_dict(profile)
        for profile in _query_visible_profiles(db, user)
    ]


@router.put("/profiles/{profile_id}")
def update_profile(
    profile_id: int,
    req: SRCMCPProfileUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        profile = update_src_mcp_profile(
            db,
            user,
            profile_id,
            name=req.name,
            config_json=req.config_json,
            provided_bindings=req.provided_bindings,
            admin_shared=req.admin_shared,
            allow_private_http=_allow_private_http(req.allow_private_http),
        )
    except (SRCMCPProfileAccessError, SRCMCPProfileError) as exc:
        raise _error_response(exc) from exc
    return src_mcp_profile_to_dict(profile)


@router.delete("/profiles/{profile_id}")
def delete_profile(
    profile_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        profile = get_src_mcp_profile_for_use(db, user, profile_id)
    except SRCMCPProfileAccessError as exc:
        raise _error_response(exc) from exc
    if profile.created_by != user.id:
        raise HTTPException(
            status_code=403,
            detail="SRC MCP profile delete denied",
        )
    if db.query(SRCPeriodicTask.id).filter_by(mcp_credential_profile_id=profile_id).first() or db.query(SRCExternalAction.id).filter_by(credential_profile_id=profile_id).first():
        raise HTTPException(status_code=409, detail="SRC MCP profile is in use by a periodic task or external action")
    db.delete(profile)
    db.commit()
    return {"message": "SRC MCP profile deleted"}


@router.post("/profiles/{profile_id}/test")
def test_profile(
    profile_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        profile = get_src_mcp_profile_for_use(db, user, profile_id)
        runtime_config = resolve_src_mcp_runtime_config(
            db,
            user,
            profile,
            allow_private_http=_allow_private_http(None),
        )
    except (SRCMCPProfileAccessError, SRCMCPProfileError) as exc:
        raise _error_response(exc) from exc
    server_names: list[str] = list(
        (runtime_config.get("mcpServers") or {}).keys()
    )
    return {
        "ok": True,
        "server_names": server_names,
        "allowed_hosts": profile.allowed_hosts or [],
    }
