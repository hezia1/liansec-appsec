"""Credential profile API. Responses never include resolved secret values."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.audit import audit_logger
from backend.core.database import get_db
from backend.db.models import CredentialProfile, User
from backend.services.agent_scan_vault import (
    AgentScanVaultError,
    create_vault_secret,
)
from backend.services.credential_resolver import (
    CredentialResolutionError,
    host_allowed,
    redact_template,
    resolve_secret_ref,
)

router = APIRouter(prefix="/api/credentials", tags=["credentials"])

ALLOWED_USER_SECRET_ENV_PREFIXES = (
    # Non-admin profiles can only bind env vars reserved for user-managed
    # scanner credentials. Admins may also bind platform settings.
    "AGENT_SCAN_",
    "MCP_",
    "PLANCK_",
    "JIRA_",
    "GIT_",
    "DOWNLOAD_",
    "SSH_",
)
_PLACEHOLDER_RE = re.compile(r"\$[A-Z_][A-Z0-9_]*")
_PLACEHOLDER_ONLY_RE = re.compile(r"^\$[A-Z_][A-Z0-9_]*$")
_SECRET_KEY_PARTS = (
    "authorization",
    "auth",
    "api_key",
    "apikey",
    "password",
    "secret",
    "token",
)
_SECRET_LITERAL_RE = re.compile(
    r"(bearer\s+\S+|sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]+|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----)",
    re.IGNORECASE,
)


class CredentialProfileRequest(BaseModel):
    name: str
    kind: str
    secret_refs: dict[str, str] = Field(default_factory=dict)
    secret_values: Any = Field(default_factory=dict)
    config: dict[str, Any] = Field(default_factory=dict)
    allowed_hosts: list[str] = Field(default_factory=list)


class CredentialTestRequest(BaseModel):
    host: str


def _to_dict(profile: CredentialProfile) -> dict[str, Any]:
    return {
        "id": profile.id,
        "name": profile.name,
        "kind": profile.kind,
        "secret_refs": {key: "***" for key in (profile.secret_refs or {})},
        "config": redact_template(profile.config or {}),
        "allowed_hosts": profile.allowed_hosts or [],
        "created_by": profile.created_by,
        "created_at": (
            profile.created_at.isoformat() if profile.created_at else None
        ),
        "updated_at": (
            profile.updated_at.isoformat() if profile.updated_at else None
        ),
    }


def _check_credential_owner(profile: CredentialProfile, user: User) -> None:
    if getattr(user, "role", None) == "admin":
        return
    if profile.created_by != user.id:
        raise HTTPException(
            status_code=403,
            detail="Credential profile access denied",
        )


def _reject_secret_ref() -> None:
    raise HTTPException(
        status_code=400,
        detail="Credential secret reference is not allowed",
    )


def _validate_secret_refs(
    secret_refs: dict[str, str],
    user: User,
    db: Session | None = None,
    vault_owner_user_id: int | None = None,
) -> None:
    for secret_ref in (secret_refs or {}).values():
        if not isinstance(secret_ref, str) or ":" not in secret_ref:
            _reject_secret_ref()

        ref_type, key = secret_ref.split(":", 1)
        key = key.strip()
        if not key:
            _reject_secret_ref()

        if ref_type == "vault":
            if db is None:
                _reject_secret_ref()
            from backend.services.agent_scan_vault import (
                AgentScanVaultError,
                parse_vault_ref,
            )

            try:
                vault_id = parse_vault_ref(secret_ref)
            except AgentScanVaultError:
                _reject_secret_ref()
            profile = (
                db.query(CredentialProfile)
                .filter_by(id=vault_id, kind="agent_scan_vault")
                .first()
            )
            expected_owner_id = (
                vault_owner_user_id
                if vault_owner_user_id is not None
                else user.id
            )
            if not profile or profile.created_by != expected_owner_id:
                _reject_secret_ref()
            continue

        if getattr(user, "role", None) == "admin":
            if ref_type not in {"env", "setting"}:
                _reject_secret_ref()
            continue

        if ref_type != "env":
            _reject_secret_ref()
        if not key.startswith(ALLOWED_USER_SECRET_ENV_PREFIXES):
            _reject_secret_ref()


def _validate_git_https_allowed_hosts(allowed_hosts: list[str]) -> None:
    if not allowed_hosts:
        raise HTTPException(
            status_code=400,
            detail="allowed_hosts is required for git_https credentials",
        )
    for host in allowed_hosts:
        if not isinstance(host, str) or not host.strip():
            raise HTTPException(
                status_code=400,
                detail="allowed_hosts contains an invalid host",
            )
        candidate = host.strip().lower().rstrip(".")
        if any(char in candidate for char in "://#@?/\\:"):
            raise HTTPException(
                status_code=400,
                detail="allowed_hosts contains an invalid host",
            )


def _secret_refs_with_vaulted_values(
    req: CredentialProfileRequest,
    user: User,
    db: Session,
    owner_user_id: int | None,
) -> dict[str, str]:
    secret_refs = dict(req.secret_refs or {})
    if req.secret_values in (None, ""):
        secret_values: dict[str, Any] = {}
    elif isinstance(req.secret_values, dict):
        secret_values = req.secret_values
    else:
        raise HTTPException(
            status_code=400,
            detail="secret_values must be an object",
        )
    if not secret_values:
        return secret_refs

    if req.kind != "git_https":
        raise HTTPException(
            status_code=400,
            detail=(
                "secret_values is only supported for git_https credentials "
                "in this release"
            ),
        )
    if set(secret_values) != {"GIT_TOKEN"}:
        raise HTTPException(
            status_code=400,
            detail="git_https secret_values must contain only GIT_TOKEN",
        )

    token = str(secret_values.get("GIT_TOKEN") or "")
    if not token.strip():
        raise HTTPException(status_code=400, detail="credential_token_required")

    try:
        secret_refs["GIT_TOKEN"] = create_vault_secret(
            db,
            token,
            owner_user_id,
            commit=False,
        )
    except AgentScanVaultError as exc:
        raise HTTPException(
            status_code=400,
            detail="credential_vault_key_missing",
        ) from exc
    return secret_refs


def _validate_credential_request(req: CredentialProfileRequest) -> None:
    if req.secret_values not in (None, "") and not isinstance(
        req.secret_values,
        dict,
    ):
        raise HTTPException(
            status_code=400,
            detail="secret_values must be an object",
        )
    if req.kind != "git_https":
        return
    _validate_git_https_allowed_hosts(req.allowed_hosts or [])
    has_ref = bool((req.secret_refs or {}).get("GIT_TOKEN"))
    has_value = (
        isinstance(req.secret_values, dict)
        and bool(req.secret_values.get("GIT_TOKEN"))
    )
    if not (has_ref or has_value):
        raise HTTPException(
            status_code=400,
            detail="GIT_TOKEN is required for git_https credentials",
        )


def _validate_final_secret_refs(kind: str, secret_refs: dict[str, str]) -> None:
    if kind == "git_https" and set(secret_refs or {}) != {"GIT_TOKEN"}:
        raise HTTPException(
            status_code=400,
            detail="git_https credentials may only include GIT_TOKEN",
        )


def _audit_credential(action: str, profile: CredentialProfile, user: User) -> None:
    audit_logger.log(
        action=f"credential.{action}",
        user=user,
        resource_type="credential_profile",
        resource_id=str(profile.id),
        details={
            "name": profile.name,
            "kind": profile.kind,
            "allowed_hosts": profile.allowed_hosts or [],
            "secret_keys": sorted((profile.secret_refs or {}).keys()),
        },
    )


def _is_secret_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(part in normalized for part in _SECRET_KEY_PARTS)


def _validate_config_secret_literals(config: dict[str, Any]) -> None:
    """Credential config may contain metadata, but not raw secret material."""

    def reject() -> None:
        raise HTTPException(
            status_code=400,
            detail="Credential config secret values must use placeholders",
        )

    def visit(value: Any, key: str = "", in_header_container: bool = False) -> None:
        if isinstance(value, dict):
            next_header_container = key.lower() in {"headers", "env"}
            for child_key, child in value.items():
                visit(child, str(child_key), next_header_container)
            return
        if isinstance(value, list):
            for child in value:
                visit(child, key, in_header_container)
            return
        if not isinstance(value, str) or not value:
            return
        has_placeholder = bool(_PLACEHOLDER_RE.search(value))
        literal_remainder = _PLACEHOLDER_RE.sub("", value)
        if _SECRET_LITERAL_RE.search(literal_remainder):
            reject()
        if in_header_container and _is_secret_key(key):
            if not has_placeholder:
                reject()
            return
        if _is_secret_key(key):
            if not has_placeholder:
                reject()
            return

    visit(config or {})


@router.get("")
def list_credentials(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    query = db.query(CredentialProfile)
    if getattr(user, "role", None) != "admin":
        query = query.filter(CredentialProfile.created_by == user.id)
    profiles = query.order_by(CredentialProfile.id.desc()).all()
    return [_to_dict(profile) for profile in profiles]


@router.post("")
def create_credential(
    req: CredentialProfileRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _validate_credential_request(req)
    _validate_secret_refs(req.secret_refs, user, db=db)
    secret_refs = _secret_refs_with_vaulted_values(
        req,
        user,
        db,
        user.id,
    )
    _validate_final_secret_refs(req.kind, secret_refs)
    _validate_secret_refs(
        secret_refs,
        user,
        db=db,
        vault_owner_user_id=user.id,
    )
    _validate_config_secret_literals(req.config)
    profile = CredentialProfile(
        name=req.name,
        kind=req.kind,
        secret_refs=secret_refs,
        config=req.config,
        allowed_hosts=req.allowed_hosts,
        created_by=user.id,
    )
    db.add(profile)
    db.commit()
    db.refresh(profile)
    _audit_credential("create", profile, user)
    return _to_dict(profile)


@router.put("/{profile_id}")
def update_credential(
    profile_id: int,
    req: CredentialProfileRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    profile = db.query(CredentialProfile).filter_by(id=profile_id).first()
    if not profile:
        raise HTTPException(
            status_code=404,
            detail="Credential profile not found",
        )
    _check_credential_owner(profile, user)
    # PUT edits may omit unchanged values because read responses mask secret
    # references. Preserve those bindings; explicit {} still means clear them.
    supplied = req.model_fields_set
    if "secret_refs" not in supplied:
        req.secret_refs = dict(profile.secret_refs or {})
    if "config" not in supplied:
        req.config = dict(profile.config or {})
    if "allowed_hosts" not in supplied:
        req.allowed_hosts = list(profile.allowed_hosts or [])
    _validate_credential_request(req)
    _validate_secret_refs(req.secret_refs, user, db=db, vault_owner_user_id=profile.created_by)
    secret_refs = _secret_refs_with_vaulted_values(
        req,
        user,
        db,
        profile.created_by,
    )
    _validate_final_secret_refs(req.kind, secret_refs)
    _validate_secret_refs(
        secret_refs,
        user,
        db=db,
        vault_owner_user_id=profile.created_by,
    )
    _validate_config_secret_literals(req.config)

    profile.name = req.name
    profile.kind = req.kind
    profile.secret_refs = secret_refs
    profile.config = req.config
    profile.allowed_hosts = req.allowed_hosts
    db.commit()
    db.refresh(profile)
    _audit_credential("update", profile, user)
    return _to_dict(profile)


@router.delete("/{profile_id}")
def delete_credential(
    profile_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    profile = db.query(CredentialProfile).filter_by(id=profile_id).first()
    if not profile:
        raise HTTPException(
            status_code=404,
            detail="Credential profile not found",
        )
    _check_credential_owner(profile, user)

    _audit_credential("delete", profile, user)
    db.delete(profile)
    db.commit()
    return {"message": "Credential profile deleted"}


@router.post("/{profile_id}/test")
def test_credential(
    profile_id: int,
    req: CredentialTestRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    profile = db.query(CredentialProfile).filter_by(id=profile_id).first()
    if not profile:
        raise HTTPException(
            status_code=404,
            detail="Credential profile not found",
        )
    _check_credential_owner(profile, user)

    if not host_allowed(req.host, profile.allowed_hosts or []):
        raise HTTPException(
            status_code=400,
            detail="Credential is not allowed for this host",
        )

    _validate_secret_refs(
        profile.secret_refs or {},
        user,
        db=db,
        vault_owner_user_id=profile.created_by,
    )

    try:
        for secret_ref in (profile.secret_refs or {}).values():
            resolve_secret_ref(
                secret_ref,
                db=db,
                requester_user_id=profile.created_by,
            )
    except CredentialResolutionError as exc:
        raise HTTPException(
            status_code=400,
            detail="Credential validation failed",
        ) from exc

    return {"ok": True}
