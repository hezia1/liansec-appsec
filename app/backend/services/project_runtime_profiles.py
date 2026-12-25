"""Project runtime profile validation, serialization, and snapshots."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException
from sqlalchemy.orm import Session

from backend.core.auth import require_project_role
from backend.core.config import get_setting
from backend.core.module_permissions import require_module_write_access
from backend.db.models import (
    CredentialProfile,
    Project,
    ProjectRuntimeProfile,
    User,
)
from backend.services.credential_resolver import host_allowed

AUTH_MODES = {
    "none",
    "cookie",
    "jwt",
    "basic",
    "custom_header",
    "api_key",
    "api_key_secret",
    "login_flow",
}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _clean_str(value: Any) -> str | None:
    if value is None:
        return None
    cleaned = str(value).strip()
    return cleaned or None


def _host_from_url(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise HTTPException(
            status_code=400,
            detail="Runtime profile URL must be http(s)",
        )
    return (parsed.hostname or "").strip().lower() or None


def _normalize_hosts(hosts: Any) -> list[str]:
    normalized: list[str] = []
    for host in _as_list(hosts):
        cleaned = _clean_str(host)
        if not cleaned:
            continue
        if any(c in cleaned for c in ":///@?#\\"):
            raise HTTPException(
                status_code=400,
                detail="Runtime scope hosts must be hostnames",
            )
        cleaned = cleaned.lower().rstrip(".")
        if cleaned not in normalized:
            normalized.append(cleaned)
    return normalized


def _normalize_paths(paths: Any, field_name: str) -> list[str]:
    normalized: list[str] = []
    for path in _as_list(paths):
        cleaned = _clean_str(path)
        if not cleaned:
            continue
        if not cleaned.startswith("/"):
            raise HTTPException(
                status_code=400,
                detail=f"{field_name} entries must start with /",
            )
        if cleaned not in normalized:
            normalized.append(cleaned)
    return normalized


def _project_or_404(db: Session, project_id: int) -> Project:
    project = (
        db.query(Project)
        .filter_by(id=project_id, is_active=True)
        .first()
    )
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


def require_runtime_profile_project_access(
    db: Session,
    user: User,
    project_id: int,
    min_role: str = "viewer",
) -> Project:
    project = _project_or_404(db, project_id)
    if min_role in {"editor", "owner"}:
        require_module_write_access(db, user, "projects")
    if getattr(user, "role", None) != "admin":
        require_project_role(db, user, project_id, min_role=min_role)
    return project


def _load_credential(
    db: Session,
    credential_id: int,
    user: User,
) -> CredentialProfile:
    credential = (
        db.query(CredentialProfile)
        .filter_by(id=credential_id)
        .first()
    )
    if not credential:
        raise HTTPException(
            status_code=404,
            detail="Credential profile not found",
        )
    if (
        getattr(user, "role", None) != "admin"
        and credential.created_by != user.id
    ):
        raise HTTPException(
            status_code=403,
            detail="Credential profile access denied",
        )
    return credential


def _runtime_hosts(data: dict[str, Any]) -> list[str]:
    hosts = _normalize_hosts(data.get("scope_allow_hosts"))
    base_host = _host_from_url(data.get("base_url"))
    if base_host and base_host not in hosts:
        hosts.insert(0, base_host)
    login_host = (
        _host_from_url(data.get("login_url"))
        if data.get("login_url")
        else None
    )
    if login_host and login_host not in hosts:
        hosts.append(login_host)
    return hosts


def _validate_credential_hosts(
    credential: CredentialProfile,
    runtime_hosts: list[str],
) -> None:
    allowed_hosts = credential.allowed_hosts or []
    for host in runtime_hosts:
        if not host_allowed(host, allowed_hosts):
            raise HTTPException(
                status_code=400,
                detail=(
                    "Credential host allowlist does not cover runtime scope"
                ),
            )


def normalize_runtime_payload(
    payload: dict[str, Any],
    user: User,
    db: Session,
    existing: ProjectRuntimeProfile | None = None,
) -> dict[str, Any]:
    data = {
        "name": _clean_str(payload.get("name")),
        "environment": _clean_str(payload.get("environment")),
        "base_url": _clean_str(payload.get("base_url")),
        "is_default": bool(payload.get("is_default", False)),
        "branch_mapping": (
            payload.get("branch_mapping")
            if isinstance(payload.get("branch_mapping"), dict)
            else None
        ),
        "scope_allow_hosts": _normalize_hosts(
            payload.get("scope_allow_hosts")
        ),
        "scope_path_prefixes": _normalize_paths(
            payload.get("scope_path_prefixes"),
            "scope_path_prefixes",
        ),
        "scope_deny_paths": _normalize_paths(
            payload.get("scope_deny_paths"),
            "scope_deny_paths",
        ),
        "safe_mode": bool(payload.get("safe_mode", True)),
        "rate_limit_per_minute": payload.get("rate_limit_per_minute"),
        "auth_mode": _clean_str(payload.get("auth_mode")) or "none",
        "credential_profile_id": payload.get("credential_profile_id"),
        "test_identities": _as_list(payload.get("test_identities")),
        "login_url": _clean_str(payload.get("login_url")),
        "login_flow": _as_list(payload.get("login_flow")),
        "login_validation": (
            payload.get("login_validation")
            if isinstance(payload.get("login_validation"), dict)
            else None
        ),
    }
    if existing is not None:
        for field in ("name", "base_url", "auth_mode"):
            if data[field] is None:
                data[field] = getattr(existing, field)
    if not data["name"]:
        raise HTTPException(
            status_code=400,
            detail="Runtime profile name is required",
        )
    if not data["base_url"]:
        raise HTTPException(
            status_code=400,
            detail="Runtime profile base_url is required",
        )
    if data["auth_mode"] not in AUTH_MODES:
        raise HTTPException(status_code=400, detail="Invalid auth_mode")
    if data["rate_limit_per_minute"] is not None:
        data["rate_limit_per_minute"] = int(data["rate_limit_per_minute"])
        if data["rate_limit_per_minute"] <= 0:
            raise HTTPException(
                status_code=400,
                detail="rate_limit_per_minute must be positive",
            )

    runtime_hosts = _runtime_hosts(data)
    if not data["scope_allow_hosts"]:
        data["scope_allow_hosts"] = runtime_hosts

    credential_id = data.get("credential_profile_id")
    if data["auth_mode"] != "none" and not credential_id:
        raise HTTPException(
            status_code=400,
            detail="credential_profile_id is required for auth",
        )
    if credential_id:
        credential = _load_credential(db, int(credential_id), user)
        _validate_credential_hosts(credential, runtime_hosts)
        data["credential_profile_id"] = credential.id
    else:
        data["credential_profile_id"] = None

    identities = []
    seen_roles: set[str] = set()
    for identity in data["test_identities"]:
        if not isinstance(identity, dict):
            raise HTTPException(
                status_code=400,
                detail="Invalid test identity",
            )
        role = _clean_str(identity.get("role"))
        identity_credential_id = identity.get("credential_profile_id")
        if not role or not identity_credential_id:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Test identity role and credential_profile_id are "
                    "required"
                ),
            )
        if role in seen_roles:
            raise HTTPException(
                status_code=400,
                detail="Duplicate test identity role",
            )
        seen_roles.add(role)
        identity_credential = _load_credential(
            db,
            int(identity_credential_id),
            user,
        )
        _validate_credential_hosts(identity_credential, runtime_hosts)
        identities.append(
            {
                "role": role,
                "credential_profile_id": identity_credential.id,
                "description": _clean_str(identity.get("description")),
            }
        )
    data["test_identities"] = identities
    return data


def runtime_profile_to_dict(profile: ProjectRuntimeProfile) -> dict[str, Any]:
    return {
        "id": profile.id,
        "project_id": profile.project_id,
        "name": profile.name,
        "environment": profile.environment,
        "base_url": profile.base_url,
        "is_default": bool(profile.is_default),
        "branch_mapping": profile.branch_mapping or {},
        "scope_allow_hosts": profile.scope_allow_hosts or [],
        "scope_path_prefixes": profile.scope_path_prefixes or [],
        "scope_deny_paths": profile.scope_deny_paths or [],
        "safe_mode": bool(profile.safe_mode),
        "rate_limit_per_minute": profile.rate_limit_per_minute,
        "auth_mode": profile.auth_mode,
        "credential_profile_id": profile.credential_profile_id,
        "test_identities": profile.test_identities or [],
        "login_url": profile.login_url,
        "login_flow": profile.login_flow or [],
        "login_validation": profile.login_validation or {},
        "created_by": profile.created_by,
        "created_at": (
            profile.created_at.isoformat() if profile.created_at else None
        ),
        "updated_at": (
            profile.updated_at.isoformat() if profile.updated_at else None
        ),
    }


def create_runtime_profile(
    db: Session,
    project_id: int,
    payload: dict[str, Any],
    user: User,
) -> ProjectRuntimeProfile:
    require_runtime_profile_project_access(
        db,
        user,
        project_id,
        min_role="editor",
    )
    data = normalize_runtime_payload(payload, user=user, db=db)
    profile = ProjectRuntimeProfile(
        project_id=project_id,
        created_by=user.id,
        **data,
    )
    if profile.is_default:
        clear_default_runtime_profiles(db, project_id)
    db.add(profile)
    db.commit()
    db.refresh(profile)
    return profile


def clear_default_runtime_profiles(
    db: Session,
    project_id: int,
    exclude_id: int | None = None,
) -> None:
    query = db.query(ProjectRuntimeProfile).filter_by(
        project_id=project_id,
        is_default=True,
    )
    if exclude_id is not None:
        query = query.filter(ProjectRuntimeProfile.id != exclude_id)
    query.update({"is_default": False}, synchronize_session=False)


def get_runtime_profile(
    db: Session,
    project_id: int,
    profile_id: int,
) -> ProjectRuntimeProfile:
    profile = (
        db.query(ProjectRuntimeProfile)
        .filter_by(id=profile_id, project_id=project_id)
        .first()
    )
    if not profile:
        raise HTTPException(
            status_code=404,
            detail="Runtime profile not found",
        )
    return profile


def update_runtime_profile(
    db: Session,
    project_id: int,
    profile_id: int,
    payload: dict[str, Any],
    user: User,
) -> ProjectRuntimeProfile:
    require_runtime_profile_project_access(
        db,
        user,
        project_id,
        min_role="editor",
    )
    profile = get_runtime_profile(db, project_id, profile_id)
    merged = runtime_profile_to_dict(profile)
    merged.update(payload)
    data = normalize_runtime_payload(
        merged,
        user=user,
        db=db,
        existing=profile,
    )
    for key, value in data.items():
        setattr(profile, key, value)
    profile.updated_at = datetime.utcnow()
    if profile.is_default:
        clear_default_runtime_profiles(db, project_id, exclude_id=profile.id)
    db.commit()
    db.refresh(profile)
    return profile


def delete_runtime_profile(
    db: Session,
    project_id: int,
    profile_id: int,
    user: User,
) -> None:
    require_runtime_profile_project_access(
        db,
        user,
        project_id,
        min_role="editor",
    )
    profile = get_runtime_profile(db, project_id, profile_id)
    from backend.db.models import VulnTest

    referenced = (
        db.query(VulnTest.id)
        .filter_by(runtime_profile_id=profile.id)
        .first()
    )
    if referenced:
        raise HTTPException(
            status_code=409,
            detail="Runtime profile is referenced by VulnTest history",
        )
    db.delete(profile)
    db.commit()


def build_runtime_snapshot(profile: ProjectRuntimeProfile) -> dict[str, Any]:
    return {
        "profile_id": profile.id,
        "profile_name": profile.name,
        "base_url": profile.base_url,
        "auth_mode": profile.auth_mode,
        "credential_profile_id": profile.credential_profile_id,
        "test_identities": [
            {
                "role": identity.get("role"),
                "credential_profile_id": identity.get("credential_profile_id"),
            }
            for identity in (profile.test_identities or [])
            if isinstance(identity, dict)
        ],
        "scope_allow_hosts": profile.scope_allow_hosts or [],
        "scope_path_prefixes": profile.scope_path_prefixes or [],
        "scope_deny_paths": profile.scope_deny_paths or [],
        "safe_mode": bool(profile.safe_mode),
        "login_url": profile.login_url,
        "login_flow": profile.login_flow or [],
        "login_validation": profile.login_validation or {},
        "snapshot_version": 1,
    }


def runtime_snapshot_json(profile: ProjectRuntimeProfile) -> str:
    return json.dumps(
        build_runtime_snapshot(profile),
        ensure_ascii=True,
        sort_keys=True,
    )


def validate_runtime_profile_payload(
    db: Session,
    project_id: int,
    payload: dict[str, Any],
    user: User,
) -> dict[str, Any]:
    raise HTTPException(410, "旧动态验证环境预检已删除，请在渗透测试工作区配置目标")


def select_runtime_profile_for_vuln_test(
    db: Session,
    project_id: int,
    deploy_ref: str | None = None,
) -> ProjectRuntimeProfile | None:
    profiles = (
        db.query(ProjectRuntimeProfile)
        .filter_by(project_id=project_id)
        .order_by(
            ProjectRuntimeProfile.is_default.desc(),
            ProjectRuntimeProfile.name.asc(),
        )
        .all()
    )
    if not profiles:
        return None
    ref = _clean_str(deploy_ref)
    if ref:
        for profile in profiles:
            mapping = profile.branch_mapping or {}
            if not isinstance(mapping, dict):
                continue
            values = [mapping.get(ref), mapping.get(f"refs/heads/{ref}")]
            if profile.name in values or profile.environment in values:
                return profile
    for profile in profiles:
        if profile.is_default:
            return profile
    return profiles[0]
