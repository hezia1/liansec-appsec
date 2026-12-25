"""Scoped JWT/API-key authorization for GRC result reads."""

from dataclasses import dataclass
from typing import Literal

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from backend.core.auth import (
    decode_token,
    get_user_project_ids,
    verify_api_key,
)
from backend.core.config import config
from backend.core.database import get_db
from backend.core.module_permissions import (
    MODULE_DEFINITIONS,
    get_user_project_ids_for_module,
    has_module_access,
)
from backend.db.models import Project, User


@dataclass(frozen=True)
class GRCReadPrincipal:
    auth_type: Literal[
        "jwt",
        "project_api_key",
        "global_api_key",
        "personal_api_key",
    ]
    user: User | None
    project_id: int | None
    key_name: str | None = None


def _principal_from_db_key(
    db: Session,
    verified: dict,
) -> GRCReadPrincipal:
    project_id = verified.get("project_id")
    if project_id is not None:
        return GRCReadPrincipal(
            auth_type="project_api_key",
            user=None,
            project_id=project_id,
            key_name=verified.get("key_name"),
        )

    created_by = verified.get("created_by")
    if not created_by:
        raise HTTPException(status_code=403, detail="API key owner not found")
    user = db.query(User).filter_by(username=created_by).first()
    if not user or not getattr(user, "is_active", True):
        raise HTTPException(status_code=403, detail="API key owner not found")
    if user.username == config.SUPER_ADMIN_USERNAME:
        user.role = "admin"
    return GRCReadPrincipal(
        auth_type=(
            "personal_api_key"
            if verified.get("key_type") == "personal"
            else "global_api_key"
        ),
        user=user,
        project_id=None,
        key_name=verified.get("key_name"),
    )


def _principal_from_bearer(
    db: Session,
    authorization: str,
) -> GRCReadPrincipal:
    scheme, separator, token = authorization.strip().partition(" ")
    if not separator or scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(status_code=401, detail="Not authenticated")

    payload = decode_token(token.strip())
    username = payload.get("sub")
    if not username:
        raise HTTPException(status_code=401, detail="Invalid token payload")
    user = db.query(User).filter_by(username=username).first()
    if not user:
        raise HTTPException(status_code=403, detail="User not found")
    if not getattr(user, "is_active", True):
        raise HTTPException(status_code=403, detail="Inactive user")
    if username == config.SUPER_ADMIN_USERNAME:
        user.role = "admin"
    return GRCReadPrincipal(
        auth_type="jwt",
        user=user,
        project_id=None,
    )


def get_grc_read_principal(
    request: Request,
    db: Session = Depends(get_db),
) -> GRCReadPrincipal:
    """Resolve only database API keys or the existing JWT user contract."""
    raw_key = request.headers.get("X-API-Key")
    if raw_key:
        verified = verify_api_key(raw_key, db=db)
        if not isinstance(verified, dict):
            raise HTTPException(status_code=401, detail="Invalid API key")
        return _principal_from_db_key(db, verified)
    return _principal_from_bearer(
        db,
        request.headers.get("Authorization", ""),
    )


def grc_accessible_project_ids(
    db: Session,
    principal: GRCReadPrincipal,
    module_key: str | None,
) -> set[int]:
    """Return active project IDs visible under the principal's exact scope."""
    if principal.auth_type == "project_api_key":
        project = (
            db.query(Project.id)
            .filter_by(id=principal.project_id, is_active=True)
            .first()
        )
        if not project:
            raise HTTPException(status_code=404, detail="Project not found")
        return {project.id}

    user = principal.user
    if user is None:
        raise HTTPException(status_code=403, detail="API key owner not found")
    if module_key is None:
        candidate_ids = get_user_project_ids(db, user)
    else:
        if not has_module_access(db, user, module_key):
            module_label = MODULE_DEFINITIONS[module_key]["label"]
            raise HTTPException(
                status_code=403,
                detail=f"No access to {module_label} module",
            )
        candidate_ids = get_user_project_ids_for_module(db, user, module_key)
    if not candidate_ids:
        return set()
    return {
        project_id
        for (project_id,) in (
            db.query(Project.id)
            .filter(
                Project.id.in_(candidate_ids),
                Project.is_active.is_(True),
            )
            .all()
        )
    }


def require_grc_project_read(
    db: Session,
    principal: GRCReadPrincipal,
    project_id: int,
    module_key: str | None,
) -> Project:
    """Load an active project and enforce principal/module visibility."""
    project = (
        db.query(Project)
        .filter_by(id=project_id, is_active=True)
        .first()
    )
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    if project_id not in grc_accessible_project_ids(db, principal, module_key):
        raise HTTPException(
            status_code=403,
            detail="No access to this project",
        )
    return project
