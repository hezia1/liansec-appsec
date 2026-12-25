"""Project runtime profile API endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.audit import audit_logger
from backend.core.database import get_db
from backend.db.models import ProjectRuntimeProfile, User
from backend.services.project_runtime_profiles import (
    create_runtime_profile,
    delete_runtime_profile,
    get_runtime_profile,
    require_runtime_profile_project_access,
    runtime_profile_to_dict,
    update_runtime_profile,
    validate_runtime_profile_payload,
)

router = APIRouter(
    prefix="/api/projects/{project_id}/runtime-profiles",
    tags=["project-runtime-profiles"],
)


class RuntimeIdentityRequest(BaseModel):
    role: str
    credential_profile_id: int
    description: str | None = None


class ProjectRuntimeProfileRequest(BaseModel):
    name: str | None = None
    environment: str | None = None
    base_url: str | None = None
    is_default: bool = False
    branch_mapping: dict[str, Any] | None = None
    scope_allow_hosts: list[str] = Field(default_factory=list)
    scope_path_prefixes: list[str] = Field(default_factory=list)
    scope_deny_paths: list[str] = Field(default_factory=list)
    safe_mode: bool = True
    rate_limit_per_minute: int | None = None
    auth_mode: str = "none"
    credential_profile_id: int | None = None
    test_identities: list[RuntimeIdentityRequest] = Field(default_factory=list)
    login_url: str | None = None
    login_flow: list[dict[str, Any]] = Field(default_factory=list)
    login_validation: dict[str, Any] | None = None


class ProjectRuntimeProfilePatch(BaseModel):
    name: str | None = None
    environment: str | None = None
    base_url: str | None = None
    is_default: bool | None = None
    branch_mapping: dict[str, Any] | None = None
    scope_allow_hosts: list[str] | None = None
    scope_path_prefixes: list[str] | None = None
    scope_deny_paths: list[str] | None = None
    safe_mode: bool | None = None
    rate_limit_per_minute: int | None = None
    auth_mode: str | None = None
    credential_profile_id: int | None = None
    test_identities: list[RuntimeIdentityRequest] | None = None
    login_url: str | None = None
    login_flow: list[dict[str, Any]] | None = None
    login_validation: dict[str, Any] | None = None


def _payload(model: BaseModel, exclude_unset: bool = False) -> dict[str, Any]:
    if hasattr(model, "model_dump"):
        return model.model_dump(exclude_unset=exclude_unset)
    return model.dict(exclude_unset=exclude_unset)


@router.get("")
def list_runtime_profiles(
    project_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    require_runtime_profile_project_access(
        db,
        user,
        project_id,
        min_role="viewer",
    )
    profiles = (
        db.query(ProjectRuntimeProfile)
        .filter_by(project_id=project_id)
        .order_by(
            ProjectRuntimeProfile.is_default.desc(),
            ProjectRuntimeProfile.name.asc(),
        )
        .all()
    )
    return [runtime_profile_to_dict(profile) for profile in profiles]


@router.post("")
def create_project_runtime_profile(
    project_id: int,
    body: ProjectRuntimeProfileRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    profile = create_runtime_profile(db, project_id, _payload(body), user)
    audit_logger.log(
        action="project_runtime_profile.create",
        user=user,
        resource_type="project_runtime_profile",
        resource_id=str(profile.id),
        details={"project_id": project_id, "name": profile.name},
    )
    return runtime_profile_to_dict(profile)


@router.post("/validate")
def validate_project_runtime_profile(
    project_id: int,
    body: ProjectRuntimeProfileRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return validate_runtime_profile_payload(
        db,
        project_id,
        _payload(body),
        user,
    )


@router.post("/{profile_id}/validate")
def validate_existing_project_runtime_profile(
    project_id: int,
    profile_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    profile = get_runtime_profile(db, project_id, profile_id)
    return validate_runtime_profile_payload(
        db,
        project_id,
        runtime_profile_to_dict(profile),
        user,
    )


@router.get("/{profile_id}")
def get_project_runtime_profile(
    project_id: int,
    profile_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    require_runtime_profile_project_access(
        db,
        user,
        project_id,
        min_role="viewer",
    )
    return runtime_profile_to_dict(
        get_runtime_profile(db, project_id, profile_id)
    )


@router.put("/{profile_id}")
def update_project_runtime_profile(
    project_id: int,
    profile_id: int,
    body: ProjectRuntimeProfilePatch,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    profile = update_runtime_profile(
        db,
        project_id,
        profile_id,
        _payload(body, exclude_unset=True),
        user,
    )
    audit_logger.log(
        action="project_runtime_profile.update",
        user=user,
        resource_type="project_runtime_profile",
        resource_id=str(profile.id),
        details={"project_id": project_id, "name": profile.name},
    )
    return runtime_profile_to_dict(profile)


@router.delete("/{profile_id}")
def delete_project_runtime_profile(
    project_id: int,
    profile_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    delete_runtime_profile(db, project_id, profile_id, user)
    audit_logger.log(
        action="project_runtime_profile.delete",
        user=user,
        resource_type="project_runtime_profile",
        resource_id=str(profile_id),
        details={"project_id": project_id},
    )
    return {"ok": True}
