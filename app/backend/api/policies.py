"""Scan policy management API."""

import logging
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, get_user_project_ids, require_project_role
from backend.core.audit import audit_logger
from backend.core.module_permissions import require_module_http_access
from backend.core.database import get_db
from backend.db.models import ScanPolicy, User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/projects/{project_id}/policy", tags=["policies"], dependencies=[Depends(require_module_http_access("projects"))])

ScanPolicyMode = Literal["auto", "on", "off"]


class PolicyUpdate(BaseModel):
    enable_sca: bool | None = None
    enable_sca_mode: ScanPolicyMode | None = None
    enable_ai_scan: bool | None = None
    enable_sca_denoise: bool | None = None
    enable_container_iac: ScanPolicyMode | None = None
    enable_container_iac_ai: bool | None = None
    container_iac_disabled_tools: list[str] | None = None
    container_iac_skill_mode: Literal[
        "auto_append", "auto_only", "manual_only", "disabled"
    ] | None = None
    container_iac_skill_overrides: list[str] | None = None
    container_iac_disabled_default_skills: list[str] | None = None
    severity_threshold: str | None = None
    auto_comment: bool | None = None
    skill_override: str | None = None
    max_findings_before_block: int | None = None
    branch_include: str | None = None
    branch_exclude: str | None = None


# Default policy values
_DEFAULTS = {
    "enable_sca": True,
    "enable_sca_mode": "auto",
    "enable_ai_scan": True,
    "enable_sca_denoise": True,
    "enable_container_iac": "auto",
    "enable_container_iac_ai": True,
    "container_iac_disabled_tools": [],
    "container_iac_skill_mode": None,
    "container_iac_skill_overrides": [],
    "container_iac_disabled_default_skills": [],
    "severity_threshold": None,
    "auto_comment": True,
    "skill_override": None,
    "max_findings_before_block": None,
}


@router.get("")
async def get_policy(
    project_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get scan policy for a project (or defaults if none set)."""
    _check_access(db, user, project_id)

    policy = db.query(ScanPolicy).filter_by(project_id=project_id).first()
    if not policy:
        return {"project_id": project_id, **_DEFAULTS}

    return _policy_to_dict(policy)


@router.put("")
async def set_policy(
    project_id: int,
    req: PolicyUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Create or update scan policy for a project. Requires editor role."""
    require_project_role(db, user, project_id, min_role="editor")

    if req.container_iac_skill_overrides is not None:
        from backend.services.container_iac.skill_selection import (
            validate_container_iac_override_access,
        )

        try:
            req.container_iac_skill_overrides = (
                validate_container_iac_override_access(
                    db,
                    user,
                    req.container_iac_skill_overrides,
                )
            )
        except ValueError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    if req.severity_threshold and req.severity_threshold.upper() not in (
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
    ):
        raise HTTPException(
            status_code=400,
            detail="severity_threshold must be CRITICAL/HIGH/MEDIUM/LOW",
        )

    policy = db.query(ScanPolicy).filter_by(project_id=project_id).first()
    if not policy:
        policy = ScanPolicy(project_id=project_id)
        db.add(policy)

    for field, value in req.model_dump(exclude_unset=True).items():
        if field == "severity_threshold" and value:
            setattr(policy, field, value.upper())
        else:
            setattr(policy, field, value)

    policy.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(policy)

    audit_logger.log(
        action="policy.update",
        user=user,
        resource_type="project",
        resource_id=str(project_id),
        details={"fields": list(req.model_dump(exclude_unset=True).keys())},
    )

    return _policy_to_dict(policy)


def _check_access(db, user, project_id):
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")


def _policy_to_dict(p: ScanPolicy) -> dict:
    return {
        "id": p.id,
        "project_id": p.project_id,
        "enable_sca": (
            p.enable_sca if p.enable_sca is not None else _DEFAULTS["enable_sca"]
        ),
        "enable_sca_mode": p.enable_sca_mode or _DEFAULTS["enable_sca_mode"],
        "enable_ai_scan": (
            p.enable_ai_scan
            if p.enable_ai_scan is not None
            else _DEFAULTS["enable_ai_scan"]
        ),
        "enable_sca_denoise": (
            p.enable_sca_denoise
            if p.enable_sca_denoise is not None
            else _DEFAULTS["enable_sca_denoise"]
        ),
        "enable_container_iac": p.enable_container_iac or _DEFAULTS["enable_container_iac"],
        "enable_container_iac_ai": (
            p.enable_container_iac_ai
            if p.enable_container_iac_ai is not None
            else _DEFAULTS["enable_container_iac_ai"]
        ),
        "container_iac_disabled_tools": p.container_iac_disabled_tools or [],
        "container_iac_skill_mode": p.container_iac_skill_mode,
        "container_iac_skill_overrides": p.container_iac_skill_overrides or [],
        "container_iac_disabled_default_skills": p.container_iac_disabled_default_skills or [],
        "severity_threshold": p.severity_threshold,
        "auto_comment": p.auto_comment if p.auto_comment is not None else _DEFAULTS["auto_comment"],
        "skill_override": p.skill_override,
        "max_findings_before_block": p.max_findings_before_block,
        "branch_include": p.branch_include,
        "branch_exclude": p.branch_exclude,
        "created_at": p.created_at.isoformat() if p.created_at else None,
        "updated_at": p.updated_at.isoformat() if p.updated_at else None,
    }
