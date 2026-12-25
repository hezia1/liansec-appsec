"""Skill creation API — trigger async skill creation via Claude Agent SDK."""

import logging
from datetime import datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.api.skill_metadata import validate_skill_metadata as _validate_creation_metadata
from backend.core.auth import get_current_user
from backend.core.audit import audit_logger
from backend.core.database import get_db
from backend.core.license_entitlements import LicenseBlocked, require_entitlement
from backend.core.license_errors import as_http_exception
from backend.core.module_permissions import (
    get_user_module_role,
    has_module_access,
    has_module_admin,
    is_module_restricted_user,
)
from backend.db.models import SkillCreationTask, User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/skills", tags=["skills"])
SKILLS_MODULE = "skills"


def _require_skills_module_access(db: Session, user: User) -> None:
    if not has_module_access(db, user, SKILLS_MODULE):
        raise HTTPException(
            status_code=403,
            detail="No access to Skills module",
        )


def _is_legacy_unrestricted_user(db: Session, user: User) -> bool:
    return user.role != "admin" and not is_module_restricted_user(db, user)


def _is_skills_writer(db: Session, user: User) -> bool:
    if user.role == "admin" or _is_legacy_unrestricted_user(db, user):
        return True
    role = get_user_module_role(db, user, SKILLS_MODULE)
    return role in ("module_user", "module_admin")


def _require_skills_write_access(db: Session, user: User) -> None:
    _require_skills_module_access(db, user)
    if not _is_skills_writer(db, user):
        raise HTTPException(
            status_code=403,
            detail="Skills module write role required",
        )


def _can_manage_any_skill_creation_task(db: Session, user: User) -> bool:
    return user.role == "admin" or has_module_admin(db, user, SKILLS_MODULE)


def _apply_creation_task_visibility(query, db: Session, user: User):
    _require_skills_module_access(db, user)
    if (
        _can_manage_any_skill_creation_task(db, user)
        or _is_legacy_unrestricted_user(db, user)
    ):
        return query
    return query.filter(SkillCreationTask.created_by == user.id)


def _check_creation_task_read_access(
    db: Session,
    user: User,
    task: SkillCreationTask,
) -> None:
    _require_skills_module_access(db, user)
    if (
        _can_manage_any_skill_creation_task(db, user)
        or _is_legacy_unrestricted_user(db, user)
        or task.created_by == user.id
    ):
        return
    raise HTTPException(
        status_code=403,
        detail="No access to this creation task",
    )


def _check_creation_task_cancel_access(
    db: Session,
    user: User,
    task: SkillCreationTask,
) -> None:
    _require_skills_write_access(db, user)
    if (
        _can_manage_any_skill_creation_task(db, user)
        or task.created_by == user.id
    ):
        return
    raise HTTPException(
        status_code=403,
        detail="Not authorized to cancel this task",
    )


def _metadata_list(
    field_name: str,
    values: list[str] | None,
    default: list[str],
) -> list[str]:
    if values is None:
        return list(default)
    if not values:
        raise HTTPException(
            status_code=400,
            detail=f"{field_name} must include at least one value",
        )
    return values


class SkillCreateRequest(BaseModel):
    name: str
    mode: str = "generic"  # generic | project
    language: str | None = None
    framework: str | None = None
    project_docs: str | None = None
    doc_urls: list[str] | None = None  # URLs for Claude to fetch incrementally
    project_id: int | None = None  # F2: link skill to project for auto graph build
    purposes: list[str] | None = None
    categories: list[str] | None = None
    agent_target_types: list[str] | None = None
    tags: list[str] | None = None


@router.post("/create")
async def create_skill(
    req: SkillCreateRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Start async skill creation."""
    import json
    _require_skills_write_access(db, user)
    purposes = _metadata_list("purposes", req.purposes, ["sast_review"])
    categories = _metadata_list("categories", req.categories, ["sast"])
    agent_target_types = req.agent_target_types or []
    _validate_creation_metadata(purposes, categories, agent_target_types)
    try:
        require_entitlement(
            db,
            "sast",
            context={
                "entry_point": "skill_creation",
                "project_id": req.project_id,
            },
        )
    except LicenseBlocked as exc:
        raise as_http_exception(exc)

    task = SkillCreationTask(
        name=req.name,
        mode=req.mode,
        config_json=json.dumps(req.model_dump()),
        requested_purposes=json.dumps(purposes),
        requested_categories=json.dumps(categories),
        requested_agent_target_types=json.dumps(agent_target_types),
        requested_tags=json.dumps(req.tags or []),
        status="pending",
        created_by=user.id,
    )
    db.add(task)
    db.commit()
    db.refresh(task)

    from backend.core.task_dispatcher import dispatch_skill_creation
    result = dispatch_skill_creation(
        task.id,
        req.model_dump(),
        background_tasks=background_tasks,
    )

    if result.get("celery_task_id"):
        task.celery_task_id = result["celery_task_id"]
        db.commit()

    audit_logger.log(
        action="skill.create",
        user=user,
        resource_type="skill",
        resource_id=str(task.id),
        details={"name": req.name, "mode": req.mode},
    )

    return {
        "id": task.id,
        "status": task.status,
        "dispatcher": result.get("dispatcher"),
    }


@router.get("/creation-tasks")
async def list_creation_tasks(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """List all creation tasks (most recent first, max 20)."""
    tasks = (
        _apply_creation_task_visibility(
            db.query(SkillCreationTask),
            db,
            user,
        )
        .order_by(SkillCreationTask.id.desc())
        .limit(20)
        .all()
    )
    return [_task_to_dict(t) for t in tasks]


@router.get("/create/{task_id}")
async def get_skill_creation_status(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Poll skill creation task status."""
    task = db.query(SkillCreationTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Creation task not found")
    _check_creation_task_read_access(db, user, task)

    return _task_to_dict(task)


@router.post("/create/{task_id}/cancel")
async def cancel_skill_creation(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Cancel a pending or running skill creation task."""
    task = db.query(SkillCreationTask).filter_by(id=task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Creation task not found")

    _check_creation_task_cancel_access(db, user, task)

    if task.status not in ("pending", "running"):
        raise HTTPException(status_code=400, detail=f"Cannot cancel task in {task.status} status")

    if task.celery_task_id:
        try:
            from backend.core.celery_app import celery_app
            celery_app.control.revoke(task.celery_task_id, terminate=True, signal="SIGTERM")
        except Exception as e:
            logger.warning(f"Failed to revoke Celery task: {e}")

    task.status = "cancelled"
    task.completed_at = datetime.utcnow()
    task.error_message = "Cancelled by user"
    db.commit()

    audit_logger.log(action="skill.cancel", user=user, resource_type="skill", resource_id=str(task_id))

    return {"id": task.id, "status": "cancelled"}


def _task_to_dict(task: SkillCreationTask) -> dict:
    return {
        "id": task.id,
        "name": task.name,
        "created_by": task.created_by,
        "mode": task.mode,
        "status": task.status,
        "result_skill_name": task.result_skill_name,
        "error_message": task.error_message,
        "created_at": task.created_at.isoformat() if task.created_at else None,
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
    }
