"""Shared Skills module permission helpers."""

from fastapi import HTTPException
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.core.module_permissions import (
    get_user_module_role,
    has_module_access,
    has_module_admin,
    is_module_restricted_user,
)
from backend.db.models import SkillMapping, User

SKILLS_MODULE = "skills"


def check_skill_owner(skill: SkillMapping, user: User) -> None:
    """Raise 403 if user is not the skill creator and not admin."""
    if user.role == "admin":
        return
    if skill.created_by is None or skill.created_by != user.id:
        raise HTTPException(
            status_code=403,
            detail="Only the skill creator or admin can modify this skill",
        )


def require_skills_module_access(db: Session, user: User) -> None:
    if not has_module_access(db, user, SKILLS_MODULE):
        raise HTTPException(
            status_code=403,
            detail="No access to Skills module",
        )


def is_legacy_unrestricted_user(db: Session, user: User) -> bool:
    return user.role != "admin" and not is_module_restricted_user(db, user)


def is_skills_writer(db: Session, user: User) -> bool:
    if user.role == "admin" or is_legacy_unrestricted_user(db, user):
        return True
    role = get_user_module_role(db, user, SKILLS_MODULE)
    return role in ("module_user", "module_admin")


def require_skills_write_access(db: Session, user: User) -> None:
    require_skills_module_access(db, user)
    if not is_skills_writer(db, user):
        raise HTTPException(
            status_code=403,
            detail="Skills module write role required",
        )


def can_manage_any_skill(db: Session, user: User) -> bool:
    return user.role == "admin" or has_module_admin(db, user, SKILLS_MODULE)


def apply_skill_visibility(query, db: Session, user: User):
    require_skills_module_access(db, user)
    if (
        can_manage_any_skill(db, user)
        or is_legacy_unrestricted_user(db, user)
    ):
        return query
    return query.filter(
        or_(
            SkillMapping.is_bundled.is_(True),
            SkillMapping.created_by == user.id,
        )
    )


def check_skill_read_access(
    db: Session,
    user: User,
    skill: SkillMapping,
) -> None:
    require_skills_module_access(db, user)
    if (
        can_manage_any_skill(db, user)
        or is_legacy_unrestricted_user(db, user)
    ):
        return
    if getattr(skill, "is_bundled", False) or skill.created_by == user.id:
        return
    raise HTTPException(status_code=403, detail="No access to this skill")


def check_skill_manage_access(
    db: Session,
    user: User,
    skill: SkillMapping,
) -> None:
    require_skills_write_access(db, user)
    if can_manage_any_skill(db, user):
        return
    check_skill_owner(skill, user)
