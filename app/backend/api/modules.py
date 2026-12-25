"""Module permission APIs."""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, require_role
from backend.core.database import get_db
from backend.core.module_permissions import (
    MODULE_DEFINITIONS,
    get_user_module_roles,
    is_module_restricted_user,
    validate_module_key,
    validate_module_role,
)
from backend.db.models import (
    ModulePermissionGroup,
    ModulePermissionGroupMember,
    ModulePermissionGroupModule,
    User,
)

router = APIRouter(prefix="/api/modules", tags=["modules"])


class ModuleAssignment(BaseModel):
    module_key: str
    role: str


class PermissionGroupCreate(BaseModel):
    name: str
    description: str | None = None
    modules: list[ModuleAssignment] = Field(default_factory=list)
    member_user_ids: list[int] = Field(default_factory=list)


class PermissionGroupUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    modules: list[ModuleAssignment] | None = None
    member_user_ids: list[int] | None = None


def _dt(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _group_to_dict(group: ModulePermissionGroup) -> dict:
    modules = sorted(group.modules, key=lambda item: item.module_key)
    members = sorted(group.members, key=lambda item: item.user_id)
    return {
        "id": group.id,
        "name": group.name,
        "description": group.description,
        "modules": [
            {
                "module_key": module.module_key,
                "role": module.role,
            }
            for module in modules
        ],
        "members": [
            {
                "user_id": member.user_id,
                "username": member.user.username if member.user else None,
                "created_at": _dt(member.created_at),
            }
            for member in members
        ],
        "created_at": _dt(group.created_at),
        "updated_at": _dt(group.updated_at),
    }


def _validate_modules(
    assignments: list[ModuleAssignment],
) -> list[ModuleAssignment]:
    seen: set[str] = set()
    for assignment in assignments:
        validate_module_key(assignment.module_key)
        validate_module_role(assignment.role)
        if assignment.module_key in seen:
            raise HTTPException(
                status_code=400,
                detail="Duplicate module assignment",
            )
        seen.add(assignment.module_key)
    return assignments


def _validate_member_user_ids(
    db: Session,
    user_ids: list[int],
) -> list[int]:
    unique_user_ids = sorted(set(user_ids))
    if not unique_user_ids:
        return []

    users = db.query(User.id, User.role).filter(User.id.in_(unique_user_ids)).all()
    existing_user_ids = {user_id for (user_id, _role) in users}
    missing_user_ids = [
        user_id
        for user_id in unique_user_ids
        if user_id not in existing_user_ids
    ]
    if missing_user_ids:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown user ids: {missing_user_ids}",
        )
    admin_user_ids = [
        user_id
        for (user_id, role) in users
        if role == "admin"
    ]
    if admin_user_ids:
        raise HTTPException(
            status_code=400,
            detail=f"Module permission groups cannot include admin users: {admin_user_ids}",
        )
    return unique_user_ids


def _replace_modules(
    group: ModulePermissionGroup,
    assignments: list[ModuleAssignment],
) -> None:
    existing_by_key = {
        module.module_key: module
        for module in group.modules
    }
    target_keys = {
        assignment.module_key
        for assignment in assignments
    }

    for module in list(group.modules):
        if module.module_key not in target_keys:
            group.modules.remove(module)

    for assignment in assignments:
        existing = existing_by_key.get(assignment.module_key)
        if existing:
            existing.role = assignment.role
            continue
        group.modules.append(
            ModulePermissionGroupModule(
                module_key=assignment.module_key,
                role=assignment.role,
            )
        )


def _replace_members(
    group: ModulePermissionGroup,
    user_ids: list[int],
) -> None:
    existing_by_user_id = {
        member.user_id: member
        for member in group.members
    }
    target_user_ids = set(user_ids)

    for member in list(group.members):
        if member.user_id not in target_user_ids:
            group.members.remove(member)

    for user_id in user_ids:
        if user_id in existing_by_user_id:
            continue
        group.members.append(ModulePermissionGroupMember(user_id=user_id))


@router.get("/me")
def get_my_module_roles(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return {
        "roles": get_user_module_roles(db, user),
        "restricted": is_module_restricted_user(db, user),
        "modules": MODULE_DEFINITIONS,
    }


@router.get("/permission-groups")
def list_permission_groups(
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("admin")),
):
    groups = (
        db.query(ModulePermissionGroup)
        .order_by(ModulePermissionGroup.name)
        .all()
    )
    return [_group_to_dict(group) for group in groups]


@router.post("/permission-groups")
def create_permission_group(
    body: PermissionGroupCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    existing = (
        db.query(ModulePermissionGroup)
        .filter_by(name=body.name)
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"Permission group '{body.name}' already exists",
        )

    assignments = _validate_modules(body.modules)
    user_ids = _validate_member_user_ids(db, body.member_user_ids)

    group = ModulePermissionGroup(
        name=body.name,
        description=body.description,
        created_by=user.id,
    )
    _replace_modules(group, assignments)
    _replace_members(group, user_ids)
    db.add(group)
    db.commit()
    db.refresh(group)
    return _group_to_dict(group)


@router.put("/permission-groups/{group_id}")
def update_permission_group(
    group_id: int,
    body: PermissionGroupUpdate,
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("admin")),
):
    group = db.query(ModulePermissionGroup).filter_by(id=group_id).first()
    if not group:
        raise HTTPException(
            status_code=404,
            detail="Permission group not found",
        )

    provided_fields = body.model_fields_set

    if body.name is not None:
        existing = (
            db.query(ModulePermissionGroup)
            .filter(
                ModulePermissionGroup.name == body.name,
                ModulePermissionGroup.id != group.id,
            )
            .first()
        )
        if existing:
            raise HTTPException(
                status_code=409,
                detail=f"Permission group '{body.name}' already exists",
            )

    assignments = None
    if body.modules is not None:
        assignments = _validate_modules(body.modules)

    user_ids = None
    if body.member_user_ids is not None:
        user_ids = _validate_member_user_ids(db, body.member_user_ids)

    if body.name is not None:
        group.name = body.name
    if "description" in provided_fields:
        group.description = body.description
    if assignments is not None:
        _replace_modules(group, assignments)
    if user_ids is not None:
        _replace_members(group, user_ids)
    group.updated_at = datetime.utcnow()

    db.commit()
    db.refresh(group)
    return _group_to_dict(group)


@router.delete("/permission-groups/{group_id}")
def delete_permission_group(
    group_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("admin")),
):
    group = db.query(ModulePermissionGroup).filter_by(id=group_id).first()
    if not group:
        raise HTTPException(
            status_code=404,
            detail="Permission group not found",
        )

    db.delete(group)
    db.commit()
    return {"message": "Deleted"}
