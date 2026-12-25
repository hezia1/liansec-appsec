"""Module-level permission helpers."""

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.database import get_db
from backend.db.models import (
    ModulePermissionGroupMember,
    ModulePermissionGroupModule,
    Project,
    ProjectMember,
    User,
)

MODULE_DEFINITIONS = {
    "ai_assistant": {"label": "AI Assistant", "path": "/"},
    "dashboard": {"label": "Dashboard", "path": "/dashboard"},
    "projects": {"label": "Projects", "path": "/projects"},
    "groups": {"label": "Groups", "path": "/groups"},
    "scans": {"label": "Scans", "path": "/scans"},
    "agent_scan": {"label": "Agent Scan", "path": "/agent-scan"},
    "skills": {"label": "Skills", "path": "/skills"},
    "reports": {"label": "Reports", "path": "/reports"},
    "src_reports": {"label": "SRC Reports", "path": "/src-reports"},
    "vuln_tests": {"label": "渗透测试", "path": "/pentest"},
    "api_guide": {"label": "API Guide", "path": "/api-guide"},
}

MODULE_ROLE_RANK = {
    "module_viewer": 0,
    "module_user": 1,
    "module_admin": 2,
}


def is_valid_module_key(module_key: str) -> bool:
    return module_key in MODULE_DEFINITIONS


def is_valid_module_role(role: str) -> bool:
    return role in MODULE_ROLE_RANK


def validate_module_key(module_key: str) -> str:
    if not is_valid_module_key(module_key):
        raise HTTPException(status_code=400, detail="Unknown module key")
    return module_key


def validate_module_role(role: str) -> str:
    if not is_valid_module_role(role):
        raise HTTPException(status_code=400, detail="Invalid module role")
    return role


def user_has_module_groups(db: Session, user: User) -> bool:
    return (
        db.query(ModulePermissionGroupMember.id)
        .filter(ModulePermissionGroupMember.user_id == user.id)
        .first()
        is not None
    )


def get_user_module_roles(db: Session, user: User) -> dict[str, str]:
    if user.role == "admin":
        return {
            module_key: "module_admin"
            for module_key in MODULE_DEFINITIONS
        }

    rows = (
        db.query(
            ModulePermissionGroupModule.module_key,
            ModulePermissionGroupModule.role,
        )
        .join(
            ModulePermissionGroupMember,
            ModulePermissionGroupMember.group_id
            == ModulePermissionGroupModule.group_id,
        )
        .filter(ModulePermissionGroupMember.user_id == user.id)
        .all()
    )

    roles: dict[str, str] = {}
    for module_key, role in rows:
        if (
            not is_valid_module_key(module_key)
            or not is_valid_module_role(role)
        ):
            continue
        current = roles.get(module_key)
        if (
            current is None
            or MODULE_ROLE_RANK[role] > MODULE_ROLE_RANK[current]
        ):
            roles[module_key] = role
    return roles


def get_user_module_role(
    db: Session,
    user: User,
    module_key: str,
) -> str | None:
    validate_module_key(module_key)
    return get_user_module_roles(db, user).get(module_key)


def is_module_restricted_user(db: Session, user: User) -> bool:
    return user.role != "admin" and user_has_module_groups(db, user)


def has_module_access(db: Session, user: User, module_key: str) -> bool:
    validate_module_key(module_key)
    if user.role == "admin":
        return True
    if not user_has_module_groups(db, user):
        return True
    return module_key in get_user_module_roles(db, user)


def has_module_admin(db: Session, user: User, module_key: str) -> bool:
    validate_module_key(module_key)
    if user.role == "admin":
        return True
    return get_user_module_role(db, user, module_key) == "module_admin"


def has_module_write_access(db: Session, user: User, module_key: str) -> bool:
    """Preserve unrestricted users; a restricted module viewer is read-only."""
    validate_module_key(module_key)
    if user.role == "admin" or not user_has_module_groups(db, user):
        return True
    return get_user_module_role(db, user, module_key) in {"module_user", "module_admin"}


def require_module_write_access(db: Session, user: User, module_key: str) -> None:
    if not has_module_write_access(db, user, module_key):
        raise HTTPException(status_code=403, detail="Module write role required")


def require_module_http_access(module_key: str):
    """For routers already using JWT/owner-user authentication on every route."""
    validate_module_key(module_key)

    def checker(request: Request, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
        if not has_module_access(db, user, module_key):
            raise HTTPException(status_code=403, detail="No access to this module")
        if request.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
            require_module_write_access(db, user, module_key)
        return user

    return checker


def require_module_access(module_key: str):
    validate_module_key(module_key)

    def checker(
        db: Session = Depends(get_db),
        user: User = Depends(get_current_user),
    ) -> User:
        if not has_module_access(db, user, module_key):
            raise HTTPException(
                status_code=403,
                detail="No access to this module",
            )
        return user

    return checker


def require_module_admin(module_key: str):
    validate_module_key(module_key)

    def checker(
        db: Session = Depends(get_db),
        user: User = Depends(get_current_user),
    ) -> User:
        if not has_module_admin(db, user, module_key):
            raise HTTPException(
                status_code=403,
                detail="Module admin role required",
            )
        return user

    return checker


def get_user_project_ids_for_module(
    db: Session,
    user: User,
    module_key: str,
) -> list[int]:
    validate_module_key(module_key)
    if has_module_admin(db, user, module_key):
        return [
            project_id
            for (project_id,) in (
                db.query(Project.id).filter_by(is_active=True).all()
            )
        ]
    if not has_module_access(db, user, module_key):
        return []

    return [
        project_id
        for (project_id,) in (
            db.query(ProjectMember.project_id)
            .join(Project, Project.id == ProjectMember.project_id)
            .filter(
                ProjectMember.user_id == user.id,
                Project.is_active.is_(True),
            )
            .all()
        )
    ]
