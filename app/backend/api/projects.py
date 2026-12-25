"""Project management API endpoints."""

import hashlib
import json
import logging
import os
import secrets
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.audit import audit_logger
from backend.core.database import get_db
from backend.core.license_entitlements import check_platform_project_limit, require_entitlement
from backend.core.license_errors import LicenseBlocked, as_http_exception
from backend.core.module_permissions import (
    require_module_write_access,
    get_user_project_ids_for_module,
    has_module_access,
    has_module_admin,
    is_module_restricted_user,
)
from backend.core.redact import redact_text
from backend.db.models import (
    BountyScoringRuleVersion,
    Project,
    ProjectSkill,
    ProjectMember,
    ProjectApiKey,
    SkillMapping,
    User,
    ProjectVulnerability,
)
from backend.services.workspace_source import (
    can_use_local_workspace_fallback,
    preserve_graph_dir,
    write_source_upload_marker,
)
from backend.services.archive_safety import (
    UnsafeArchivePath,
    extract_zip_safely,
    safe_join,
)
from backend.services.project_deletion import (
    ActiveProjectWorkError,
    hard_delete_project,
    result_to_dict,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/projects", tags=["projects"])


class ProjectCreate(BaseModel):
    name: str
    project_type: str = "source"  # source / vendor
    vendor_name: str | None = None
    repo_url: str | None = None
    language: str | None = None
    framework: str | None = None
    local_path: str | None = None
    git_platform: str = "bitbucket"
    bitbucket_project: str | None = None
    bitbucket_repo: str | None = None
    gitlab_project_id: int | None = None
    gitlab_path: str | None = None
    github_owner: str | None = None
    github_repo: str | None = None
    total_bounty: float | None = None
    bounty_currency: str | None = None
    bounty_rule_version_id: int | None = None


class ProjectUpdate(BaseModel):
    name: str | None = None
    project_type: str | None = None
    vendor_name: str | None = None
    repo_url: str | None = None
    language: str | None = None
    framework: str | None = None
    local_path: str | None = None
    is_active: bool | None = None
    git_platform: str | None = None
    bitbucket_project: str | None = None
    bitbucket_repo: str | None = None
    gitlab_project_id: int | None = None
    gitlab_path: str | None = None
    github_owner: str | None = None
    github_repo: str | None = None
    # Deploy config (Phase 2)
    dockerfile_path: str | None = None
    dockerfile_content: str | None = None
    build_context: str | None = None
    expose_port: int | None = None
    deploy_env_vars: str | None = None  # JSON string
    health_check_path: str | None = None
    deploy_docs_path: str | None = None
    total_bounty: float | None = None
    bounty_currency: str | None = None
    bounty_rule_version_id: int | None = None


class SkillAssociation(BaseModel):
    skill_id: int
    is_primary: bool = False
    priority: int = 1


class MemberAdd(BaseModel):
    user_id: int
    role: str = "viewer"  # owner / editor / viewer


class ApiKeyCreate(BaseModel):
    name: str
    expires_days: int | None = None  # None = never expires


class ProjectFactUpsertRequest(BaseModel):
    fact_key: str = Field(
        ...,
        min_length=1,
        max_length=255,
        pattern=r"^[^/]+$",
    )
    category: str = Field("note", min_length=1, max_length=32)
    summary: str | None = Field(None, max_length=500)
    body: str | None = Field(None, max_length=4000)
    confidence: str = Field("tentative", min_length=1, max_length=32)
    pinned: bool = False
    related_vulnerability_id: int | None = None


class ProjectFactDeprecateRequest(BaseModel):
    reason: str | None = Field(None, max_length=4000)


class ProjectFactEdgeRequest(BaseModel):
    source_fact_key: str = Field(
        ...,
        min_length=1,
        max_length=255,
        pattern=r"^[^/]+$",
    )
    target_fact_key: str = Field(
        ...,
        min_length=1,
        max_length=255,
        pattern=r"^[^/]+$",
    )
    edge_type: str = Field("leads_to", min_length=1, max_length=32)
    confidence: str = Field("confirmed", min_length=1, max_length=32)


class ProjectFactStrategySeedRequest(BaseModel):
    asset_key: str = Field(
        ...,
        min_length=1,
        max_length=255,
        pattern=r"^[^/]+$",
    )
    vulnerability_key: str = Field(
        ...,
        min_length=1,
        max_length=255,
        pattern=r"^[^/]+$",
    )
    objective: str = Field(..., min_length=1, max_length=500)


# --- Helper ---

def _check_project_access(db: Session, user: User, project_id: int, min_role: str = "viewer") -> Project:
    """Check project exists and user has access. Returns project."""
    project = db.query(Project).filter_by(id=project_id, is_active=True).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    if not has_module_access(db, user, "projects"):
        raise HTTPException(status_code=403, detail="No access to Projects module")

    if min_role in {"editor", "owner", "user"}:
        require_module_write_access(db, user, "projects")
    if user.role == "admin" or has_module_admin(db, user, "projects"):
        return project

    membership = db.query(ProjectMember).filter_by(user_id=user.id, project_id=project_id).first()
    if not membership:
        raise HTTPException(status_code=403, detail="No access to this project")

    role_hierarchy = {"owner": 3, "editor": 2, "viewer": 1}
    if role_hierarchy.get(membership.role, 0) < role_hierarchy.get(min_role, 0):
        raise HTTPException(status_code=403, detail=f"Requires at least '{min_role}' role on this project")

    return project


def _require_sast_entitlement(db: Session, project_id: int, entry_point: str) -> None:
    try:
        require_entitlement(
            db,
            "sast",
            context={"entry_point": entry_point, "project_id": project_id},
        )
    except LicenseBlocked as exc:
        raise as_http_exception(exc)


def _validate_active_bounty_rule_version(db: Session, version_id: int) -> None:
    version = (
        db.query(BountyScoringRuleVersion)
        .filter_by(id=version_id, status="active")
        .first()
    )
    if not version:
        raise HTTPException(
            status_code=400,
            detail="Bounty rule version must exist and be active",
        )


def _safe_audit_value(value) -> str:
    return redact_text(str(value or ""))[:255]


# --- Project CRUD ---

@router.get("")
def list_projects(
    group_id: int | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """List projects visible to the current user."""
    if not has_module_access(db, user, "projects"):
        raise HTTPException(status_code=403, detail="No access to Projects module")
    accessible_ids = get_user_project_ids_for_module(db, user, "projects")
    query = db.query(Project).filter(
        Project.is_active == True,
        Project.id.in_(accessible_ids),
    )
    if group_id:
        from backend.db.models import ProjectGroupMapping
        project_ids = [
            m.project_id
            for m in db.query(ProjectGroupMapping.project_id).filter_by(group_id=group_id).all()
        ]
        query = query.filter(Project.id.in_(project_ids))
    projects = query.all()
    return [_project_to_dict(p, db) for p in projects]


@router.post("")
def create_project(req: ProjectCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    if not has_module_access(db, user, "projects"):
        raise HTTPException(status_code=403, detail="No access to Projects module")
    if is_module_restricted_user(db, user) and not has_module_admin(
        db, user, "projects"
    ):
        raise HTTPException(
            status_code=403,
            detail="Project creation requires Projects module admin",
        )

    existing = db.query(Project).filter_by(name=req.name).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"Project '{req.name}' already exists")

    if req.bounty_rule_version_id is not None:
        _validate_active_bounty_rule_version(db, req.bounty_rule_version_id)

    try:
        check_platform_project_limit(
            db,
            requested_new=1,
            context={"entry_point": "project_create"},
        )
    except LicenseBlocked as exc:
        raise as_http_exception(exc)

    project = Project(**req.model_dump())
    db.add(project)
    db.commit()
    db.refresh(project)

    # Auto-add creator as owner
    membership = ProjectMember(project_id=project.id, user_id=user.id, role="owner")
    db.add(membership)
    db.commit()

    audit_logger.log(action="project.create", user=user, resource_type="project", resource_id=str(project.id), details={"name": req.name})

    return _project_to_dict(project, db)


@router.get("/{project_id}")
def get_project(project_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    project = _check_project_access(db, user, project_id)
    return _project_to_dict(project, db)


@router.put("/{project_id}")
def update_project(project_id: int, req: ProjectUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    project = _check_project_access(db, user, project_id, min_role="editor")

    changes = req.model_dump(exclude_unset=True)
    if (
        "bounty_rule_version_id" in changes
        and changes["bounty_rule_version_id"] is not None
    ):
        _validate_active_bounty_rule_version(
            db,
            changes["bounty_rule_version_id"],
        )
    for field, value in changes.items():
        setattr(project, field, value)
    db.commit()
    db.refresh(project)

    audit_logger.log(action="project.update", user=user, resource_type="project", resource_id=str(project_id), details={"fields": list(changes.keys())})

    return _project_to_dict(project, db)


@router.delete("/{project_id}")
def delete_project(
    project_id: int,
    hard_delete: bool = Query(False),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    project = _check_project_access(db, user, project_id, min_role="owner")
    if not hard_delete:
        project.is_active = False
        db.commit()

        audit_logger.log(
            action="project.delete",
            user=user,
            resource_type="project",
            resource_id=str(project_id),
            details={"name": _safe_audit_value(project.name), "hard_deleted": False},
        )

        return {"message": "Project deactivated", "hard_deleted": False}

    try:
        result = hard_delete_project(db, project)
        deleted_payload = result_to_dict(result)
    except ActiveProjectWorkError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception:
        db.rollback()
        raise

    audit_logger.log(
        action="project.hard_delete",
        user=user,
        resource_type="project",
        resource_id=str(project_id),
        details={
            "name": _safe_audit_value(result.project_name),
            "workspace_path": _safe_audit_value(result.workspace_path),
            "workspace_deleted": result.workspace_deleted,
            "warnings": [_safe_audit_value(warning) for warning in result.warnings],
            "db_rows": result.db_rows,
        },
    )

    return {
        "message": "Project permanently deleted",
        "hard_deleted": True,
        "deleted": deleted_payload,
        "warnings": result.warnings,
    }


# --- Project facts ---

@router.get("/{project_id}/facts")
def list_project_facts(
    project_id: int,
    category: str | None = Query(None),
    limit: int | None = Query(None, ge=1),
    page: int | None = Query(None, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    q: str | None = Query(None, max_length=200),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id)
    from backend.services.project_facts import fact_to_dict, list_facts, page_facts

    if page is not None:
        return page_facts(db, project_id, page=page, page_size=page_size,
                          category=category, search=q)

    facts = list_facts(db, project_id, category=category, limit=limit)
    return {"items": [fact_to_dict(fact) for fact in facts]}


@router.post("/{project_id}/facts")
def upsert_project_fact(
    project_id: int,
    req: ProjectFactUpsertRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id, min_role="editor")
    from backend.services.project_facts import fact_to_dict, upsert_fact

    try:
        fact = upsert_fact(
            db,
            project_id,
            req.fact_key,
            category=req.category,
            summary=req.summary,
            body=req.body,
            confidence=req.confidence,
            pinned=req.pinned,
            related_vulnerability_id=req.related_vulnerability_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(fact)
    audit_logger.log(
        action="project_fact.upsert",
        user=user,
        resource_type="project",
        resource_id=str(project_id),
        details={
            "fact_key": _safe_audit_value(fact.fact_key),
            "category": _safe_audit_value(fact.category),
        },
    )
    return fact_to_dict(fact)


@router.get("/{project_id}/facts/search")
def search_project_facts(
    project_id: int,
    q: str = Query(..., min_length=1, max_length=200),
    limit: int | None = Query(None, ge=1),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id)
    from backend.services.project_facts import fact_to_dict, search_facts

    facts = search_facts(db, project_id, q, limit=limit)
    return {"items": [fact_to_dict(fact) for fact in facts]}


@router.get("/{project_id}/facts/graph")
def get_project_fact_graph(
    project_id: int,
    limit: int | None = Query(None, ge=1),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id)
    from backend.services.project_facts import get_graph

    return get_graph(db, project_id, limit=limit)


@router.get("/{project_id}/facts/blackboard")
def get_project_fact_blackboard(
    project_id: int,
    limit: int | None = Query(None, ge=1),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id)
    from backend.services.project_facts import build_blackboard

    return build_blackboard(db, project_id, limit=limit)


@router.post("/{project_id}/facts/edges")
def add_project_fact_edge(
    project_id: int,
    req: ProjectFactEdgeRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id, min_role="editor")
    from backend.services.project_facts import add_edge

    try:
        edge = add_edge(
            db,
            project_id,
            req.source_fact_key,
            req.target_fact_key,
            edge_type=req.edge_type,
            confidence=req.confidence,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    audit_logger.log(
        action="project_fact.edge_upsert",
        user=user,
        resource_type="project",
        resource_id=str(project_id),
        details={
            "source_fact_key": _safe_audit_value(edge.source_fact_key),
            "target_fact_key": _safe_audit_value(edge.target_fact_key),
            "edge_type": _safe_audit_value(edge.edge_type),
        },
    )
    return {
        "source": edge.source_fact_key,
        "target": edge.target_fact_key,
        "type": edge.edge_type,
        "confidence": edge.confidence,
    }


@router.post("/{project_id}/facts/strategy-seed")
def seed_project_fact_strategy(
    project_id: int,
    req: ProjectFactStrategySeedRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id, min_role="editor")
    from backend.services.project_facts import seed_strategy

    try:
        result = seed_strategy(
            db,
            project_id,
            asset_key=req.asset_key,
            vulnerability_key=req.vulnerability_key,
            objective=req.objective,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    audit_logger.log(
        action="project_fact.strategy_seed",
        user=user,
        resource_type="project",
        resource_id=str(project_id),
        details={
            "created_fact_keys": [
                _safe_audit_value(key)
                for key in result["created_fact_keys"]
            ],
            "objective_key": _safe_audit_value(result["objective_key"]),
        },
    )
    return result


@router.get("/{project_id}/facts/{fact_key}")
def get_project_fact(
    project_id: int,
    fact_key: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id)
    from backend.services.project_facts import fact_to_dict, get_fact

    try:
        fact = get_fact(db, project_id, fact_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if fact is None:
        raise HTTPException(status_code=404, detail="Fact not found")
    return fact_to_dict(fact)


@router.post("/{project_id}/facts/{fact_key}/deprecate")
def deprecate_project_fact(
    project_id: int,
    fact_key: str,
    req: ProjectFactDeprecateRequest | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id, min_role="editor")
    from backend.services.project_facts import deprecate_fact, fact_to_dict

    try:
        fact = deprecate_fact(
            db,
            project_id,
            fact_key,
            reason=req.reason if req else None,
        )
    except ValueError as exc:
        status_code = 404 if str(exc) == "Fact not found" else 400
        raise HTTPException(status_code=status_code, detail=str(exc))
    db.commit()
    db.refresh(fact)
    audit_logger.log(
        action="project_fact.deprecate",
        user=user,
        resource_type="project",
        resource_id=str(project_id),
        details={"fact_key": _safe_audit_value(fact.fact_key)},
    )
    return fact_to_dict(fact)


@router.delete("/{project_id}/facts/{fact_key}")
def delete_project_fact(
    project_id: int,
    fact_key: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id, min_role="editor")
    from backend.services.project_facts import delete_fact

    try:
        deleted = delete_fact(db, project_id, fact_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not deleted:
        raise HTTPException(status_code=404, detail="Fact not found")
    db.commit()
    audit_logger.log(
        action="project_fact.delete",
        user=user,
        resource_type="project",
        resource_id=str(project_id),
        details={"fact_key": _safe_audit_value(fact_key)},
    )
    return {"message": "Fact deleted"}


# --- Skill association ---

@router.get("/{project_id}/skills")
def list_project_skills(project_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id)
    associations = db.query(ProjectSkill).filter_by(project_id=project_id).all()
    result = []
    for ps in associations:
        skill = db.query(SkillMapping).filter_by(id=ps.skill_id).first()
        if skill:
            result.append({
                "id": ps.id,
                "skill_id": skill.id,
                "skill_name": skill.skill_name,
                "display_name": skill.display_name,
                "is_primary": ps.is_primary,
                "priority": ps.priority,
            })
    return result


@router.post("/{project_id}/skills")
def associate_skill(project_id: int, req: SkillAssociation, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id, min_role="editor")
    _require_sast_entitlement(db, project_id, "project_skill_associate")

    skill = db.query(SkillMapping).filter_by(id=req.skill_id).first()
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")

    if req.is_primary:
        db.query(ProjectSkill).filter_by(project_id=project_id, is_primary=True).update({"is_primary": False})

    ps = ProjectSkill(project_id=project_id, skill_id=req.skill_id, is_primary=req.is_primary, priority=req.priority)
    db.add(ps)
    db.commit()

    audit_logger.log(action="project.skill_associate", user=user, resource_type="project", resource_id=str(project_id), details={"skill_id": req.skill_id})

    return {"message": "Skill associated"}


@router.put("/{project_id}/skills/{skill_id}/primary")
def set_primary_skill(project_id: int, skill_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id, min_role="editor")
    _require_sast_entitlement(db, project_id, "project_skill_primary")
    db.query(ProjectSkill).filter_by(project_id=project_id, is_primary=True).update({"is_primary": False})
    ps = db.query(ProjectSkill).filter_by(project_id=project_id, skill_id=skill_id).first()
    if not ps:
        raise HTTPException(status_code=404, detail="Association not found")
    ps.is_primary = True
    db.commit()
    return {"message": "Primary skill set"}


@router.delete("/{project_id}/skills/{skill_id}")
def disassociate_skill(project_id: int, skill_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id, min_role="editor")
    _require_sast_entitlement(db, project_id, "project_skill_disassociate")

    ps = db.query(ProjectSkill).filter_by(project_id=project_id, skill_id=skill_id).first()
    if not ps:
        raise HTTPException(status_code=404, detail="Association not found")
    db.delete(ps)
    db.commit()

    audit_logger.log(action="project.skill_disassociate", user=user, resource_type="project", resource_id=str(project_id), details={"skill_id": skill_id})

    return {"message": "Skill disassociated"}


# --- Member management ---

@router.get("/{project_id}/member-options")
def project_member_options(project_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id, min_role="owner")
    return [{"id": candidate.id, "username": candidate.username}
            for candidate in db.query(User).filter_by(is_active=True).order_by(User.username).all()]


@router.get("/{project_id}/skill-options")
def project_skill_options(project_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id, min_role="editor")
    from backend.services.skill_permissions import apply_skill_visibility
    query = db.query(SkillMapping)
    try:
        query = apply_skill_visibility(query, db, user)
    except HTTPException as exc:
        if exc.status_code != 403:
            raise
        query = query.filter((SkillMapping.is_bundled.is_(True)) | (SkillMapping.created_by == user.id))
    linked = {skill_id for (skill_id,) in db.query(ProjectSkill.skill_id).filter_by(project_id=project_id).all()}
    return [{"id": skill.id, "skill_name": skill.skill_name, "display_name": skill.display_name}
            for skill in query.filter_by(is_active=True).order_by(SkillMapping.skill_name).all()
            if skill.id not in linked]


@router.get("/{project_id}/members")
def list_members(project_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id)
    members = db.query(ProjectMember).filter_by(project_id=project_id).all()
    return [
        {
            "id": m.id,
            "user_id": m.user_id,
            "username": m.user.username if m.user else None,
            "role": m.role,
            "created_at": m.created_at.isoformat() if m.created_at else None,
        }
        for m in members
    ]


@router.post("/{project_id}/members")
def add_member(project_id: int, req: MemberAdd, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id, min_role="owner")

    if req.role not in ("owner", "editor", "viewer"):
        raise HTTPException(status_code=400, detail="Role must be 'owner', 'editor', or 'viewer'")

    target_user = db.query(User).filter_by(id=req.user_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")

    existing = db.query(ProjectMember).filter_by(project_id=project_id, user_id=req.user_id).first()
    if existing:
        existing.role = req.role
        db.commit()
        return {"message": "Member role updated"}

    member = ProjectMember(project_id=project_id, user_id=req.user_id, role=req.role)
    db.add(member)
    db.commit()

    audit_logger.log(action="project.member_add", user=user, resource_type="project", resource_id=str(project_id), details={"target_user_id": req.user_id, "role": req.role})

    return {"message": "Member added"}


@router.delete("/{project_id}/members/{member_id}")
def remove_member(project_id: int, member_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id, min_role="owner")

    member = db.query(ProjectMember).filter_by(id=member_id, project_id=project_id).first()
    if not member:
        raise HTTPException(status_code=404, detail="Member not found")

    audit_logger.log(action="project.member_remove", user=user, resource_type="project", resource_id=str(project_id), details={"member_id": member_id, "target_user_id": member.user_id})

    db.delete(member)
    db.commit()
    return {"message": "Member removed"}


# --- API Key management ---

@router.get("/{project_id}/api-keys")
def list_api_keys(project_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id, min_role="editor")

    from datetime import datetime
    keys = db.query(ProjectApiKey).filter_by(project_id=project_id).all()
    now = datetime.utcnow()
    return [
        {
            "id": k.id,
            "name": k.name,
            "is_active": k.is_active,
            "key_prefix": k.key_hash[:8] + "...",
            "expires_at": k.expires_at.isoformat() if k.expires_at else None,
            "is_expired": k.expires_at < now if k.expires_at else False,
            "created_by": k.created_by,
            "created_at": k.created_at.isoformat() if k.created_at else None,
        }
        for k in keys
    ]


@router.post("/{project_id}/api-keys")
def create_api_key(
    project_id: int,
    req: ApiKeyCreate,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id, min_role="owner")

    # Generate a random API key
    from datetime import timedelta
    raw_key = f"vxp_{secrets.token_urlsafe(32)}"
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()

    expires_at = None
    if req.expires_days and req.expires_days > 0:
        from datetime import datetime
        expires_at = datetime.utcnow() + timedelta(days=req.expires_days)

    api_key = ProjectApiKey(
        project_id=project_id, key_hash=key_hash, name=req.name,
        expires_at=expires_at, created_by=user.username, key_type="project",
    )
    db.add(api_key)
    db.commit()
    db.refresh(api_key)
    response.headers["Cache-Control"] = "no-store"

    audit_logger.log(action="apikey.create", user=user, resource_type="project", resource_id=str(project_id), details={"key_name": req.name})

    return {
        "id": api_key.id,
        "name": api_key.name,
        "key": raw_key,  # Only returned once at creation
        "expires_at": expires_at.isoformat() if expires_at else None,
        "message": "Save this key — it will not be shown again.",
    }


@router.delete("/{project_id}/api-keys/{key_id}")
def revoke_api_key(project_id: int, key_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _check_project_access(db, user, project_id, min_role="owner")

    api_key = db.query(ProjectApiKey).filter_by(id=key_id, project_id=project_id).first()
    if not api_key:
        raise HTTPException(status_code=404, detail="API key not found")

    api_key.is_active = False
    db.commit()

    audit_logger.log(action="apikey.revoke", user=user, resource_type="project", resource_id=str(project_id), details={"key_id": key_id, "key_name": api_key.name})

    return {"message": "API key revoked"}


# --- Dockerfile Generation (Phase 2) ---


class DockerfileGenerateRequest(BaseModel):
    deploy_docs_content: str | None = None  # optional extra context


@router.post("/{project_id}/generate-dockerfile")
def generate_dockerfile(
    project_id: int,
    req: DockerfileGenerateRequest = DockerfileGenerateRequest(),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Generate a Dockerfile for the project using AI."""
    project = _check_project_access(db, user, project_id, min_role="editor")

    # Gather project context
    context_parts = []
    context_parts.append(f"Project: {project.name}")
    context_parts.append(f"Language: {project.language or 'unknown'}")
    context_parts.append(f"Framework: {project.framework or 'unknown'}")

    # Read key files from local_path if available
    source_dir = project.local_path
    if source_dir and os.path.isdir(source_dir):
        # List top-level files
        try:
            entries = os.listdir(source_dir)[:50]
            context_parts.append(f"\nProject files: {', '.join(entries)}")
        except Exception:
            pass

        # Read dependency files
        dep_files = [
            "requirements.txt", "Pipfile", "pyproject.toml",
            "package.json", "go.mod", "Cargo.toml", "pom.xml", "build.gradle",
        ]
        for df in dep_files:
            fpath = os.path.join(source_dir, df)
            if os.path.isfile(fpath):
                try:
                    with open(fpath, "r", errors="replace") as f:
                        content = f.read(5000)
                    context_parts.append(f"\n--- {df} ---\n{content}")
                except Exception:
                    pass

        # Read deploy docs if specified (strictly contained inside source_dir)
        if project.deploy_docs_path:
            try:
                docs_path = safe_join(source_dir, project.deploy_docs_path)
            except ValueError:
                docs_path = None
            if docs_path and os.path.isfile(docs_path):
                try:
                    with open(docs_path, "r", errors="replace") as f:
                        content = f.read(8000)
                    context_parts.append(f"\n--- Deploy docs ({project.deploy_docs_path}) ---\n{content}")
                except Exception:
                    pass

    if req.deploy_docs_content:
        context_parts.append(f"\n--- Additional deploy docs ---\n{req.deploy_docs_content}")

    # Call Claude API to generate Dockerfile
    try:
        from backend.core.config import get_claude_env, get_claude_model_args
        import subprocess
        prompt = (
            "Generate a production-ready Dockerfile for the following project. "
            "The Dockerfile should:\n"
            "1. Use multi-stage build where appropriate\n"
            "2. Use a slim/alpine base image\n"
            "3. Install dependencies and copy source code — "
            "IMPORTANT: check which dependency file the project actually uses "
            "(requirements.txt vs pyproject.toml vs Pipfile vs package.json vs go.mod etc.) "
            "and use the correct install command. "
            "For pyproject.toml use 'pip install .' (NOT 'pip install -r requirements.txt'). "
            "Never COPY or reference a file that doesn't exist in the project.\n"
            "4. Set appropriate EXPOSE port\n"
            "5. Use a non-root user\n"
            "6. Include health check\n"
            "7. Minimize layers and build time — avoid installing unnecessary build tools\n\n"
            "Return ONLY the Dockerfile content, no explanations.\n\n"
            + "\n".join(context_parts)
        )
        env = get_claude_env()
        result = subprocess.run(
            ["claude", "--print", *get_claude_model_args(), "-p", prompt],
            capture_output=True, text=True, timeout=300, env=env,
        )
        dockerfile_content = result.stdout.strip()

        # Clean up — extract content between ```dockerfile and ```
        if "```dockerfile" in dockerfile_content:
            start = dockerfile_content.index("```dockerfile") + len("```dockerfile")
            end = dockerfile_content.index("```", start)
            dockerfile_content = dockerfile_content[start:end].strip()
        elif "```" in dockerfile_content:
            start = dockerfile_content.index("```") + 3
            # Skip optional language tag on first line
            if dockerfile_content[start:start+1] == "\n":
                start += 1
            end = dockerfile_content.index("```", start)
            dockerfile_content = dockerfile_content[start:end].strip()

        return {"dockerfile_content": dockerfile_content}
    except Exception as e:
        logger.error(f"Dockerfile generation failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Dockerfile generation failed: {str(e)}")


# --- Serialization ---

def _project_to_dict(p: Project, db: Session | None = None) -> dict:
    skills = []
    for ps in p.skills:
        skills.append({
            "skill_id": ps.skill_id,
            "skill_name": ps.skill.skill_name if ps.skill else None,
            "display_name": ps.skill.display_name if ps.skill else None,
            "is_primary": ps.is_primary,
            "priority": ps.priority,
        })

    # Parse deploy_env_vars JSON
    deploy_env = None
    if p.deploy_env_vars:
        try:
            deploy_env = json.loads(p.deploy_env_vars)
        except Exception:
            deploy_env = p.deploy_env_vars

    result = {
        "id": p.id,
        "name": p.name,
        "project_type": p.project_type or "source",
        "vendor_name": p.vendor_name,
        "repo_url": p.repo_url,
        "language": p.language,
        "framework": p.framework,
        "local_path": p.local_path,
        "is_active": p.is_active,
        "git_platform": p.git_platform,
        "bitbucket_project": p.bitbucket_project,
        "bitbucket_repo": p.bitbucket_repo,
        "github_owner": p.github_owner,
        "github_repo": p.github_repo,
        "skills": skills,
        "member_count": len(p.members) if p.members else 0,
        # Deploy config
        "dockerfile_path": p.dockerfile_path,
        "dockerfile_content": p.dockerfile_content,
        "build_context": p.build_context,
        "expose_port": p.expose_port,
        "deploy_env_vars": deploy_env,
        "health_check_path": p.health_check_path,
        "deploy_docs_path": p.deploy_docs_path,
        # Artifact scanning
        "artifact_path": p.artifact_path,
        # Bounty config
        "total_bounty": (
            float(p.total_bounty) if p.total_bounty is not None else None
        ),
        "bounty_currency": p.bounty_currency,
        "bounty_rule_version_id": p.bounty_rule_version_id,
        # Deploy persistence
        "deploy_notes": p.deploy_notes,
        "deploy_last_updated_at": p.deploy_last_updated_at.isoformat() if p.deploy_last_updated_at else None,
        "deploy_last_updated_by_test_id": p.deploy_last_updated_by_test_id,
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }

    # Add groups info
    if db is not None:
        from backend.db.models import ProjectGroupMapping, ProjectGroup
        group_mappings = db.query(ProjectGroupMapping).filter_by(project_id=p.id).all()
        group_ids = [m.group_id for m in group_mappings]
        groups = db.query(ProjectGroup).filter(ProjectGroup.id.in_(group_ids)).all() if group_ids else []
        result["groups"] = [{"id": g.id, "name": g.name, "color": g.color} for g in groups]
    else:
        result["groups"] = []

    return result


# ---------------------------------------------------------------------------
# Gate Status API — for CI/CD pipeline gate decisions
# ---------------------------------------------------------------------------

@router.get("/{project_id}/gate-status")
async def gate_status(
    project_id: int,
    branch: str = Query("main"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """CI/CD gate check: returns pass/fail based on open vulnerabilities.

    Uses adjusted_severity (if set by admin downgrade) over original severity.
    Excludes suppressed and accepted_risk vulnerabilities.

    Gate rule: fail if any CRITICAL or HIGH open vulnerabilities exist.
    """
    if not has_module_access(db, user, "projects"):
        raise HTTPException(status_code=403, detail="No access to Projects module")
    accessible = get_user_project_ids_for_module(db, user, "projects")
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")

    # Query open vulns (not suppressed, not accepted_risk, not fixed)
    open_vulns = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id, branch=branch, status="open")
        .all()
    )

    # Count by effective severity (adjusted_severity takes priority)
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for v in open_vulns:
        effective = getattr(v, "adjusted_severity", None) or v.severity or "LOW"
        effective = effective.upper()
        if effective in severity_counts:
            severity_counts[effective] += 1

    # Gate rule: fail on CRITICAL or HIGH
    passed = severity_counts["CRITICAL"] == 0 and severity_counts["HIGH"] == 0
    reasons = []
    if severity_counts["CRITICAL"] > 0:
        reasons.append(f"{severity_counts['CRITICAL']} CRITICAL")
    if severity_counts["HIGH"] > 0:
        reasons.append(f"{severity_counts['HIGH']} HIGH")

    return {
        "project_id": project_id,
        "branch": branch,
        "passed": passed,
        "reason": ", ".join(reasons) + " open vulnerabilities" if reasons else None,
        "open_counts": severity_counts,
        "total_open": sum(severity_counts.values()),
    }


# ---------------------------------------------------------------------------
# Source Code Upload — upload ZIP/tar.gz to set project source
# ---------------------------------------------------------------------------

@router.post("/{project_id}/upload-source")
async def upload_source(
    project_id: int,
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Upload source code archive or binary artifact for scanning.

    Source archives (.zip, .tar.gz, .tgz): extracted to workspace, sets local_path.
    Binary artifacts (.jar, .war, .ear, .whl): stored as-is, sets artifact_path.
    Artifact mode enables Syft file-based scanning for full transitive deps + licenses.
    """
    import shutil
    import tempfile
    import tarfile
    import zipfile

    project = _check_project_access(db, user, project_id, min_role="editor")

    fname = file.filename or "upload"
    # Supported file types: source archives and binary artifacts
    _SOURCE_EXTS = (".zip", ".tar.gz", ".tgz")
    _ARTIFACT_EXTS = (".jar", ".war", ".ear", ".whl")
    _ALL_EXTS = _SOURCE_EXTS + _ARTIFACT_EXTS + (".tar",)
    if not any(fname.endswith(ext) for ext in _ALL_EXTS):
        raise HTTPException(
            status_code=400,
            detail=f"Supported formats: {', '.join(_ALL_EXTS)}",
        )

    content = await file.read()
    if len(content) > 500 * 1024 * 1024:  # 500 MB limit
        raise HTTPException(status_code=400, detail="Archive too large (max 500 MB)")

    is_artifact = any(fname.endswith(ext) for ext in _ARTIFACT_EXTS)

    # Persistent workspace for this project
    from backend.services.git_manager import get_persistent_workspace
    workspace = get_persistent_workspace(project.name)

    if is_artifact:
        # Artifact uploads replace source workspaces and any source graph.
        if os.path.isdir(workspace):
            shutil.rmtree(workspace)
        os.makedirs(workspace, exist_ok=True)

        # Artifact mode: store file directly (no extraction)
        artifact_dest = safe_join(workspace, os.path.basename(fname))
        os.makedirs(workspace, exist_ok=True)
        with open(artifact_dest, "wb") as f:
            f.write(content)

        project.local_path = workspace
        project.artifact_path = fname
        db.commit()
        db.refresh(project)

        audit_logger.log(
            action="project.upload_artifact", user=user,
            resource_type="project", resource_id=str(project_id),
            details={"filename": fname, "size_bytes": len(content), "artifact": True},
        )
        logger.info(f"Artifact uploaded for project {project.name}: {fname} ({len(content)} bytes)")

        return {
            "message": f"Artifact uploaded successfully: {fname}",
            "local_path": workspace,
            "artifact_path": fname,
            "filename": fname,
            "size_bytes": len(content),
        }

    graph_refresh_task_id = None
    should_refresh_graph = bool(
        getattr(project, "has_graph", False)
        or os.path.isdir(os.path.join(workspace, ".code-review-graph"))
    )
    graph_preserved = False

    with preserve_graph_dir(workspace) as preserved:
        graph_preserved = preserved

        # Source archive mode: fresh upload replaces old source, but preserves
        # the graph cache so scans keep graph context until async refresh lands.
        if os.path.isdir(workspace):
            shutil.rmtree(workspace)
        os.makedirs(workspace, exist_ok=True)

        try:
            if fname.endswith(".zip"):
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".zip")
                tmp.write(content)
                tmp.close()
                with zipfile.ZipFile(tmp.name, "r") as zf:
                    extract_zip_safely(zf, workspace)
                os.unlink(tmp.name)
            elif fname.endswith((".tar.gz", ".tgz")):
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".tar.gz")
                tmp.write(content)
                tmp.close()
                with tarfile.open(tmp.name, "r:gz") as tf:
                    tf.extractall(workspace, filter="data")
                os.unlink(tmp.name)
            elif fname.endswith(".tar"):
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".tar")
                tmp.write(content)
                tmp.close()
                with tarfile.open(tmp.name, "r:") as tf:
                    tf.extractall(workspace, filter="data")
                os.unlink(tmp.name)
        except (zipfile.BadZipFile, tarfile.TarError, UnsafeArchivePath) as e:
            raise HTTPException(status_code=400, detail=f"Invalid archive: {e}")

        # Clean up junk directories from archive
        _JUNK_DIRS = {"__MACOSX", ".DS_Store", "__pycache__", ".idea", ".vscode", ".settings"}
        for junk in _JUNK_DIRS:
            junk_path = os.path.join(workspace, junk)
            if os.path.isdir(junk_path):
                shutil.rmtree(junk_path)
                logger.info(f"Removed junk directory: {junk}")
            elif os.path.isfile(junk_path):
                os.unlink(junk_path)

        # If archive contained a single top-level directory, flatten it
        entries = os.listdir(workspace)
        if len(entries) == 1 and os.path.isdir(os.path.join(workspace, entries[0])):
            # Single top-level dir — move contents up via temp rename to avoid conflicts
            inner = os.path.join(workspace, entries[0])
            tmp_inner = inner + f".__flatten_{os.getpid()}"
            os.rename(inner, tmp_inner)
            for item in os.listdir(tmp_inner):
                shutil.move(os.path.join(tmp_inner, item), os.path.join(workspace, item))
            os.rmdir(tmp_inner)

        # Second pass: clean junk in inner directories too
        for junk in _JUNK_DIRS:
            for root, dirs, _ in os.walk(workspace):
                if junk in dirs:
                    shutil.rmtree(os.path.join(root, junk))
                    dirs.remove(junk)

        write_source_upload_marker(
            workspace,
            filename=fname,
            size_bytes=len(content),
        )

    # Update project (clear artifact_path for source uploads)
    project.local_path = workspace
    project.artifact_path = None
    db.commit()
    db.refresh(project)

    if should_refresh_graph or graph_preserved:
        try:
            from backend.core.celery_app import celery_app
            graph_task = celery_app.send_task(
                "build_project_graph",
                args=[project_id, workspace],
            )
            graph_refresh_task_id = graph_task.id
        except Exception as e:
            logger.warning(
                "Failed to queue graph refresh after source upload: %s",
                e,
            )

    # Count files for response
    file_count = sum(len(files) for _, _, files in os.walk(workspace))

    audit_logger.log(
        action="project.upload_source", user=user,
        resource_type="project", resource_id=str(project_id),
        details={
            "filename": fname,
            "size_bytes": len(content),
            "file_count": file_count,
        },
    )

    logger.info(
        "Source uploaded for project %s: %s (%s bytes, %s files)",
        project.name,
        fname,
        len(content),
        file_count,
    )

    return {
        "message": f"Source code uploaded successfully ({file_count} files)",
        "local_path": workspace,
        "file_count": file_count,
        "filename": fname,
        "size_bytes": len(content),
        "graph_preserved": graph_preserved,
        "graph_refresh_task_id": graph_refresh_task_id,
    }


# --- Graph endpoints (P4) ---


class GraphBuildRequest(BaseModel):
    workspace_dir: str | None = None


@router.post("/{project_id}/build-graph")
def build_graph(
    project_id: int,
    req: GraphBuildRequest | None = None,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Trigger graph build for a project (async Celery task).

    If local_path is not set but repo_url exists, clones the repo first.
    """
    import os
    project = _check_project_access(db, user, project_id)

    workspace_dir = (req.workspace_dir if req else None)

    # Snapshot local_path before clone (clone may alter workspace state)
    saved_local = None
    if project.local_path:
        saved_local = os.path.expanduser(project.local_path)
        if not os.path.isdir(saved_local):
            saved_local = None

    # Git-first: if repo_url exists, fetch latest before falling back locally.
    if not workspace_dir and project.repo_url:
        try:
            from backend.services.git_manager import clone_repo
            workspace_dir = clone_repo(
                project.repo_url,
                branch=None,
                full_history=False,
                project_name=project.name,
                platform=project.git_platform or "",
            )
            project.local_path = workspace_dir
            db.commit()
        except Exception as e:
            # Fallback only to a git checkout or explicit/valid source upload.
            if can_use_local_workspace_fallback(saved_local):
                workspace_dir = saved_local
                logger.warning(f"Git fetch failed for graph build, using local_path: {e}")
            else:
                raise HTTPException(status_code=500, detail=f"Failed to clone repo: {e}")

    # Fallback to local_path if no repo_url
    if not workspace_dir:
        if project.local_path:
            workspace_dir = os.path.expanduser(project.local_path)
        else:
            raise HTTPException(
                status_code=400,
                detail="No workspace directory or git URL configured. "
                       "Trigger a scan first or upload source code.",
            )

    if not os.path.isdir(workspace_dir):
        raise HTTPException(status_code=400, detail=f"Workspace directory not found: {workspace_dir}")

    from backend.core.celery_app import celery_app
    # Clear CRG query cache so it gets recomputed after rebuild
    crg_cache_path = os.path.join(
        os.environ.get("APP_DATA_DIR", "/app/data"),
        "crg-cache", f"project-{project_id}.json",
    )
    if os.path.isfile(crg_cache_path):
        os.remove(crg_cache_path)
    task = celery_app.send_task(
        "build_project_graph",
        args=[project_id, workspace_dir],
    )
    return {"task_id": task.id, "status": "queued"}


@router.get("/{project_id}/graph-status")
def graph_status(
    project_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Query graph build status and stats."""
    project = _check_project_access(db, user, project_id)

    return {
        "has_graph": project.has_graph,
        "node_count": project.graph_node_count,
        "edge_count": project.graph_edge_count,
        "last_updated": project.graph_last_updated.isoformat() if project.graph_last_updated else None,
        "branch": project.graph_branch,
        "commit_sha": project.graph_commit_sha,
        "knowledge_status": project.knowledge_status or "pending",
        "knowledge_error": project.knowledge_error,
    }


def _safe_float(v) -> float:
    """Safely convert value to float, handling non-numeric strings like 'untested'."""
    try:
        return float(v) if v is not None else 0.0
    except (ValueError, TypeError):
        return 0.0


@router.get("/{project_id}/security-graph")
def security_graph(
    project_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Get security graph data for visualization.

    Queries CRG SQLite directly for nodes + edges, maps PV (SAST findings)
    to nodes, returns community combos and business knowledge.
    """
    _check_project_access(db, user, project_id)
    from backend.services.graph_builder import GraphBuilder
    from backend.services.knowledge_sync import load_business_knowledge, load_wiki

    gb = GraphBuilder(project_id)
    if not gb.graph_db.exists():
        return {"nodes": [], "edges": [], "combos": [], "stats": {}}

    # ---- Direct SQLite query for nodes + edges ----
    graph_data = gb.query_graph_data(max_nodes=500, max_edges=2000)
    raw_nodes = graph_data["nodes"]
    raw_edges = graph_data["edges"]
    comm_summaries = graph_data["communities"]
    metadata = gb._load_metadata()

    # ---- PV (SAST findings) mapping ----
    pv_file_map: dict[str, list] = {}
    for pv in db.query(ProjectVulnerability).filter(
        ProjectVulnerability.project_id == project_id,
        ProjectVulnerability.status != "fixed",
    ):
        fp = pv.file_path or ""
        pv_file_map.setdefault(fp, []).append({
            "id": pv.id, "title": pv.title, "severity": pv.severity,
            "cwe_id": pv.cwe_id, "status": pv.status, "file_path": fp,
        })

    # Map PVs to nodes by matching file_path
    for node in raw_nodes:
        fp = node.get("file_path", "")
        pvs = []
        for pv_fp, pv_list in pv_file_map.items():
            if fp and pv_fp and (os.path.normpath(fp) == os.path.normpath(pv_fp) or
                                 fp.endswith("/" + pv_fp) or pv_fp.endswith("/" + fp)):
                pvs.extend(pv_list)
        node["pv_count"] = len(pvs)
        node["pvs"] = pvs[:10]
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for pv in pvs:
            s = (pv.get("severity") or "").lower()
            if s in sev_counts:
                sev_counts[s] += 1
        node["severity_counts"] = sev_counts
        top_sev = "safe"
        for s in ("critical", "high", "medium", "low"):
            if sev_counts[s] > 0:
                top_sev = s
                break
        node["severity"] = top_sev
        # Short label from qualified_name
        qn = node.get("qualified_name", "")
        if "::" in qn:
            node["label"] = qn.rsplit("::", 1)[-1]
        elif "." in qn:
            node["label"] = qn.rsplit(".", 1)[-1]
        else:
            node["label"] = node.get("name", "?")

    # ---- Combos from community summaries ----
    combos = []
    for cs in comm_summaries:
        combos.append({
            "id": cs["id"],
            "label": cs["name"],
            "description": cs.get("purpose", ""),
            "language": cs.get("language", ""),
            "cohesion": 0,
            "size": cs.get("size", 0),
        })

    # ---- Business knowledge ----
    business = load_business_knowledge(gb)

    # ---- Extended CRG data (cached — rebuilt on graph rebuild) ----
    crg_cache_dir = os.path.join(os.environ.get("APP_DATA_DIR", "/app/data"), "crg-cache")
    os.makedirs(crg_cache_dir, exist_ok=True)
    crg_cache_file = os.path.join(crg_cache_dir, f"project-{project_id}.json")

    extended = None
    if os.path.isfile(crg_cache_file):
        try:
            with open(crg_cache_file) as f:
                extended = json.load(f)
            logger.info(f"CRG cache hit for project {project_id}")
        except Exception:
            extended = None

    if extended is None:
        extended = {
            "architecture": gb.query_architecture_overview(),
            "surprising": gb.query_surprising_connections(),
            "flows": gb.query_flows(),
            "hub_nodes": gb.query_hub_nodes(),
            "bridge_nodes": gb.query_bridge_nodes(),
        }
        try:
            with open(crg_cache_file, "w") as f:
                json.dump(extended, f)
            logger.info(f"CRG cache written for project {project_id}")
        except Exception as e:
            logger.warning(f"CRG cache write failed: {e}")

    architecture = extended["architecture"]
    wiki = load_wiki(gb) or gb.query_wiki()
    surprising = extended["surprising"]
    flows = extended["flows"]
    hub_nodes = extended["hub_nodes"]
    bridge_nodes = extended["bridge_nodes"]

    # ---- Knowledge gaps: isolated nodes + untested hotspots ----
    knowledge_gaps = []
    isolated = [n for n in raw_nodes if n.get("caller_count", 0) == 0 and n.get("kind") != "File"]
    if isolated:
        knowledge_gaps.append({
            "type": "isolated_nodes",
            "title": f"{len(isolated)} Isolated Nodes",
            "description": "Nodes with no callers — potentially dead code or unreachable paths",
            "nodes": isolated[:20],
        })
    untested = [n for n in raw_nodes if _safe_float(n.get("test_coverage")) < 0.1 and n.get("caller_count", 0) > 5]
    if untested:
        knowledge_gaps.append({
            "type": "untested_hotspots",
            "title": f"{len(untested)} Untested Hotspots",
            "description": "High-traffic nodes with no test coverage — high risk for undetected bugs",
            "nodes": untested[:20],
        })

    # ---- Health score (A-F) from risk distribution ----
    total_nodes = len(raw_nodes) or 1
    pv_ratio = sum(1 for n in raw_nodes if n.get("pv_count", 0) > 0) / total_nodes
    avg_risk = sum(n.get("risk_score", 0) for n in raw_nodes) / total_nodes
    coverage_ratio = sum(1 for n in raw_nodes if _safe_float(n.get("test_coverage")) > 0.1) / total_nodes
    health_raw = 100 - (pv_ratio * 50 + min(avg_risk / 100, 1) * 30 + (1 - coverage_ratio) * 20)
    health_grade = "A" if health_raw >= 80 else "B" if health_raw >= 60 else "C" if health_raw >= 40 else "D" if health_raw >= 20 else "F"
    health_score = {
        "grade": health_grade,
        "score": round(health_raw, 1),
        "pv_ratio": round(pv_ratio * 100, 1),
        "avg_risk": round(avg_risk, 1),
        "coverage_ratio": round(coverage_ratio * 100, 1),
    }

    # ---- Stats ----
    total_pv = sum(len(v) for v in pv_file_map.values())
    stats = {
        "code_nodes": metadata.get("node_count", 0),
        "file_nodes": len(raw_nodes),
        "hub_nodes": len(hub_nodes),
        "bridge_nodes": len(bridge_nodes),
        "edges": metadata.get("edge_count", 0),
        "vis_edges": len(raw_edges),
        "pv_count": total_pv,
        "communities_count": len(comm_summaries),
        "domain_nodes": len(business.get("business_domains", [])),
        "wiki_pages": len(wiki),
        "surprising_count": len(surprising),
        "flows_count": len(flows),
    }

    return {
        "nodes": raw_nodes,
        "edges": raw_edges,
        "combos": combos,
        "communities": comm_summaries,
        "boundaries": business.get("trust_boundaries", []),
        "business_flows": business.get("business_flows", []),
        "business_domains": business.get("business_domains", []),
        "pv_file_map": pv_file_map,
        "stats": stats,
        "architecture": architecture,
        "wiki": wiki,
        "surprising_connections": surprising,
        "flows": flows,
        "hub_nodes": hub_nodes,
        "bridge_nodes": bridge_nodes,
        "knowledge_gaps": knowledge_gaps,
        "health_score": health_score,
    }


@router.post("/{project_id}/extract-business-knowledge")
def extract_business_knowledge_api(
    project_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Trigger LLM-based business knowledge extraction from code graph.

    Uses CRG communities, flows, and hubs as context for LLM to generate
    business_domains, business_flows, and trust_boundaries.
    """
    _check_project_access(db, user, project_id)
    from backend.services.graph_builder import GraphBuilder
    from backend.services.knowledge_sync import (
        extract_business_knowledge,
        save_business_knowledge,
    )

    gb = GraphBuilder(project_id)
    if not gb.graph_db.exists():
        raise HTTPException(
            status_code=400,
            detail="No code graph available. Build graph first.",
        )

    metadata = gb._load_metadata()
    workspace_dir = metadata.get("workspace_dir", "")
    knowledge = extract_business_knowledge(workspace_dir, gb, db)
    save_business_knowledge(gb, knowledge)
    return knowledge
