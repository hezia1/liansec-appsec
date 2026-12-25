"""Project Group CRUD API."""

import logging
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.database import get_db
from backend.core.module_permissions import (
    get_user_project_ids_for_module,
    has_module_access,
    has_module_admin,
    user_has_module_groups,
)
from backend.db.models import Project, ProjectGroup, ProjectGroupMapping, User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/groups", tags=["groups"])
GROUPS_MODULE = "groups"


class GroupCreate(BaseModel):
    name: str
    description: str | None = None
    color: str | None = None


class GroupUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    color: str | None = None


class ProjectIds(BaseModel):
    project_ids: list[int]


class EdgeCreate(BaseModel):
    source_project_id: int
    target_project_id: int
    edge_type: str  # api_call | data_flow | shared_dependency | event_bus | custom
    label: str | None = None
    edge_metadata: dict | None = None  # avoid Pydantic reserved 'metadata' name


class EdgeUpdate(BaseModel):
    edge_type: str | None = None
    label: str | None = None
    confidence: str | None = None


def _is_legacy_unrestricted_user(db: Session, user: User) -> bool:
    return user.role != "admin" and not user_has_module_groups(db, user)


def _require_groups_module_access(db: Session, user: User) -> None:
    if not has_module_access(db, user, GROUPS_MODULE):
        raise HTTPException(
            status_code=403,
            detail="No access to Groups module",
        )


def _require_groups_module_admin(db: Session, user: User) -> None:
    if not has_module_admin(db, user, GROUPS_MODULE):
        raise HTTPException(status_code=403, detail="Module admin role required")


def _groups_project_ids(db: Session, user: User) -> list[int]:
    return get_user_project_ids_for_module(db, user, GROUPS_MODULE)


def _is_groups_unrestricted_reader(db: Session, user: User) -> bool:
    return (
        user.role == "admin"
        or _is_legacy_unrestricted_user(db, user)
    )


def _is_groups_snapshot_reader(db: Session, user: User) -> bool:
    return user.role == "admin" or _is_legacy_unrestricted_user(db, user)


def _group_accessible_project_ids(
    db: Session,
    group_id: int,
    user: User,
) -> list[int]:
    mappings = db.query(ProjectGroupMapping).filter_by(group_id=group_id).all()
    group_pids = [m.project_id for m in mappings]
    if _is_groups_unrestricted_reader(db, user):
        return group_pids
    if has_module_admin(db, user, GROUPS_MODULE):
        return [
            project_id
            for (project_id,) in (
                db.query(Project.id)
                .join(ProjectGroupMapping, ProjectGroupMapping.project_id == Project.id)
                .filter(
                    ProjectGroupMapping.group_id == group_id,
                    Project.is_active.is_(True),
                )
                .all()
            )
        ]

    accessible = set(_groups_project_ids(db, user))
    return [pid for pid in group_pids if pid in accessible]


def _require_group_read_access(
    db: Session,
    group: ProjectGroup,
    user: User,
) -> list[int]:
    _require_groups_module_access(db, user)
    accessible_project_ids = _group_accessible_project_ids(db, group.id, user)
    if not _is_groups_unrestricted_reader(db, user) and not accessible_project_ids:
        raise HTTPException(status_code=403, detail="No access to this group")
    return accessible_project_ids


def _group_to_dict(
    group: ProjectGroup,
    db: Session,
    project_ids: list[int] | None = None,
) -> dict:
    """Serialize group with project count."""
    query = db.query(ProjectGroupMapping).filter_by(group_id=group.id)
    if project_ids is not None:
        query = query.filter(ProjectGroupMapping.project_id.in_(project_ids))
    project_count = query.count()
    return {
        "id": group.id,
        "name": group.name,
        "description": group.description,
        "color": group.color,
        "project_count": project_count,
        "created_at": group.created_at.isoformat() if group.created_at else None,
        "updated_at": group.updated_at.isoformat() if group.updated_at else None,
    }


@router.get("")
def list_groups(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """List all groups with project counts."""
    _require_groups_module_access(db, user)
    query = db.query(ProjectGroup)
    scoped_project_ids: list[int] | None = None
    if not _is_groups_unrestricted_reader(db, user):
        scoped_project_ids = _groups_project_ids(db, user)
        if not scoped_project_ids:
            return []
        query = (
            query.join(ProjectGroupMapping)
            .filter(ProjectGroupMapping.project_id.in_(scoped_project_ids))
            .distinct()
        )

    groups = query.order_by(ProjectGroup.name).all()
    return [
        _group_to_dict(g, db, project_ids=scoped_project_ids)
        for g in groups
    ]


@router.post("")
def create_group(
    body: GroupCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Create a new project group."""
    _require_groups_module_admin(db, user)
    existing = db.query(ProjectGroup).filter_by(name=body.name).first()
    if existing:
        raise HTTPException(status_code=400, detail=f"Group '{body.name}' already exists")

    group = ProjectGroup(name=body.name, description=body.description, color=body.color)
    db.add(group)
    db.commit()
    db.refresh(group)
    logger.info("Group created: %s (id=%d)", group.name, group.id)
    return _group_to_dict(group, db)


@router.get("/{group_id}")
def get_group(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get group detail with member projects."""
    group = db.query(ProjectGroup).filter_by(id=group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")

    project_ids = _require_group_read_access(db, group, user)
    projects = db.query(Project).filter(Project.id.in_(project_ids)).all() if project_ids else []

    result = _group_to_dict(
        group,
        db,
        project_ids=None if _is_groups_unrestricted_reader(db, user) else project_ids,
    )
    result["projects"] = [
        {
            "id": p.id,
            "name": p.name,
            "language": p.language,
            "framework": p.framework,
            "is_active": p.is_active,
            "project_type": p.project_type,
        }
        for p in projects
    ]
    return result


@router.put("/{group_id}")
def update_group(
    group_id: int,
    body: GroupUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Update group name/description/color."""
    _require_groups_module_admin(db, user)
    group = db.query(ProjectGroup).filter_by(id=group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")

    if body.name is not None:
        dup = db.query(ProjectGroup).filter(ProjectGroup.name == body.name, ProjectGroup.id != group_id).first()
        if dup:
            raise HTTPException(status_code=400, detail=f"Group '{body.name}' already exists")
        group.name = body.name
    if body.description is not None:
        group.description = body.description
    if body.color is not None:
        group.color = body.color

    db.commit()
    return _group_to_dict(group, db)


@router.delete("/{group_id}")
def delete_group(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delete group (does not delete member projects)."""
    _require_groups_module_admin(db, user)
    group = db.query(ProjectGroup).filter_by(id=group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")

    db.delete(group)
    db.commit()
    logger.info("Group deleted: %s (id=%d)", group.name, group_id)
    return {"status": "deleted", "id": group_id}


@router.get("/{group_id}/project-options")
def group_project_options(group_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _require_groups_module_admin(db, user)
    if not db.query(ProjectGroup.id).filter_by(id=group_id).first():
        raise HTTPException(404, "Group not found")
    linked = {project_id for (project_id,) in db.query(ProjectGroupMapping.project_id).filter_by(group_id=group_id).all()}
    return [{"id": project.id, "name": project.name, "in_group": project.id in linked}
            for project in db.query(Project).filter_by(is_active=True).order_by(Project.name).all()]


@router.post("/{group_id}/projects")
def add_projects_to_group(
    group_id: int,
    body: ProjectIds,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Batch add projects to a group."""
    _require_groups_module_admin(db, user)
    group = db.query(ProjectGroup).filter_by(id=group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")

    added = 0
    for pid in body.project_ids:
        project = db.query(Project).filter_by(id=pid).first()
        if not project:
            continue
        existing = db.query(ProjectGroupMapping).filter_by(group_id=group_id, project_id=pid).first()
        if existing:
            continue
        db.add(ProjectGroupMapping(group_id=group_id, project_id=pid))
        added += 1

    db.commit()
    return {"status": "ok", "added": added}


@router.delete("/{group_id}/projects/{project_id}")
def remove_project_from_group(
    group_id: int,
    project_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Remove a project from a group."""
    _require_groups_module_admin(db, user)
    mapping = db.query(ProjectGroupMapping).filter_by(group_id=group_id, project_id=project_id).first()
    if not mapping:
        raise HTTPException(status_code=404, detail="Project not in group")

    db.delete(mapping)
    db.commit()
    return {"status": "removed"}


# ── F1: Dashboard Endpoints ──

def _get_group_project_ids(db: Session, group_id: int, user: User) -> list[int]:
    """Get project IDs in group that the user can access."""
    _require_groups_module_access(db, user)
    group = db.query(ProjectGroup).filter_by(id=group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")

    return _group_accessible_project_ids(db, group_id, user)


def _chain_visible_to_projects(chain, project_ids: list[int]) -> bool:
    allowed_project_ids = set(project_ids)
    step_project_ids = {
        step.project_id
        for step in getattr(chain, "steps", [])
        if step.project_id is not None
    }
    return not step_project_ids or step_project_ids.issubset(allowed_project_ids)


@router.get("/{group_id}/dashboard/stats")
def dashboard_stats(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Realtime aggregated stats for group dashboard."""
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.group_aggregator import GroupAggregator
    agg = GroupAggregator(db)
    return agg.get_stats(project_ids)


@router.get("/{group_id}/dashboard/recent-scans")
def dashboard_recent_scans(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Recent scans across group member projects."""
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.group_aggregator import GroupAggregator
    return GroupAggregator(db).get_recent_scans(project_ids)


@router.get("/{group_id}/dashboard/trend")
def dashboard_trend(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Vuln trend — returns snapshot if available, otherwise computes realtime."""
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.group_aggregator import GroupAggregator
    agg = GroupAggregator(db)
    snap = agg.get_snapshot(group_id, "vuln_trend") if _is_groups_snapshot_reader(db, user) else None
    if snap:
        return snap
    # No snapshot — compute realtime
    trends = agg.compute_vuln_trend(project_ids)
    return {"data": {"days": 30, "trends": trends}, "computed_at": None, "stale": True}


@router.get("/{group_id}/dashboard/risk-score")
def dashboard_risk_score(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Risk scores — returns snapshot if available, otherwise computes realtime."""
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.group_aggregator import GroupAggregator
    agg = GroupAggregator(db)
    snap = agg.get_snapshot(group_id, "risk_score") if _is_groups_snapshot_reader(db, user) else None
    if snap:
        return snap
    # No snapshot — compute realtime
    risk_list = agg.compute_risk_scores(project_ids)
    total_score = sum(r["risk_score"] for r in risk_list) if risk_list else 0
    group_risk = round(total_score / len(risk_list), 1) if risk_list else 0
    return {
        "data": {"group_risk": group_risk, "projects": risk_list},
        "computed_at": None,
        "stale": True,
    }


@router.get("/{group_id}/dashboard/project-summaries")
def dashboard_project_summaries(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Per-project open vulns, scan count, and risk score."""
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.group_aggregator import GroupAggregator
    return GroupAggregator(db).get_project_summaries(project_ids)


@router.post("/{group_id}/dashboard/refresh")
def dashboard_refresh(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Recompute all heavy metrics and store snapshots."""
    _require_groups_module_admin(db, user)
    from backend.services.group_aggregator import GroupAggregator
    project_ids = _get_group_project_ids(db, group_id, user)
    agg = GroupAggregator(db)

    trends = agg.compute_vuln_trend(project_ids)
    agg.save_snapshot(group_id, "vuln_trend", {"days": 30, "trends": trends})

    risk_list = agg.compute_risk_scores(project_ids)
    total_score = sum(r["risk_score"] for r in risk_list) if risk_list else 0
    group_risk = round(total_score / len(risk_list), 1) if risk_list else 0
    agg.save_snapshot(group_id, "risk_score", {"group_risk": group_risk, "projects": risk_list})

    correlation_data = agg.get_vuln_correlation(project_ids, view="cve")
    agg.save_snapshot(group_id, "vuln_correlation", correlation_data)

    return {"status": "ok", "computed_at": datetime.utcnow().isoformat()}


# ── F2: Vuln Correlation Endpoint ──

@router.get("/{group_id}/vuln-correlation")
def vuln_correlation(
    group_id: int,
    view: str = "cve",
    severity: str | None = None,
    status: str | None = None,
    page: int = 1,
    page_size: int = 20,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Cross-project vulnerability correlation with CVE/Component dual view."""
    if view not in ("cve", "component"):
        raise HTTPException(status_code=400, detail="view must be 'cve' or 'component'")
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.group_aggregator import GroupAggregator
    return GroupAggregator(db).get_vuln_correlation(
        project_ids, view=view, severity=severity, status=status,
        page=page, page_size=page_size,
    )


# ── F3: Topology Endpoints ──

@router.get("/{group_id}/topology")
def get_topology(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get topology graph data: project nodes + edges."""
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.group_topology import GroupTopology
    return GroupTopology(db).get_topology_data(group_id, project_ids)


@router.post("/{group_id}/topology/edges")
def add_topology_edge(
    group_id: int,
    body: EdgeCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Manually add a topology edge between projects."""
    _require_groups_module_admin(db, user)
    mappings = db.query(ProjectGroupMapping).filter_by(group_id=group_id).all()
    group_pids = {m.project_id for m in mappings}
    if body.source_project_id not in group_pids or body.target_project_id not in group_pids:
        raise HTTPException(status_code=400, detail="Both projects must be in the group")

    from backend.services.group_topology import GroupTopology
    result = GroupTopology(db).add_edge(
        group_id=group_id,
        source_project_id=body.source_project_id,
        target_project_id=body.target_project_id,
        edge_type=body.edge_type,
        label=body.label,
        metadata=body.edge_metadata,
        created_by=f"user:{user.id}",
    )
    return result


@router.put("/{group_id}/topology/edges/{edge_id}")
def update_topology_edge(
    group_id: int,
    edge_id: int,
    body: EdgeUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Update a topology edge (label, type, confidence)."""
    _require_groups_module_admin(db, user)
    from backend.services.group_topology import GroupTopology
    result = GroupTopology(db).update_edge(
        edge_id=edge_id, group_id=group_id,
        **body.model_dump(exclude_unset=True),
    )
    if not result:
        raise HTTPException(status_code=404, detail="Edge not found")
    return result


@router.delete("/{group_id}/topology/edges/{edge_id}")
def delete_topology_edge(
    group_id: int,
    edge_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delete a topology edge."""
    _require_groups_module_admin(db, user)
    from backend.services.group_topology import GroupTopology
    deleted = GroupTopology(db).delete_edge(edge_id=edge_id, group_id=group_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Edge not found")
    return {"status": "deleted"}


@router.post("/{group_id}/topology/auto-infer")
def auto_infer_topology(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Trigger auto-infer (shared deps) + LLM topology inference."""
    _require_groups_module_admin(db, user)
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.group_topology import GroupTopology
    topo = GroupTopology(db)

    auto_edges = topo.auto_infer_edges(group_id, project_ids)
    llm_edges = topo.llm_infer_edges(group_id, project_ids)

    return {
        "auto_inferred": len(auto_edges),
        "llm_inferred": len(llm_edges),
        "total_new": len(auto_edges) + len(llm_edges),
    }


# ── F4: Attack Chain Endpoints ──

@router.post("/{group_id}/attack-chains/analyze")
def analyze_attack_chains(
    group_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Trigger dual-channel attack chain analysis (async via Celery).

    Returns immediately with task_id. The worker runs template matching +
    LLM discovery in the background. Previously ran synchronously, causing
    499 client timeouts when claude --print took >60s.
    """
    _require_groups_module_admin(db, user)
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.core.celery_app import celery_app
    task = celery_app.send_task(
        "analyze_attack_chains",
        args=[group_id, project_ids],
    )
    return {"status": "analyzing", "task_id": task.id}


@router.get("/{group_id}/attack-chains/task-status/{task_id}")
def attack_chain_task_status(
    group_id: int,
    task_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Poll Celery task status for attack chain analysis."""
    from backend.core.celery_app import celery_app

    _get_group_project_ids(db, group_id, user)
    result = celery_app.AsyncResult(task_id)
    return {"task_id": task_id, "status": result.state}


@router.get("/{group_id}/attack-chains")
def list_attack_chains(
    group_id: int,
    feasibility: str | None = None,
    source: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """List attack chains for a group."""
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.chain_analyzer import ChainAnalyzer

    chains = ChainAnalyzer(db).get_chains(group_id, feasibility=feasibility, source=source)
    chains = [
        chain
        for chain in chains
        if _chain_visible_to_projects(chain, project_ids)
    ]
    return [
        {
            "id": c.id,
            "name": c.name,
            "feasibility": c.feasibility,
            "source": c.source,
            "template_name": c.template_name,
            "step_count": len(c.steps),
            "created_at": str(c.created_at) if c.created_at else None,
        }
        for c in chains
    ]


@router.get("/{group_id}/attack-chains/{chain_id}")
def get_attack_chain(
    group_id: int,
    chain_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get attack chain detail with steps."""
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.chain_analyzer import ChainAnalyzer

    chain = ChainAnalyzer(db).get_chain_detail(chain_id, group_id)
    if not chain:
        raise HTTPException(status_code=404, detail="Attack chain not found")
    if not _chain_visible_to_projects(chain, project_ids):
        raise HTTPException(status_code=404, detail="Attack chain not found")

    # Resolve project names for steps
    project_ids = {s.project_id for s in chain.steps}
    project_map = {}
    if project_ids:
        rows = db.query(Project.id, Project.name).filter(Project.id.in_(project_ids)).all()
        project_map = {r.id: r.name for r in rows}

    return {
        "id": chain.id,
        "name": chain.name,
        "feasibility": chain.feasibility,
        "source": chain.source,
        "template_name": chain.template_name,
        "reasoning": chain.reasoning,
        "created_at": str(chain.created_at) if chain.created_at else None,
        "steps": [
            {
                "id": s.id,
                "step_order": s.step_order,
                "phase": s.phase,
                "project_id": s.project_id,
                "project_name": project_map.get(s.project_id, f"Project {s.project_id}"),
                "vuln_id": s.vuln_id,
                "cwe_id": s.cwe_id,
                "cve_id": s.cve_id,
                "description": s.description,
            }
            for s in sorted(chain.steps, key=lambda x: x.step_order)
        ],
    }


@router.delete("/{group_id}/attack-chains/{chain_id}")
def delete_attack_chain(
    group_id: int,
    chain_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delete a misidentified attack chain."""
    _require_groups_module_admin(db, user)
    project_ids = _get_group_project_ids(db, group_id, user)
    from backend.services.chain_analyzer import ChainAnalyzer
    chain = ChainAnalyzer(db).get_chain_detail(chain_id, group_id)
    if not chain or not _chain_visible_to_projects(chain, project_ids):
        raise HTTPException(status_code=404, detail="Attack chain not found")
    deleted = ChainAnalyzer(db).delete_chain(chain_id, group_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Attack chain not found")
    return {"status": "deleted"}
