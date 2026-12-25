"""Scan schedule management API."""

import json
import logging
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, get_user_project_ids, require_project_role
from backend.core.audit import audit_logger
from backend.core.module_permissions import require_module_http_access, require_module_write_access
from backend.core.database import get_db
from backend.db.models import ScanSchedule, Project, User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/projects/{project_id}/schedules", tags=["schedules"], dependencies=[Depends(require_module_http_access("projects"))])


def _require_schedule_writer(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    require_module_write_access(db, user, "scans")


class ScheduleCreate(BaseModel):
    cron_expression: str  # e.g. "0 2 * * *"
    scan_config: dict | None = None  # {scan_type, tool_types, ...}
    is_active: bool = True


class ScheduleUpdate(BaseModel):
    cron_expression: str | None = None
    scan_config: dict | None = None
    is_active: bool | None = None


@router.get("")
async def list_schedules(
    project_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """List scan schedules for a project."""
    _check_access(db, user, project_id)

    schedules = db.query(ScanSchedule).filter_by(project_id=project_id).all()
    return [_schedule_to_dict(s) for s in schedules]


@router.post("", dependencies=[Depends(_require_schedule_writer)])
async def create_schedule(
    project_id: int,
    req: ScheduleCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Create a scan schedule. Requires editor role."""
    require_project_role(db, user, project_id, min_role="editor")
    _validate_cron(req.cron_expression)

    schedule = ScanSchedule(
        project_id=project_id,
        cron_expression=req.cron_expression,
        scan_config=json.dumps(req.scan_config) if req.scan_config else None,
        is_active=req.is_active,
        created_by=user.id,
    )
    db.add(schedule)
    db.commit()
    db.refresh(schedule)

    if schedule.is_active:
        from backend.services.scheduler import add_schedule
        add_schedule(schedule.id, schedule.cron_expression)

    audit_logger.log(action="schedule.create", user=user, resource_type="schedule", resource_id=str(schedule.id), details={"project_id": project_id, "cron": req.cron_expression})

    return _schedule_to_dict(schedule)


@router.put("/{schedule_id}", dependencies=[Depends(_require_schedule_writer)])
async def update_schedule(
    project_id: int,
    schedule_id: int,
    req: ScheduleUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Update a scan schedule. Requires editor role."""
    require_project_role(db, user, project_id, min_role="editor")

    schedule = db.query(ScanSchedule).filter_by(id=schedule_id, project_id=project_id).first()
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")

    if req.cron_expression is not None:
        _validate_cron(req.cron_expression)
        schedule.cron_expression = req.cron_expression
    if req.scan_config is not None:
        schedule.scan_config = json.dumps(req.scan_config)
    if req.is_active is not None:
        schedule.is_active = req.is_active

    schedule.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(schedule)

    from backend.services.scheduler import add_schedule, remove_schedule
    if schedule.is_active:
        add_schedule(schedule.id, schedule.cron_expression)
    else:
        remove_schedule(schedule.id)

    audit_logger.log(action="schedule.update", user=user, resource_type="schedule", resource_id=str(schedule_id), details={"project_id": project_id})

    return _schedule_to_dict(schedule)


@router.delete("/{schedule_id}", dependencies=[Depends(_require_schedule_writer)])
async def delete_schedule(
    project_id: int,
    schedule_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delete a scan schedule. Requires editor role."""
    require_project_role(db, user, project_id, min_role="editor")

    schedule = db.query(ScanSchedule).filter_by(id=schedule_id, project_id=project_id).first()
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")

    from backend.services.scheduler import remove_schedule
    remove_schedule(schedule.id)

    db.delete(schedule)
    db.commit()

    audit_logger.log(action="schedule.delete", user=user, resource_type="schedule", resource_id=str(schedule_id), details={"project_id": project_id})

    return {"status": "deleted"}


@router.post("/{schedule_id}/trigger", dependencies=[Depends(_require_schedule_writer)])
async def trigger_schedule(
    project_id: int,
    schedule_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Manually trigger a scheduled scan. Requires editor role."""
    require_project_role(db, user, project_id, min_role="editor")

    schedule = db.query(ScanSchedule).filter_by(id=schedule_id, project_id=project_id).first()
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")

    from backend.services.scheduler import _run_scheduled_scan
    _run_scheduled_scan(schedule.id)

    audit_logger.log(action="schedule.trigger", user=user, resource_type="schedule", resource_id=str(schedule_id), details={"project_id": project_id})

    return {"status": "triggered"}


def _check_access(db: Session, user: User, project_id: int):
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")


def _validate_cron(expression: str):
    """Validate cron expression format."""
    parts = expression.strip().split()
    if len(parts) != 5:
        raise HTTPException(status_code=400, detail="Invalid cron expression (expected 5 fields)")


def _schedule_to_dict(s: ScanSchedule) -> dict:
    return {
        "id": s.id,
        "project_id": s.project_id,
        "cron_expression": s.cron_expression,
        "scan_config": json.loads(s.scan_config) if s.scan_config else None,
        "is_active": s.is_active,
        "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None,
        "next_run_at": s.next_run_at.isoformat() if s.next_run_at else None,
        "created_by": s.created_by,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "updated_at": s.updated_at.isoformat() if s.updated_at else None,
    }
