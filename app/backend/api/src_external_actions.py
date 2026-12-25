"""SRC external action API."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, require_project_role
from backend.core.database import get_db
from backend.core.module_permissions import require_module_http_access, require_module_write_access
from backend.db.models import SRCPeriodicTask, SRCPeriodicExecution, User
from backend.services.periodic_cancellation import cancellation_requested, track_periodic_operation
from backend.services.src_external_actions import (
    cancel_external_action,
    get_external_action,
    list_external_actions,
    reconcile_external_action,
    send_external_action,
    update_external_action,
)

router = APIRouter(
    prefix="/api/src-external-actions",
    tags=["src-external-actions"],
    dependencies=[Depends(require_module_http_access("src_reports"))],
)


def _task_for_action(db: Session, action: dict) -> SRCPeriodicTask | None:
    task_id = action.get("periodic_task_id")
    if not task_id:
        return None
    return db.query(SRCPeriodicTask).filter_by(id=task_id).first()


def _require_task_access(
    db: Session,
    user: User,
    task: SRCPeriodicTask | None,
    *,
    min_role: str,
) -> None:
    if task is None:
        raise HTTPException(status_code=404, detail="Periodic task not found")
    if user.role == "admin":
        return
    if task.project_id is None:
        if task.created_by == user.id:
            return
        raise HTTPException(status_code=403, detail="No access to this task")
    require_project_role(db, user, task.project_id, min_role=min_role)


def _require_action_access(
    db: Session,
    user: User,
    action: dict | None,
    *,
    min_role: str,
) -> SRCPeriodicTask:
    if not action:
        raise HTTPException(
            status_code=404,
            detail="External action not found",
        )
    task = _task_for_action(db, action)
    _require_task_access(db, user, task, min_role=min_role)
    return task


def _action_execution_cancelled(db: Session, action: dict) -> bool:
    execution_id = action.get("periodic_execution_id")
    if not execution_id:
        return False
    execution = db.query(SRCPeriodicExecution).filter_by(id=execution_id).first()
    return bool(execution and (execution.status in {"cancelling", "cancelled"} or cancellation_requested(execution_id)))


def _require_action_execution_active(db: Session, action: dict):
    try:
        if _action_execution_cancelled(db, action):
            raise HTTPException(409, "The owning execution was cancelled; this action cannot be edited or sent")
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc


def _with_capabilities(db: Session, user: User, action: dict) -> dict:
    try:
        require_module_write_access(db, user, "src_reports")
        _require_action_access(db, user, action, min_role="editor")
        manage = True
    except HTTPException:
        manage = False
    coordination_available = True
    try:
        blocked = _action_execution_cancelled(db, action)
    except RuntimeError:
        blocked = True
        coordination_available = False
    return {**action, "capabilities": {"manage": manage, "edit": manage and not blocked, "send": manage and not blocked},
            "cancellation_coordination_available": coordination_available}


@router.get("")
def list_actions(
    periodic_execution_id: int | None = Query(None),
    periodic_task_id: int | None = Query(None),
    report_id: int | None = Query(None),
    status: str | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    actions = list_external_actions(
        db,
        periodic_execution_id=periodic_execution_id,
        periodic_task_id=periodic_task_id,
        report_id=report_id,
        status=status,
    )
    visible_actions = []
    for action in actions:
        try:
            _require_action_access(db, user, action, min_role="viewer")
        except HTTPException:
            continue
        visible_actions.append(_with_capabilities(db, user, action))
    return {"total": len(visible_actions), "items": visible_actions}


@router.get("/{action_id}")
def get_action(
    action_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    action = get_external_action(db, action_id)
    _require_action_access(db, user, action, min_role="viewer")
    return _with_capabilities(db, user, action)


@router.put("/{action_id}")
def update_action(
    action_id: int,
    body: dict,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    existing = get_external_action(db, action_id)
    task = _require_action_access(db, user, existing, min_role="editor")
    with track_periodic_operation(task.id, api_request=True):
        _require_action_execution_active(db, existing)
        try:
            action = update_external_action(
                db,
                action_id,
                proposal_json=body.get("proposal_json"),
                status=body.get("status"),
                user=user,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return action


@router.post("/{action_id}/send")
def send_action(
    action_id: int,
    body: dict,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    approved_payload = body.get("approved_payload")
    if not isinstance(approved_payload, dict):
        raise HTTPException(
            status_code=400,
            detail="approved_payload is required",
        )
    existing = get_external_action(db, action_id)
    task = _require_action_access(db, user, existing, min_role="editor")
    with track_periodic_operation(task.id, api_request=True):
        _require_action_execution_active(db, existing)
        try:
            result = send_external_action(
                db,
                action_id,
                approved_payload=approved_payload,
                user=user,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        if result.get("status") == "rejected":
            raise HTTPException(
                status_code=409,
                detail=result.get("detail", "Action rejected"),
            )

        return result


@router.post("/{action_id}/cancel")
def cancel_action(
    action_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    existing = get_external_action(db, action_id)
    _require_action_access(db, user, existing, min_role="editor")
    try:
        result = cancel_external_action(db, action_id, user=user)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return result


@router.post("/{action_id}/reconcile")
def reconcile_action(
    action_id: int,
    body: dict | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    existing = get_external_action(db, action_id)
    _require_action_access(db, user, existing, min_role="editor")
    try:
        result = reconcile_external_action(
            db,
            action_id,
            note=(body or {}).get("note"),
            user=user,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return result
