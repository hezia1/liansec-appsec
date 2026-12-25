"""Available tools API — list, status, and DB update."""

import logging
from fastapi import APIRouter, Depends, HTTPException

from backend.core.auth import get_current_user, require_role
from backend.core.audit import audit_logger
from backend.db.models import User
from backend.tools import tool_registry, register_default_plugins
from backend.tasks.grype_db_task import (
    get_grype_db_status_task,
    update_grype_db_task,
)
from pydantic import BaseModel, Field
from backend.services import tool_updates

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/tools", tags=["tools"])


@router.get("/available")
async def list_available_tools(user: User = Depends(get_current_user)):
    """Return list of registered tool plugins and their availability status."""
    register_default_plugins()
    return {"tools": tool_registry.get_info()}


@router.post("/grype/update-db")
async def update_grype_db(user: User = Depends(require_role("admin"))):
    """Trigger Grype vulnerability database update in the worker. Admin only."""
    import os
    if os.getenv('LIANSEC_MANAGED_UPDATES') == 'true':
        tool_updates.request_update('data')
        return {'status': 'queued', 'message': '已加入统一漏洞库更新队列'}
    try:
        celery_result = update_grype_db_task.delay(
            triggered_by=f"user:{getattr(user, 'username', user.id)}",
        )
    except Exception as e:
        logger.error("Failed to dispatch Grype DB update: %s", e)
        raise HTTPException(status_code=500, detail=f"Failed to dispatch update: {e}") from e

    audit_logger.log(
        action="tool.db_update",
        user=user,
        resource_type="tool",
        resource_id="grype",
        details={
            "status": "queued",
            "celery_task_id": celery_result.id,
        },
    )

    return {
        "status": "queued",
        "celery_task_id": celery_result.id,
        "message": "Grype DB update dispatched to worker",
    }


@router.get("/grype/db-status")
async def grype_db_status(user: User = Depends(get_current_user)):
    """Get Grype vulnerability database status from the worker."""
    try:
        celery_result = get_grype_db_status_task.delay()
        return celery_result.get(timeout=10)
    except Exception as e:
        logger.warning("Worker Grype DB status failed, trying local fallback: %s", e)

    # Fallback for dev/test environments where Grype is installed beside the API.
    register_default_plugins()
    grype = tool_registry.get("grype")
    if not grype or not grype.is_available():
        return {
            "available": False,
            "error": "Grype not installed or worker unavailable",
        }

    return grype.get_db_status()


class UpdateGroupSettings(BaseModel):
    enabled: bool = False
    interval_days: int = Field(default=7, ge=1, le=365, strict=True)


class ToolUpdateSettings(BaseModel):
    engines: UpdateGroupSettings
    data: UpdateGroupSettings


@router.get('/updates')
async def tool_update_status(user: User = Depends(require_role('admin'))):
    return tool_updates.status()


@router.put('/updates/settings')
async def tool_update_settings(body: ToolUpdateSettings, user: User = Depends(require_role('admin'))):
    tool_updates.configure(body.model_dump())
    audit_logger.log(action='tool.update_settings', user=user, resource_type='tool', resource_id='updates', details=body.model_dump())
    return tool_updates.status()


@router.post('/updates/run/{group}')
async def tool_update_now(group: str, user: User = Depends(require_role('admin'))):
    if group not in tool_updates.GROUPS:
        raise HTTPException(status_code=400, detail='未知更新类型')
    tool_updates.request_update(group)
    audit_logger.log(action='tool.update_request', user=user, resource_type='tool', resource_id=group)
    return {'status': 'queued', 'message': '更新已排队，后台每分钟检查一次'}
