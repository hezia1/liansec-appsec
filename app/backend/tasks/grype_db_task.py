"""Celery tasks for Grype vulnerability database maintenance."""

from __future__ import annotations

import logging

from backend.core.celery_app import celery_app

logger = logging.getLogger(__name__)


@celery_app.task(name="update_grype_db")
def update_grype_db_task(triggered_by: str = "manual") -> dict:
    """Update the Grype vulnerability database in the worker container."""
    import os
    if os.getenv('LIANSEC_MANAGED_UPDATES') == 'true':
        from backend.services.tool_updates import request_update
        request_update('data')
        return {'status': 'queued', 'message': '已加入统一漏洞库更新队列'}
    from backend.tools import register_default_plugins, tool_registry

    register_default_plugins()
    grype = tool_registry.get("grype")
    if not grype or not grype.is_available():
        return {
            "status": "error",
            "available": False,
            "message": "Grype not installed in worker",
            "triggered_by": triggered_by,
        }

    success, message = grype.update_db()
    result = {
        "status": "ok" if success else "error",
        "available": True,
        "message": message,
        "triggered_by": triggered_by,
    }
    if success:
        logger.info("Grype DB update completed via %s", triggered_by)
    else:
        logger.error("Grype DB update failed via %s: %s", triggered_by, message[:500])
    return result


@celery_app.task(name="get_grype_db_status")
def get_grype_db_status_task() -> dict:
    """Return Grype DB status from the worker container."""
    from backend.tools import register_default_plugins, tool_registry

    register_default_plugins()
    grype = tool_registry.get("grype")
    if not grype or not grype.is_available():
        return {"available": False, "error": "Grype not installed in worker"}
    return grype.get_db_status()
