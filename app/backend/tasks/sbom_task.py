"""Celery task for SBOM generation — runs on worker where syft is installed."""

import logging
from datetime import datetime

from backend.core.celery_app import celery_app
from backend.core.database import SessionLocal
from backend.core.trace_context import (
    get_trace_id,
    new_trace_id,
    reset_trace_id,
    set_trace_id,
)

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="generate_sbom")
def generate_sbom_task(
    self,
    project_id: int,
    branch: str,
    repo_url: str | None = None,
    local_path: str | None = None,
    trace_id: str | None = None,
):
    """Generate SBOM for a project branch.

    Clones repo if needed, runs syft, stores result in DB.

    Args:
        trace_id: Optional upstream trace_id (Invariant #13). Defaults to
            None so legacy queued jobs still run.
    """
    import os
    import asyncio

    # Invariant #13: set + reset ContextVar per task body.
    _trace_token = set_trace_id(trace_id or new_trace_id())
    db = SessionLocal()
    workspace_dir = None
    cloned = False

    try:
        # Resolve workspace
        if local_path:
            expanded = os.path.expanduser(local_path)
            if os.path.isdir(expanded):
                workspace_dir = expanded

        if not workspace_dir and repo_url:
            from backend.services.git_manager import clone_repo
            workspace_dir = clone_repo(repo_url, branch=branch)
            cloned = True

        if not workspace_dir:
            logger.error(f"SBOM: no workspace available for project {project_id}")
            return {"success": False, "error": "No workspace available"}

        # Generate SBOM
        from backend.services.sbom_service import generate_and_store_sbom
        loop = asyncio.new_event_loop()
        try:
            sbom = loop.run_until_complete(
                generate_and_store_sbom(db, project_id, workspace_dir, branch=branch)
            )
        finally:
            loop.close()

        if sbom:
            logger.info(f"SBOM generated for project {project_id}/{branch}: {sbom.total_components} components")
            return {
                "success": True,
                "sbom_id": sbom.id,
                "branch": branch,
                "total_components": sbom.total_components,
            }
        else:
            return {"success": False, "error": "Syft returned no SBOM"}

    except Exception as e:
        logger.error(f"SBOM generation failed: {e}", exc_info=True)
        # F-PH2-1: explicit error_sink call because we swallow the exception
        # and return an error dict — Celery's task_failure signal never
        # fires when the task body catches its own exceptions.
        try:
            from backend.services import error_sink
            error_sink.record_task_failure(
                task_id=getattr(self.request, "id", None) if self is not None and hasattr(self, "request") else None,
                task_name="generate_sbom",
                exc=e,
                task_args=None,
                trace_id=get_trace_id(),
                source="celery",
            )
        except Exception:
            logger.exception("Failed to record task failure to error_sink")
        return {"success": False, "error": str(e)}

    finally:
        if cloned and workspace_dir:
            from backend.services.git_manager import cleanup_clone
            cleanup_clone(workspace_dir)
        db.close()
        reset_trace_id(_trace_token)
