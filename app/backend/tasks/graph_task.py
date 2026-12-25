"""Celery task for independent graph build (not tied to scan)."""

import logging

from backend.core.celery_app import celery_app
from backend.core.database import SessionLocal

logger = logging.getLogger(__name__)


@celery_app.task(name="build_project_graph")
def build_project_graph_task(project_id: int, workspace_dir: str):
    """Build code graph for a project (independent of scans).

    After graph structure is built, chains extract_project_knowledge task
    for async wiki + business knowledge extraction via AI.
    """
    from backend.services.graph_builder import GraphBuilder
    from backend.db.models import Project

    gb = GraphBuilder(project_id)
    stats = gb.build(workspace_dir)

    db = SessionLocal()
    try:
        gb.update_project_model(db)
        # Mark knowledge extraction active before queueing it so destructive
        # project deletion cannot remove the workspace during the queue window.
        project = db.query(Project).get(project_id)
        if project:
            project.knowledge_status = "running"
            project.knowledge_error = None
            db.commit()
    finally:
        db.close()

    # Chain async knowledge extraction (runs after graph build completes)
    try:
        celery_app.send_task(
            "extract_project_knowledge",
            args=[project_id, workspace_dir],
        )
        logger.info(f"Queued knowledge extraction for project {project_id}")
    except Exception as e:
        logger.warning(f"Failed to queue knowledge extraction: {e}")

    return stats


@celery_app.task(name="extract_project_knowledge", soft_time_limit=1800)
def extract_project_knowledge_task(project_id: int, workspace_dir: str):
    """Extract wiki + business knowledge after graph build.

    Runs asynchronously so graph is visible immediately.
    Timeout configurable via knowledge_extraction_timeout_min setting (default 30 min).
    Updates project.knowledge_status in DB for frontend polling.
    """
    from backend.core.config import get_setting
    from backend.services.knowledge_sync import run_knowledge_extraction

    # Update configurable timeout
    timeout_min = int(get_setting("knowledge_extraction_timeout_min") or 30)
    extract_project_knowledge_task.soft_time_limit = timeout_min * 60

    db = SessionLocal()
    try:
        from backend.db.models import Project
        project = db.query(Project).get(project_id)
        if not project:
            logger.error(f"Project {project_id} not found for knowledge extraction")
            return

        project.knowledge_status = "running"
        project.knowledge_error = None
        db.commit()
    finally:
        db.close()

    try:
        results = run_knowledge_extraction(project_id, workspace_dir)

        db = SessionLocal()
        try:
            project = db.query(Project).get(project_id)
            if project:
                errors = []
                if results.get("wiki_error"):
                    errors.append(f"Wiki: {results['wiki_error']}")
                if results.get("business_error"):
                    errors.append(f"Business: {results['business_error']}")
                if results.get("architecture_md_error"):
                    errors.append(f"Architecture: {results['architecture_md_error']}")

                if errors:
                    project.knowledge_status = "failed"
                    project.knowledge_error = "; ".join(errors)
                else:
                    project.knowledge_status = "done"
                    project.knowledge_error = None
                db.commit()
        finally:
            db.close()

        logger.info(f"Knowledge extraction completed for project {project_id}: {results}")

    except Exception as e:
        logger.error(f"Knowledge extraction failed for project {project_id}: {e}")
        db = SessionLocal()
        try:
            project = db.query(Project).get(project_id)
            if project:
                project.knowledge_status = "failed"
                project.knowledge_error = str(e)
                db.commit()
        finally:
            db.close()
