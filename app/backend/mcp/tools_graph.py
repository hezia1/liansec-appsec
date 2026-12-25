"""MCP tools for code graph, graph status, build graph, and skill listing."""

import json
import logging
from sqlalchemy.orm import Session

from backend.mcp.server import mcp
from backend.mcp.auth import get_mcp_user_id, get_user_project_ids, check_permission
from backend.core.database import SessionLocal
from backend.db.models import Project, SkillMapping, SkillCreationTask

logger = logging.getLogger(__name__)


def _db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _error_response(message: str, code: str = "error") -> dict:
    return {"error": True, "code": code, "message": message}


def _check_project_access(db: Session, project_id: int) -> bool:
    user_id = get_mcp_user_id()
    if not user_id:
        return False
    accessible = get_user_project_ids(db, int(user_id))
    return project_id in accessible


@mcp.tool()
def get_security_graph(project_id: int) -> dict:
    """Get code graph data (nodes, edges, communities, business knowledge) for a project.

    Reuses GraphBuilder.query_graph_data() which reads from the CRG SQLite database,
    same pattern as the REST endpoint at /api/projects/{id}/security-graph.

    Args:
        project_id: Project ID.

    Returns:
        Dict with nodes, edges, combos, metadata, business_knowledge, wiki.
    """
    try:
        with next(_db_session()) as db:
            if not _check_project_access(db, project_id):
                return _error_response("No access to project", code="forbidden")

            project = db.query(Project).filter_by(id=project_id).first()
            if not project or not project.has_graph:
                return _error_response("No graph built for this project. Use build_graph first.", code="no_graph")

            from backend.services.graph_builder import GraphBuilder
            from backend.services.knowledge_sync import load_business_knowledge, load_wiki

            gb = GraphBuilder(project_id)
            if not gb.graph_db.exists():
                return _error_response("Graph database not found", code="no_graph")

            # Query CRG SQLite for nodes + edges (same as REST endpoint)
            graph_data = gb.query_graph_data(max_nodes=500, max_edges=2000)
            metadata = gb._load_metadata()

            # Build combos from community summaries
            combos = []
            for cs in graph_data.get("communities", []):
                combos.append({
                    "id": cs["id"],
                    "label": cs["name"],
                    "description": cs.get("purpose", ""),
                    "language": cs.get("language", ""),
                    "size": cs.get("size", 0),
                })

            # Load business knowledge + wiki
            bk = load_business_knowledge(project_id)
            wiki = load_wiki(project_id)

            return {
                "project_id": project_id,
                "node_count": project.graph_node_count,
                "edge_count": project.graph_edge_count,
                "nodes": graph_data.get("nodes", []),
                "edges": graph_data.get("edges", []),
                "combos": combos,
                "metadata": metadata,
                "business_knowledge": bk,
                "wiki": wiki[:10000] if wiki else "",
            }
    except Exception as e:
        logger.error("mcp.get_security_graph error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def get_graph_status(project_id: int) -> dict:
    """Get graph build and knowledge extraction status for a project.

    Args:
        project_id: Project ID.

    Returns:
        Dict with graph build status fields and knowledge extraction status.
    """
    try:
        with next(_db_session()) as db:
            if not _check_project_access(db, project_id):
                return _error_response("No access to project", code="forbidden")

            project = db.query(Project).filter_by(id=project_id).first()
            if not project:
                return _error_response("Project not found", code="not_found")

            return {
                "project_id": project_id,
                "has_graph": project.has_graph,
                "graph_built_at": project.graph_last_updated.isoformat() if project.graph_last_updated else None,
                "node_count": project.graph_node_count,
                "edge_count": project.graph_edge_count,
                "graph_branch": project.graph_branch,
                "graph_commit_sha": project.graph_commit_sha,
                "knowledge_status": project.knowledge_status,
                "knowledge_error": project.knowledge_error,
            }
    except Exception as e:
        logger.error("mcp.get_graph_status error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def build_graph(project_id: int) -> dict:
    """Trigger an async graph build for a project via Celery.

    Requires the project to have a repo_url or local_path configured.

    Args:
        project_id: Project ID.

    Returns:
        Dict with "queued" status and task_id, or error if already building.
    """
    try:
        check_permission("user")
    except Exception:
        return _error_response("Requires user role or higher", code="forbidden")

    try:
        with next(_db_session()) as db:
            if not _check_project_access(db, project_id):
                return _error_response("No access to project", code="forbidden")

            project = db.query(Project).filter_by(id=project_id).first()
            if not project:
                return _error_response("Project not found", code="not_found")

            if not project.repo_url and not project.local_path:
                return _error_response(
                    "Project has no repo_url or local_path configured. Cannot build graph.",
                    code="no_workspace",
                )

            # Trigger async graph build
            from backend.tasks.graph_task import build_code_graph
            task = build_code_graph.delay(project_id)

            return {
                "queued": True,
                "task_id": task.id,
                "message": f"Graph build queued for project {project.name}",
            }
    except Exception as e:
        logger.error("mcp.build_graph error: %s", e)
        return _error_response(str(e))


@mcp.tool()
def list_skills(project_id: int) -> dict:
    """List skill mappings with their quality gate results.

    Args:
        project_id: Project ID (for access check; lists all active skills).

    Returns:
        Dict with "skills" list containing name, quality score, and issues.
    """
    try:
        with next(_db_session()) as db:
            if not _check_project_access(db, project_id):
                return _error_response("No access to project", code="forbidden")

            skills = (
                db.query(SkillMapping)
                .filter(SkillMapping.is_active == True)
                .order_by(SkillMapping.created_at.desc())
                .all()
            )

            items = []
            for skill in skills:
                # Find latest creation task for this skill
                creation_task = (
                    db.query(SkillCreationTask)
                    .filter(SkillCreationTask.result_skill_name == skill.skill_name)
                    .order_by(SkillCreationTask.created_at.desc())
                    .first()
                )

                items.append({
                    "name": skill.skill_name,
                    "display_name": skill.display_name,
                    "skill_type": skill.skill_type,
                    "category": skill.skill_category,
                    "is_bundled": skill.is_bundled,
                    "created_at": skill.created_at.isoformat() if skill.created_at else None,
                    "creation_status": creation_task.status if creation_task else None,
                    "creation_error": creation_task.error_message if creation_task else None,
                })

            return {"skills": items, "total": len(items)}
    except Exception as e:
        logger.error("mcp.list_skills error: %s", e)
        return _error_response(str(e))
