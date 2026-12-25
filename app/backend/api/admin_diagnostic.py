"""Task-level diagnostic export API.

Exports diagnostic packages filtered by task type and ID. Enables:
customer reports bug -> clicks export -> sends JSON to vendor -> vendor
analyzes locally.
"""

import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user, get_user_project_ids
from backend.core.database import get_db
from backend.core.diagnostic import (
    _parse_log_lines,
    _filter_logs,
    _get_system_info,
    _serialize_request_error,
    _redact_message,
    _get_log_dir,
    WORKER_LOG_FILE,
)
from backend.core.redact import redact_json_leaves
from backend.db.models import (
    Project, ProjectSBOM, ScanTask, VulnTest, SkillCreationTask,
    SkillMapping, RequestError, User,
)
from backend.services.package_credential_resolver import redact_package_secret_payload
from backend.services.scan_diagnostics import list_scan_diagnostics

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/projects/{project_id}/diagnostic",
    tags=["diagnostic"],
)

VALID_TYPES = {"scan", "vuln_test", "graph", "knowledge", "skill", "all"}


# ---------------------------------------------------------------------------
# Worker log collection helpers
# ---------------------------------------------------------------------------

def _collect_worker_logs_by_celery_id(celery_task_id: str) -> list[dict]:
    """Collect worker JSONL log entries matching a Celery task ID."""
    log_dir = _get_log_dir()
    log_file = log_dir / WORKER_LOG_FILE
    entries = _parse_log_lines(log_file)
    return [e for e in entries if e.get("celery_task_id") == celery_task_id]


def _collect_worker_logs_by_module(
    module_pattern: str,
    since: datetime,
    until: datetime,
) -> list[dict]:
    """Collect worker JSONL log entries matching a module name pattern within a time window."""
    log_dir = _get_log_dir()
    log_file = log_dir / WORKER_LOG_FILE
    entries = _parse_log_lines(log_file)
    return _filter_logs(entries, module=module_pattern, since=since, until=until)


def _collect_request_errors_by_celery_id(
    db: Session, celery_task_id: str,
) -> list[dict]:
    """Collect request_errors matching a Celery task ID."""
    rows = (
        db.query(RequestError)
        .filter(RequestError.celery_task_id == celery_task_id)
        .order_by(RequestError.created_at.desc())
        .all()
    )
    return [_serialize_request_error(r) for r in rows]


def _check_project_access(db: Session, user: User, project_id: int) -> Project:
    """Verify user has access to the project."""
    project = db.query(Project).filter_by(id=project_id, is_active=True).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")
    return project


# ---------------------------------------------------------------------------
# Per-type serializers
# ---------------------------------------------------------------------------

def _serialize_scan_meta(scan: ScanTask) -> dict:
    """Serialize ScanTask fields for diagnostic export."""
    return {
        "id": scan.id,
        "project_id": scan.project_id,
        "status": scan.status,
        "scan_type": scan.scan_type,
        "scan_mode": scan.scan_mode,
        "branch": scan.branch,
        "commit_sha": scan.commit_sha,
        "celery_task_id": scan.celery_task_id,
        "error_message": scan.error_message,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "duration_ms": scan.duration_ms,
        "ai_scan_succeeded": scan.ai_scan_succeeded,
        "grype_scan_succeeded": scan.grype_scan_succeeded,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }


def _safe_json_loads(raw: str | None):
    """Parse a JSON field for diagnostic export without failing the export."""
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {"_parse_error": "invalid_json"}


def _redact_diagnostic_value(value):
    """Redact sensitive keys and string patterns in diagnostic JSON."""
    value = redact_json_leaves(value)
    value = redact_package_secret_payload(value)
    if isinstance(value, dict):
        return {
            key: _redact_diagnostic_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_diagnostic_value(item) for item in value]
    if isinstance(value, str):
        return _redact_message(value)
    return value


def _redact_diagnostic_payload(payload: dict) -> dict:
    """Apply package-manager secret redaction to a diagnostic payload."""
    return redact_package_secret_payload(payload)


def _collect_sca_diagnostics(db: Session, scan: ScanTask) -> list[dict]:
    """Collect SBOM-linked SCA diagnostics for a scan task."""
    sboms = (
        db.query(ProjectSBOM)
        .filter(ProjectSBOM.scan_task_id == scan.id)
        .order_by(ProjectSBOM.created_at.desc())
        .all()
    )
    diagnostics = []
    for sbom in sboms:
        diagnostics.append({
            "sbom_id": sbom.id,
            "branch": sbom.branch,
            "total_components": sbom.total_components,
            "total_vulnerabilities": sbom.total_vulnerabilities,
            "dependency_graph_status": sbom.dependency_graph_status,
            "dependency_graph_coverage": sbom.dependency_graph_coverage,
            "dependency_graph_summary": _redact_diagnostic_value(
                _safe_json_loads(sbom.dependency_graph_summary)
            ),
            "sca_diagnostics": _redact_diagnostic_value(
                _safe_json_loads(sbom.sca_diagnostics)
            ),
        })
    return diagnostics


def _collect_task_diagnostic_events(
    db: Session,
    *,
    project_id: int | None,
    task_type: str,
    task_id: int,
) -> dict:
    return list_scan_diagnostics(
        db,
        project_id=project_id,
        task_type=task_type,
        task_id=task_id,
    )


def _serialize_vuln_test_meta(vt: VulnTest) -> dict:
    """Serialize VulnTest fields for diagnostic export."""
    return {
        "id": vt.id,
        "project_id": vt.project_id,
        "test_type": vt.test_type,
        "test_mode": vt.test_mode,
        "status": vt.status,
        "target_url": vt.target_url,
        "celery_task_id": vt.celery_task_id,
        "error_message": vt.error_message,
        "started_at": vt.started_at.isoformat() if vt.started_at else None,
        "completed_at": vt.completed_at.isoformat() if vt.completed_at else None,
        "duration_ms": vt.duration_ms,
        "created_at": vt.created_at.isoformat() if vt.created_at else None,
    }


def _serialize_skill_meta(task: SkillCreationTask) -> dict:
    """Serialize SkillCreationTask fields for diagnostic export."""
    return {
        "id": task.id,
        "name": task.name,
        "mode": task.mode,
        "status": task.status,
        "result_skill_name": task.result_skill_name,
        "celery_task_id": task.celery_task_id,
        "error_message": task.error_message,
        "created_at": task.created_at.isoformat() if task.created_at else None,
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
    }


# ---------------------------------------------------------------------------
# Per-type collectors
# ---------------------------------------------------------------------------

def _collect_scan_diagnostic(db: Session, project_id: int, scan_id: int) -> dict:
    """Collect diagnostic data for a specific scan task."""
    scan = (
        db.query(ScanTask)
        .filter(ScanTask.id == scan_id, ScanTask.project_id == project_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found in this project")

    worker_logs = []
    request_errors = []
    if scan.celery_task_id:
        worker_logs = _collect_worker_logs_by_celery_id(scan.celery_task_id)
        request_errors = _collect_request_errors_by_celery_id(db, scan.celery_task_id)
    diagnostic_events = _collect_task_diagnostic_events(
        db,
        project_id=project_id,
        task_type="scan",
        task_id=scan.id,
    )

    return _redact_diagnostic_payload({
        "type": "scan",
        "id": scan.id,
        "project_id": project_id,
        "task_meta": _serialize_scan_meta(scan),
        "task_log": scan.log_text or "",
        "error_message": scan.error_message or "",
        "worker_logs": worker_logs,
        "request_errors": request_errors,
        "diagnostic_events": diagnostic_events["events"],
        "diagnostic_events_truncated": diagnostic_events["truncated"],
        "sca_diagnostics": _collect_sca_diagnostics(db, scan),
        "system_info": _get_system_info(db),
        "exported_at": datetime.now(timezone.utc).isoformat(),
    })


def _collect_vuln_test_diagnostic(db: Session, project_id: int, vt_id: int) -> dict:
    """Collect diagnostic data for a specific vuln test."""
    vt = (
        db.query(VulnTest)
        .filter(VulnTest.id == vt_id, VulnTest.project_id == project_id)
        .first()
    )
    if not vt:
        raise HTTPException(status_code=404, detail="VulnTest not found in this project")

    worker_logs = []
    request_errors = []
    if vt.celery_task_id:
        worker_logs = _collect_worker_logs_by_celery_id(vt.celery_task_id)
        request_errors = _collect_request_errors_by_celery_id(db, vt.celery_task_id)

    return _redact_diagnostic_payload({
        "type": "vuln_test",
        "id": vt.id,
        "project_id": project_id,
        "task_meta": _serialize_vuln_test_meta(vt),
        "task_log": vt.execution_log or "",
        "error_message": vt.error_message or "",
        "worker_logs": worker_logs,
        "request_errors": request_errors,
        "system_info": _get_system_info(db),
        "exported_at": datetime.now(timezone.utc).isoformat(),
    })


def _collect_graph_diagnostic(db: Session, project_id: int) -> dict:
    """Collect diagnostic data for graph build status."""
    project = db.query(Project).filter_by(id=project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    since = (project.graph_last_updated or datetime.now(timezone.utc)) - timedelta(hours=1)
    until = (project.graph_last_updated or datetime.now(timezone.utc)) + timedelta(hours=1)

    worker_logs = _collect_worker_logs_by_module("graph_builder", since=since, until=until)
    worker_logs += _collect_worker_logs_by_module("graph_task", since=since, until=until)

    return _redact_diagnostic_payload({
        "type": "graph",
        "project_id": project_id,
        "task_meta": {
            "has_graph": project.has_graph,
            "graph_node_count": project.graph_node_count,
            "graph_edge_count": project.graph_edge_count,
            "graph_last_updated": project.graph_last_updated.isoformat() if project.graph_last_updated else None,
            "graph_branch": project.graph_branch,
            "graph_commit_sha": project.graph_commit_sha,
        },
        "task_log": "",
        "error_message": "",
        "worker_logs": worker_logs,
        "request_errors": [],
        "system_info": _get_system_info(db),
        "exported_at": datetime.now(timezone.utc).isoformat(),
    })


def _collect_knowledge_diagnostic(db: Session, project_id: int) -> dict:
    """Collect diagnostic data for knowledge extraction status."""
    project = db.query(Project).filter_by(id=project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    now = datetime.now(timezone.utc)
    worker_logs = _collect_worker_logs_by_module(
        "knowledge_sync", since=now - timedelta(hours=24), until=now,
    )

    return _redact_diagnostic_payload({
        "type": "knowledge",
        "project_id": project_id,
        "task_meta": {
            "knowledge_status": project.knowledge_status,
            "knowledge_error": project.knowledge_error,
        },
        "task_log": "",
        "error_message": project.knowledge_error or "",
        "worker_logs": worker_logs,
        "request_errors": [],
        "system_info": _get_system_info(db),
        "exported_at": datetime.now(timezone.utc).isoformat(),
    })


def _collect_skill_diagnostic(db: Session, project_id: int, skill_name: str) -> dict:
    """Collect diagnostic data for a skill creation task."""
    task = (
        db.query(SkillCreationTask)
        .filter(SkillCreationTask.result_skill_name == skill_name)
        .order_by(SkillCreationTask.created_at.desc())
        .first()
    )
    if not task:
        raise HTTPException(status_code=404, detail=f"Skill creation task not found for '{skill_name}'")

    worker_logs = []
    request_errors = []
    if task.celery_task_id:
        worker_logs = _collect_worker_logs_by_celery_id(task.celery_task_id)
        request_errors = _collect_request_errors_by_celery_id(db, task.celery_task_id)

    return _redact_diagnostic_payload({
        "type": "skill",
        "project_id": project_id,
        "task_meta": _serialize_skill_meta(task),
        "task_log": "",
        "error_message": task.error_message or "",
        "worker_logs": worker_logs,
        "request_errors": request_errors,
        "system_info": _get_system_info(db),
        "exported_at": datetime.now(timezone.utc).isoformat(),
    })


def _collect_all_diagnostic(db: Session, project_id: int, hours: int = 24) -> dict:
    """Collect aggregated diagnostic data for all recent failed tasks."""
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    # Failed scans
    failed_scans = (
        db.query(ScanTask)
        .filter(
            ScanTask.project_id == project_id,
            ScanTask.created_at >= cutoff,
            (ScanTask.status == "failed") | (ScanTask.error_message.isnot(None)),
        )
        .order_by(ScanTask.created_at.desc())
        .all()
    )

    # Failed vuln tests
    failed_vts = (
        db.query(VulnTest)
        .filter(
            VulnTest.project_id == project_id,
            VulnTest.created_at >= cutoff,
            VulnTest.status == "failed",
        )
        .order_by(VulnTest.created_at.desc())
        .all()
    )

    # Failed skill creation tasks
    failed_skills = (
        db.query(SkillCreationTask)
        .filter(
            SkillCreationTask.created_at >= cutoff,
            SkillCreationTask.error_message.isnot(None),
        )
        .order_by(SkillCreationTask.created_at.desc())
        .all()
    )

    # Graph/knowledge status
    project = db.query(Project).filter_by(id=project_id).first()

    # Merge worker logs from all failed tasks
    merged_worker_logs = []
    merged_request_errors = []
    for scan in failed_scans:
        if scan.celery_task_id:
            merged_worker_logs += _collect_worker_logs_by_celery_id(scan.celery_task_id)
            merged_request_errors += _collect_request_errors_by_celery_id(db, scan.celery_task_id)
    for vt in failed_vts:
        if vt.celery_task_id:
            merged_worker_logs += _collect_worker_logs_by_celery_id(vt.celery_task_id)
            merged_request_errors += _collect_request_errors_by_celery_id(db, vt.celery_task_id)

    return _redact_diagnostic_payload({
        "type": "all",
        "project_id": project_id,
        "hours": hours,
        "failed_scans": [_serialize_scan_meta(s) for s in failed_scans],
        "failed_vuln_tests": [_serialize_vuln_test_meta(v) for v in failed_vts],
        "failed_skills": [_serialize_skill_meta(s) for s in failed_skills],
        "graph_status": {
            "has_graph": project.has_graph if project else False,
            "graph_node_count": project.graph_node_count if project else 0,
            "knowledge_status": project.knowledge_status if project else "unknown",
            "knowledge_error": project.knowledge_error if project else None,
        },
        "worker_logs": merged_worker_logs,
        "request_errors": merged_request_errors,
        "system_info": _get_system_info(db),
        "exported_at": datetime.now(timezone.utc).isoformat(),
    })


# ---------------------------------------------------------------------------
# REST Endpoint
# ---------------------------------------------------------------------------

@router.get("/export")
async def export_diagnostic(
    project_id: int,
    type: str = Query(..., description="Task type: scan/vuln_test/graph/knowledge/skill/all"),
    id: Optional[int] = Query(None, description="Task ID (required for scan/vuln_test)"),
    name: Optional[str] = Query(None, description="Skill name (required for skill)"),
    hours: int = Query(24, ge=1, le=720, description="Time window for type=all (hours)"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Export a diagnostic package for a specific task type.

    Returns a JSON file download with task metadata, logs, worker logs,
    and system information for vendor troubleshooting.
    """
    if type not in VALID_TYPES:
        raise HTTPException(status_code=400, detail=f"Invalid type. Must be one of: {', '.join(sorted(VALID_TYPES))}")

    _check_project_access(db, user, project_id)

    # Validate required params
    if type in ("scan", "vuln_test") and id is None:
        raise HTTPException(status_code=400, detail=f"'id' parameter is required for type={type}")
    if type == "skill" and not name:
        raise HTTPException(status_code=400, detail="'name' parameter is required for type=skill")

    # Dispatch to collector
    if type == "scan":
        data = _collect_scan_diagnostic(db, project_id, id)
    elif type == "vuln_test":
        data = _collect_vuln_test_diagnostic(db, project_id, id)
    elif type == "graph":
        data = _collect_graph_diagnostic(db, project_id)
    elif type == "knowledge":
        data = _collect_knowledge_diagnostic(db, project_id)
    elif type == "skill":
        data = _collect_skill_diagnostic(db, project_id, name)
    elif type == "all":
        data = _collect_all_diagnostic(db, project_id, hours=hours)
    else:
        raise HTTPException(status_code=400, detail="Unknown type")

    # Build filename
    filename = f"liansec-diag-{type}"
    if id:
        filename += f"-{id}"
    elif name:
        filename += f"-{name}"
    filename += f"-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}.json"

    return JSONResponse(
        content=redact_package_secret_payload(data),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/events")
async def list_diagnostic_events(
    project_id: int,
    type: str = Query(description="Task type. First phase supports scan."),
    id: int = Query(description="Task ID"),
    limit: int = Query(1000, ge=1, le=1000),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _check_project_access(db, user, project_id)
    if type != "scan":
        raise HTTPException(
            status_code=400,
            detail="Only type=scan is project-scoped",
        )
    scan = (
        db.query(ScanTask)
        .filter(ScanTask.id == id, ScanTask.project_id == project_id)
        .first()
    )
    if not scan:
        raise HTTPException(
            status_code=404,
            detail="Scan not found in this project",
        )
    return list_scan_diagnostics(
        db,
        project_id=project_id,
        task_type="scan",
        task_id=id,
        limit=limit,
    )
