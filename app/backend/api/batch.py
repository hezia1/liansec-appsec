"""Batch operations API endpoints."""

import io
import json
import logging
import os
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, UUID4
from sqlalchemy.orm import Session

from backend.core.auth import get_current_user
from backend.core.config import get_setting
from backend.core.module_permissions import require_module_http_access, require_module_write_access, is_module_restricted_user, has_module_admin
from backend.api.projects import _check_project_access
from backend.core.database import get_db
from backend.core.license_entitlements import consume_quota, preflight_quota, require_entitlement
from backend.core.license_errors import LicenseBlocked, as_http_exception
from backend.db.models import BatchJob, Project, User, ScanTask, SkillCreationTask
from backend.services.batch_service import (
    create_staging,
    execute_batch_import,
    generate_template_csv,
    get_staging_dir,
    parse_csv,
    validate_rows,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/batch", tags=["batch"], dependencies=[Depends(require_module_http_access("projects"))])

def _require_import_access(db, user):
    if is_module_restricted_user(db, user) and not has_module_admin(db, user, "projects"):
        raise HTTPException(status_code=403, detail="Project creation requires Projects module admin")

def _owned_staging(upload_id, user):
    path = get_staging_dir(str(upload_id))
    try:
        with open(os.path.join(path, "_owner.json"), encoding="utf-8") as stream:
            owner = json.load(stream)
        age = (datetime.utcnow() - datetime.fromisoformat(owner["created_at"])).total_seconds()
        if owner["user_id"] != user.id or age > int(get_setting("batch_upload_ttl", "1800")):
            raise ValueError("Unavailable staging")
    except (OSError, ValueError, KeyError):
        raise HTTPException(status_code=404, detail="Upload not found or expired. Please re-upload.")
    return path


# --- CSV Import Endpoints ---


@router.get("/template")
def download_template():
    """Download CSV template for batch project import."""
    csv_content = generate_template_csv()
    return StreamingResponse(
        io.BytesIO(csv_content.encode("utf-8")),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=project-import-template.csv"},
    )


@router.post("/projects/validate")
async def validate_csv_upload(
    csv_file: UploadFile = File(...),
    zip_files: list[UploadFile] = File(default=[]),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Upload CSV + ZIPs, validate without creating projects."""
    _require_import_access(db, user)
    max_single_zip = 100 * 1024 * 1024  # 100MB
    max_total = 500 * 1024 * 1024  # 500MB

    content = await csv_file.read()
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="CSV file too large (max 10MB)")

    total_size = len(content)
    for zf in zip_files:
        zf_content = await zf.read()
        if len(zf_content) > max_single_zip:
            raise HTTPException(status_code=413, detail=f"ZIP file '{zf.filename}' exceeds 100MB limit")
        total_size += len(zf_content)
        await zf.seek(0)

    if total_size > max_total:
        raise HTTPException(status_code=413, detail="Total upload exceeds 500MB limit")

    try:
        rows = parse_csv(io.StringIO(content.decode("utf-8-sig")))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"CSV parse error: {e}")

    if not rows:
        raise HTTPException(status_code=400, detail="CSV file is empty or has no data rows")

    zip_filenames = {zf.filename for zf in zip_files}
    if len(zip_filenames) != len(zip_files) or any(not name or "/" in name or "\\" in name or not name.lower().endswith(".zip") for name in zip_filenames):
        raise HTTPException(status_code=400, detail="ZIP filenames must be unique plain filenames ending in .zip")
    if any(row.get("group_name") for row in rows) and not has_module_admin(db, user, "groups"):
        raise HTTPException(status_code=403, detail="Group assignment requires Groups module admin")
    errors = validate_rows(rows, db, zip_filenames)

    upload_id = create_staging(zip_files)
    if not zip_files:
        staging_dir = get_staging_dir(upload_id)
        os.makedirs(staging_dir, exist_ok=True)

    staging_dir = get_staging_dir(upload_id)
    with open(os.path.join(staging_dir, "_owner.json"), "w", encoding="utf-8") as f:
        json.dump({"user_id": user.id, "created_at": datetime.utcnow().isoformat()}, f)
    with open(os.path.join(staging_dir, "_rows.json"), "w", encoding="utf-8") as f:
        json.dump(rows, f)

    error_rows = {e["row"] for e in errors}
    valid_rows = [{"row": i, **row} for i, row in enumerate(rows, start=1) if i not in error_rows]

    return {
        "upload_id": upload_id,
        "total_rows": len(rows),
        "valid_rows": valid_rows,
        "errors": errors,
    }


class BatchExecuteRequest(BaseModel):
    upload_id: UUID4


@router.post("/projects/execute")
def execute_csv_import(
    req: BatchExecuteRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Execute batch project creation from previously validated CSV."""
    _require_import_access(db, user)
    staging_dir = _owned_staging(req.upload_id, user)
    rows_file = os.path.join(staging_dir, "_rows.json")

    if not os.path.exists(rows_file):
        raise HTTPException(status_code=404, detail="Upload not found or expired. Please re-upload.")

    with open(rows_file, encoding="utf-8") as f:
        rows = json.load(f)

    zip_filenames = set()
    for fn in os.listdir(staging_dir):
        if fn.lower().endswith(".zip"):
            zip_filenames.add(fn)
    if any(row.get("group_name") for row in rows) and not has_module_admin(db, user, "groups"):
        raise HTTPException(status_code=403, detail="Group assignment requires Groups module admin")
    errors = validate_rows(rows, db, zip_filenames)
    if errors:
        raise HTTPException(
            status_code=409,
            detail={
                "status": "validation_failed",
                "errors": errors,
                "message": "Some rows failed re-validation (e.g. duplicate project names). Please re-upload.",
            },
        )

    lock = os.path.join(staging_dir, ".executing")
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.close(fd)
    except FileExistsError:
        raise HTTPException(status_code=409, detail="This upload is already executing")
    try:
        result = execute_batch_import(str(req.upload_id), rows, user, db)
    except LicenseBlocked as exc:
        os.unlink(lock)
        raise as_http_exception(exc)
    except Exception:
        if os.path.exists(lock):
            os.unlink(lock)
        raise

    return {
        "status": "partial_failure" if result["created"] and result["failed"] else "failed" if result["failed"] else "completed",
        "created": result["created"],
        "failed": result["failed"],
        "total": len(rows),
        "success_count": len(result["created"]),
        "failed_count": len(result["failed"]),
    }


# --- Batch Operations Endpoints ---


class BatchOperationRequest(BaseModel):
    project_ids: list[int] = Field(min_length=1, max_length=500)
    operation: str  # build_graph | create_skill | scan
    options: dict = Field(default_factory=dict)


def normalize_batch_scan_options(options: dict | None) -> dict[str, bool]:
    """Normalize batch scan options to explicit SAST/SCA booleans."""
    options = options or {}
    scan_type = options.get("scan_type")
    scan_mode = options.get("scan_mode")
    enable_sast = options.get("enable_sast")
    enable_sca = options.get("enable_sca")
    tool_types = options.get("tool_types")
    has_sca_tool = tool_types and ("sca" in tool_types or "grype" in tool_types)

    default_sca_only = scan_type is None and scan_mode in (
        "sca",
        "sbom",
        "sca_denoise",
    )
    legacy_tool_sca = (
        scan_type in ("sca", "grype")
        or (scan_type == "tool" and (not tool_types or has_sca_tool))
        or (scan_type is None and has_sca_tool)
    )
    if enable_sast is None:
        enable_sast = not default_sca_only and not legacy_tool_sca and (
            scan_type in ("sast", "both", "ai") or scan_type is None
        )
    if enable_sca is None:
        enable_sca = default_sca_only or legacy_tool_sca or scan_type == "both"

    return {"enable_sast": bool(enable_sast), "enable_sca": bool(enable_sca)}


def _batch_operation_units(
    req: BatchOperationRequest,
    project_count: int | None = None,
) -> dict[str, int]:
    """Return module quota units required for a batch operation."""
    if req.operation != "scan":
        return {}

    count = project_count if project_count is not None else len(set(req.project_ids))
    normalized = normalize_batch_scan_options(req.options)
    units: dict[str, int] = {}
    if normalized["enable_sast"]:
        units["sast"] = count
    if normalized["enable_sca"]:
        units["sca"] = count
    return units


def dispatch_batch_orchestrator(batch_job_id: int):
    """Dispatch the batch orchestrator Celery task."""
    try:
        from backend.tasks.batch_task import batch_orchestrator_task
        batch_orchestrator_task.delay(batch_job_id)
    except Exception as e:
        logger.warning("Batch dispatch failed: %s", e)
        raise HTTPException(status_code=503, detail="Queue unavailable; batch marked failed")


def _can_read_job(db, user, job):
    try:
        for item in json.loads(job.items or "[]"):
            _check_project_access(db, user, item["project_id"])
        return True
    except HTTPException:
        return False


def _batch_jobs_query_for_user(db: Session, user: User):
    query = db.query(BatchJob)
    if user.role != "admin":
        query = query.filter(BatchJob.created_by == user.id)
    return query


@router.post("/operations")
def create_batch_operation(
    req: BatchOperationRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Submit a batch operation (scan/build_graph/create_skill) for multiple projects."""
    if req.operation not in ("build_graph", "create_skill", "scan"):
        raise HTTPException(status_code=400, detail=f"Invalid operation: {req.operation}")

    if not req.project_ids:
        raise HTTPException(status_code=400, detail="No projects selected")

    # Verify projects exist and are active
    projects = (
        db.query(Project)
        .filter(
            Project.id.in_(req.project_ids),
            # SQLAlchemy boolean expression; avoid Python "is True".
            Project.is_active == True,  # noqa: E712
        )
        .all()
    )
    found_ids = {p.id for p in projects}
    missing = sorted(set(req.project_ids) - found_ids)
    if missing:
        raise HTTPException(
            status_code=404,
            detail=f"Projects not found or inactive: {missing}",
        )

    for project in projects:
        _check_project_access(db, user, project.id, min_role="editor")
    if req.operation in {"scan", "create_skill"}:
        require_module_write_access(db, user, "scans" if req.operation == "scan" else "skills")

    if req.operation == "scan":
        normalized_scan = normalize_batch_scan_options(req.options)
        if not normalized_scan["enable_sast"] and not normalized_scan["enable_sca"]:
            raise HTTPException(
                status_code=400,
                detail="At least one scan module must be enabled: SAST or SCA",
            )

    units = _batch_operation_units(req, project_count=len(projects))
    license_context = {
        "entry_point": "batch",
        "operation": req.operation,
        "options": req.options,
    }
    try:
        if req.operation == "scan":
            preflight_quota(db, units, context=license_context)
        elif req.operation == "create_skill":
            require_entitlement(db, "sast", context=license_context)
    except LicenseBlocked as error:
        raise as_http_exception(error)

    if req.operation == "scan":
        concurrency = int(get_setting("max_concurrent_scans", "4"))
    else:
        concurrency = int(get_setting("batch_concurrency", "2"))

    items = [
        {"project_id": p.id, "project_name": p.name, "status": "pending", "error": None, "task_id": None}
        for p in projects
    ]

    job = BatchJob(
        job_type=req.operation,
        status="running",
        total_count=len(projects),
        concurrency=concurrency,
        items=json.dumps(items),
        options=json.dumps(req.options),
        created_by=user.id,
    )
    db.add(job)
    db.flush()

    if req.operation == "scan":
        try:
            consume_quota(
                db,
                units,
                reason="scan_create",
                task_type="batch_scan",
                task_ids={module: [job.id] * count for module, count in units.items()},
                request_id=f"batch:{job.id}",
                created_by=user.id,
                metadata=license_context,
            )
        except LicenseBlocked as error:
            db.rollback()
            raise as_http_exception(error)

    db.commit()
    db.refresh(job)

    # Dispatch orchestrator
    try:
        dispatch_batch_orchestrator(job.id)
    except HTTPException:
        job.status = "failed"
        job.failed_count = len(items)
        job.items = json.dumps([{**item, "status": "failed", "error": "Queue unavailable"} for item in items])
        job.completed_at = datetime.utcnow()
        db.commit()
        raise

    return {
        "batch_job_id": job.id,
        "status": "running",
        "total_count": len(projects),
    }


@router.post("/jobs/{job_id}/cancel")
def cancel_batch_job(
    job_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Cancel a pending or running batch job and revoke its child tasks."""
    job = db.query(BatchJob).filter(BatchJob.id == job_id).with_for_update().first()
    if not job:
        raise HTTPException(status_code=404, detail="Batch job not found")

    if user.role != "admin" and job.created_by != user.id:
        raise HTTPException(status_code=403, detail="Not authorized to cancel this job")

    if job.status not in ("pending", "validating", "running"):
        raise HTTPException(status_code=400, detail=f"Cannot cancel job in {job.status} status")

    for item in json.loads(job.items or "[]"):
        _check_project_access(db, user, item["project_id"], min_role="editor")
    from backend.core.celery_app import celery_app

    items = json.loads(job.items) if job.items else []
    revoked = 0
    if job.job_type in {"scan", "create_skill"}:
        require_module_write_access(db, user, "scans" if job.job_type == "scan" else "skills")
    for item in items:
        if item.get("status") not in ("pending", "running"):
            continue
        task_ids = list((item.get("task_ids") or {}).values()) or ([item["task_id"]] if item.get("task_id") else [])
        for task_id in task_ids:
            if job.job_type in {"scan", "create_skill"}:
                model = ScanTask if job.job_type == "scan" else SkillCreationTask
                child = db.query(model).filter(model.id == int(task_id)).first()
                if not child or child.status not in {"pending", "running"}:
                    continue
                queue_id = child.celery_task_id
                child.status = "cancelled"
                child.completed_at = datetime.utcnow()
            else:
                queue_id = task_id
            if queue_id:
                try:
                    celery_app.control.revoke(queue_id, terminate=True, signal="SIGTERM")
                    revoked += 1
                except Exception:
                    db.rollback()
                    raise HTTPException(status_code=503, detail="Could not cancel child tasks; retry cancellation")
        item["status"] = "cancelled"
    job.status = "cancelled"
    job.items = json.dumps(items)
    job.completed_at = datetime.utcnow()
    db.commit()

    logger.info(f"Batch job {job_id} cancelled, revoked {revoked} child tasks")

    from backend.core.audit import audit_logger
    audit_logger.log(action="batch.cancel", user=user, resource_type="batch_job", resource_id=str(job_id))

    return {"id": job.id, "status": "cancelled", "revoked_tasks": revoked}


@router.get("/jobs/{job_id}")
def get_batch_job(
    job_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get batch job progress."""
    job = (
        _batch_jobs_query_for_user(db, user)
        .filter(BatchJob.id == job_id)
        .first()
    )
    if not job or not _can_read_job(db, user, job):
        raise HTTPException(status_code=404, detail="Batch job not found")

    items = json.loads(job.items) if job.items else []
    running_count = sum(1 for it in items if it.get("status") == "running")
    pending_count = sum(1 for it in items if it.get("status") == "pending")

    can_cancel = job.status in {"pending", "validating", "running"}
    if can_cancel:
        try:
            require_module_write_access(db, user, "projects")
            if job.job_type in {"scan", "create_skill"}:
                require_module_write_access(db, user, "scans" if job.job_type == "scan" else "skills")
            for item in items:
                _check_project_access(db, user, item["project_id"], min_role="editor")
        except HTTPException:
            can_cancel = False
    return {
        "capabilities": {"cancel": can_cancel},
        "id": job.id,
        "job_type": job.job_type,
        "status": job.status,
        "total_count": job.total_count,
        "success_count": job.success_count,
        "failed_count": job.failed_count,
        "running_count": running_count,
        "pending_count": pending_count,
        "items": items,
        "created_at": str(job.created_at) if job.created_at else None,
        "completed_at": str(job.completed_at) if job.completed_at else None,
    }


@router.get("/jobs")
def list_batch_jobs(
    job_type: str | None = None,
    status: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """List batch job history."""
    query = _batch_jobs_query_for_user(db, user)
    if job_type:
        query = query.filter(BatchJob.job_type == job_type)
    if status:
        query = query.filter(BatchJob.status == status)

    visible = [job for job in query.order_by(BatchJob.created_at.desc()).all() if _can_read_job(db, user, job)]
    total = len(visible)
    jobs = visible[(page - 1) * page_size:page * page_size]

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": j.id,
                "job_type": j.job_type,
                "status": j.status,
                "total_count": j.total_count,
                "success_count": j.success_count,
                "failed_count": j.failed_count,
                "created_at": str(j.created_at) if j.created_at else None,
                "completed_at": str(j.completed_at) if j.completed_at else None,
            }
            for j in jobs
        ],
    }
