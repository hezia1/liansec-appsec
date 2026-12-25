"""Unified scan API — one call to trigger multiple scan types (SAST, SCA, SBOM, DAST).

Designed for CI/CD integration. Supports parallel dispatch and group status tracking.

Endpoints:
    POST /api/scan                     — Create a unified scan (multiple types)
    GET  /api/scan/{group_id}/status   — Poll group status
    GET  /api/scan/{group_id}/results  — CI-friendly aggregated results
"""

import json
import logging
import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, field_validator
from sqlalchemy.orm import Session

from backend.api.scan_auth import (
    authenticate_scan as _authenticate_scan,
    resolve_actor_user as _resolve_actor_user,
)
from backend.core.auth import require_project_role
from backend.core.database import get_db
from backend.core.license_entitlements import (
    LicenseBlocked,
    check_platform_project_limit,
    consume_quota,
    preflight_quota,
)
from backend.core.license_errors import as_http_exception
from backend.core.module_permissions import (
    require_module_write_access,
    get_user_project_ids_for_module,
    has_module_access,
    has_module_admin,
    is_module_restricted_user,
)
from backend.db.models import (
    Project,
    ProjectMember,
    ScanFinding,
    ScanTask,
    User,
    VulnTest,
    VulnTestFinding,
)
from backend.services.branch_policy import resolve_default_branch_from_policy
from backend.services.grc_callback_config import (
    GRCCallbackRequest,
    create_waiting_delivery,
    resolve_grc_callback,
)
from backend.services.scan_lane_fanout import (
    _build_lane_scan_requests,
    normalize_container_iac_names,
    normalize_container_iac_target,
    unified_scan_type_label,
)
from backend.tasks.grc_callback_task import notify_grc_group_terminal

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/scan", tags=["unified-scan"])


# ---------------------------------------------------------------------------
# Request / Response Models
# ---------------------------------------------------------------------------

class CIContext(BaseModel):
    build_number: str | None = None
    job_name: str | None = None
    service_name: str | None = None
    repository_name: str | None = None


class NotifyConfig(BaseModel):
    lark_webhook: str | None = None
    bitbucket_pr: dict | None = None
    gitlab_mr: dict | None = None


class DastConfig(BaseModel):
    target_url: str
    test_mode: str = "sast_verify"  # pentest | sast_verify | report_verify | custom
    auth_type: str | None = None
    auth_config: dict | None = None
    auto_deploy: bool = False


class UnifiedScanRequest(BaseModel):
    project_name: str
    scan_types: list[str]  # ["sast", "sbom", "sca", "sca-denoise", "dast"]

    # SAST options
    scan_type: str = "sast"  # sast | sca | both; legacy ai/tool accepted
    scan_mode: str = "full"  # full | pr | diff | file
    skill_override: str | None = None
    tool_types: list[str] | None = None
    target_files: list[str] | None = None

    # Git context
    branch: str | None = None
    base_branch: str | None = None
    commit_sha: str | None = None
    base_commit_sha: str | None = None

    # SCA options
    enable_sca_denoise: bool = True
    enable_container_iac: bool = False
    enable_container_iac_ai: bool = True
    sca_policy_mode: str | None = None
    container_iac_policy_mode: str | None = None
    container_iac_target: dict | None = None
    container_iac_disabled_tools: list[str] | None = None
    container_iac_auto_deferred: bool | None = None
    container_iac_skill_mode: Literal[
        "auto_append", "auto_only", "manual_only", "disabled"
    ] | None = None
    container_iac_skill_overrides: list[str] | None = None
    container_iac_disabled_default_skills: list[str] | None = None

    # DAST options
    dast_config: DastConfig | None = None

    # CI/CD integration
    callback_url: str | None = None
    callback: GRCCallbackRequest | None = None
    ci_context: CIContext | None = None
    notify: NotifyConfig | None = None

    @field_validator(
        "container_iac_disabled_tools",
        "container_iac_skill_overrides",
        "container_iac_disabled_default_skills",
    )
    @classmethod
    def _validate_container_iac_names(cls, values):
        return normalize_container_iac_names(values)

    @field_validator("container_iac_target")
    @classmethod
    def _validate_container_iac_target(cls, value):
        return normalize_container_iac_target(value)


class TaskRef(BaseModel):
    scan_type: str
    task_id: int
    task_type: str  # "scan" | "vuln_test"
    status: str


class UnifiedScanResponse(BaseModel):
    group_id: str
    status: str
    tasks: list[TaskRef]
    message: str


# ---------------------------------------------------------------------------
# POST /api/scan — Create unified scan
# ---------------------------------------------------------------------------

VALID_SCAN_TYPES = {
    "sast",
    "sbom",
    "sca",
    "sca-denoise",
    "container_iac",
    "dast",
}


def _create_unified_scan_task(
    db: Session,
    project: Project,
    group_id: str,
    lane: str,
    request_dict: dict,
    callback_url: str | None,
) -> ScanTask:
    """Stage one scan-backed unified lane without callback credentials."""
    scan_type = {
        "sast": "sast",
        "sbom": "sca",
        "sca": "sca",
        "sca-denoise": "sca",
        "container_iac": "container_iac",
    }[lane]
    scan_mode = {
        "sbom": "sbom",
        "sca": "sca",
        "sca-denoise": "sca_denoise",
    }.get(lane, request_dict.get("scan_mode", "full"))
    target_files = request_dict.get("target_files")
    persisted_config = {
        key: value
        for key, value in request_dict.items()
        if key != "callback_url" and value is not None
    }
    task = ScanTask(
        project_id=project.id,
        status="pending",
        trigger_type="api",
        scan_type=scan_type,
        scan_mode=scan_mode,
        branch=request_dict.get("branch"),
        base_branch=request_dict.get("base_branch"),
        commit_sha=request_dict.get("commit_sha"),
        base_commit_sha=request_dict.get("base_commit_sha"),
        target_files=(
            json.dumps(target_files, ensure_ascii=False)
            if target_files
            else None
        ),
        scan_config=json.dumps(persisted_config, ensure_ascii=False),
        callback_url=callback_url,
        group_id=group_id,
    )
    db.add(task)
    db.flush()
    return task


def _dispatch_unified_job(
    job_type: str,
    row,
    payload: dict | None,
    background_tasks: BackgroundTasks,
) -> dict:
    """Dispatch one already-committed unified lane."""
    from backend.core.task_dispatcher import dispatch_scan

    if job_type == "scan":
        return dispatch_scan(
            row.id,
            row.project.name,
            payload or {},
            background_tasks,
        )
    raise ValueError("Unsupported unified scan lane")


def _require_scans_module(db: Session, user: User | None) -> None:
    if user and not has_module_access(db, user, "scans"):
        raise HTTPException(
            status_code=403,
            detail="No access to Scans module",
        )


def _require_auto_project_create_access(db: Session, user: User | None) -> None:
    if user and is_module_restricted_user(db, user) and not has_module_admin(
        db, user, "scans"
    ):
        raise HTTPException(
            status_code=403,
            detail="Project creation requires Scans module admin",
        )


def _group_project_ids(
    scan_tasks: list[ScanTask],
    vuln_tests: list[VulnTest],
) -> set[int]:
    return {
        project_id
        for project_id in (
            [task.project_id for task in scan_tasks]
            + [test.project_id for test in vuln_tests]
        )
        if project_id is not None
    }


def _require_active_group_projects(
    db: Session,
    project_ids: set[int],
) -> None:
    if not project_ids:
        raise HTTPException(status_code=404, detail="Project not found")

    active_ids = {
        project_id
        for (project_id,) in (
            db.query(Project.id)
            .filter(Project.id.in_(project_ids), Project.is_active.is_(True))
            .all()
        )
    }
    if active_ids != project_ids:
        raise HTTPException(status_code=404, detail="Project not found")


def _require_unified_group_read_access(
    request: Request,
    db: Session,
    scan_tasks: list[ScanTask],
    vuln_tests: list[VulnTest],
) -> None:
    triggered_by, api_key_project_id, api_key_owner = _authenticate_scan(
        request,
        db,
    )
    if triggered_by.startswith("api-key:") and not api_key_owner:
        raise HTTPException(status_code=403, detail="API key owner not found")

    project_ids = _group_project_ids(scan_tasks, vuln_tests)
    _require_active_group_projects(db, project_ids)

    actor_user = _resolve_actor_user(
        request,
        db,
        api_key_project_id,
        api_key_owner,
    )
    _require_scans_module(db, actor_user)

    if api_key_project_id is not None and project_ids != {api_key_project_id}:
        raise HTTPException(
            status_code=403,
            detail="API key is not scoped to this project",
        )
    if api_key_project_id is not None:
        return

    # Legacy env API keys do not carry an owner or project scope. Preserve
    # historical read behavior after the active-project check.
    if actor_user is None:
        return

    if has_module_admin(db, actor_user, "scans"):
        return

    accessible_ids = set(
        get_user_project_ids_for_module(db, actor_user, "scans")
    )
    if not project_ids.issubset(accessible_ids):
        raise HTTPException(
            status_code=403,
            detail="No access to this project",
        )


def _unified_units(req: UnifiedScanRequest) -> dict[str, int]:
    """Return module quota units required for a unified scan request."""
    units: dict[str, int] = {}
    selected = set(req.scan_types)
    if "sast" in selected:
        units["sast"] = 1
    if "container_iac" in selected:
        units["sast"] = units.get("sast", 0) + 1

    sca_units = 0
    if "sbom" in selected:
        sca_units += 1
    if "sca" in selected:
        sca_units += 1
    if "sca-denoise" in selected and "sca" not in selected:
        sca_units += 1
    if sca_units:
        units["sca"] = sca_units

    if "dast" in selected:
        test_mode = req.dast_config.test_mode if req.dast_config else "pentest"
        units["sast_verify" if test_mode == "sast_verify" else "vuln_test"] = 1

    return units


@router.post("", response_model=UnifiedScanResponse)
async def create_unified_scan(
    req: UnifiedScanRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Create a unified scan that triggers multiple scan types in parallel."""
    auth_result = _authenticate_scan(request, db)
    if len(auth_result) == 2:
        triggered_by, api_key_project_id = auth_result
        api_key_owner = None
    else:
        triggered_by, api_key_project_id, api_key_owner = auth_result

    if triggered_by.startswith("api-key:") and not api_key_owner:
        raise HTTPException(status_code=403, detail="API key owner not found")

    # Validate scan_types
    invalid = set(req.scan_types) - VALID_SCAN_TYPES
    if invalid:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid scan_types: {invalid}. Valid: {VALID_SCAN_TYPES}",
        )
    if not req.scan_types:
        raise HTTPException(status_code=400, detail="scan_types must not be empty")

    if "dast" in req.scan_types:
        raise HTTPException(410, "统一扫描中的旧 DAST 已删除，请使用渗透测试工作区")

    # DAST requires dast_config
    if "dast" in req.scan_types and not req.dast_config:
        raise HTTPException(
            status_code=400,
            detail="dast_config required when 'dast' in scan_types",
        )

    units = _unified_units(req)
    license_context = {"entry_point": "unified_scan", "scan_types": req.scan_types}
    actor_user = _resolve_actor_user(
        request,
        db,
        api_key_project_id,
        api_key_owner,
    )
    _require_scans_module(db, actor_user)
    if actor_user is not None:
        require_module_write_access(db, actor_user, "scans")
    if req.container_iac_skill_overrides:
        from backend.services.container_iac.skill_selection import (
            validate_container_iac_override_access,
        )

        try:
            req.container_iac_skill_overrides = (
                validate_container_iac_override_access(
                    db,
                    actor_user,
                    req.container_iac_skill_overrides,
                )
            )
        except ValueError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    project = (
        db.query(Project)
        .filter_by(name=req.project_name, is_active=True)
        .first()
    )
    if api_key_project_id is not None:
        if not project or project.id != api_key_project_id:
            raise HTTPException(
                status_code=403,
                detail="API key is not scoped to this project",
            )
    if not project:
        inactive_project = (
            db.query(Project)
            .filter_by(name=req.project_name, is_active=False)
            .first()
        )
        if inactive_project:
            raise HTTPException(status_code=404, detail="Project not found")
        _require_auto_project_create_access(db, actor_user)
        try:
            check_platform_project_limit(
                db,
                requested_new=1,
                context=license_context,
            )
        except LicenseBlocked as error:
            raise as_http_exception(error)
    elif (
        actor_user
        and not api_key_project_id
        and not has_module_admin(db, actor_user, "scans")
    ):
        require_project_role(db, actor_user, project.id, min_role="editor")

    try:
        preflight_quota(db, units, context=license_context)
    except LicenseBlocked as error:
        raise as_http_exception(error)

    if not project:
        project = Project(name=req.project_name)
        db.add(project)
        db.flush()
        if actor_user:
            membership = ProjectMember(
                project_id=project.id,
                user_id=actor_user.id,
                role="owner",
            )
            db.add(membership)
        logger.info(f"Auto-created project: {req.project_name}")

    policy_default_branch = resolve_default_branch_from_policy(db, project.id)
    if not req.branch:
        req.branch = policy_default_branch
    if req.scan_mode == "pr" and not req.base_branch:
        req.base_branch = policy_default_branch or "main"

    try:
        resolved_callback = resolve_grc_callback(
            db,
            project_id=project.id,
            request_callback=req.callback,
        )
    except Exception:
        db.rollback()
        raise
    lane_callback_url = None if resolved_callback else req.callback_url

    group_id = str(uuid.uuid4())
    task_refs: list[TaskRef] = []
    task_ids_by_module: dict[str, list[int]] = {module: [] for module in units}
    dispatch_jobs: list[tuple[str, object, dict | None]] = []

    selected = set(req.scan_types)
    lane_input = req.model_dump(exclude={"callback", "dast_config"})
    lane_input.update(
        {
            "enable_sast": "sast" in selected,
            "enable_sca": False,
            "enable_container_iac": "container_iac" in selected,
            "callback_url": lane_callback_url,
        }
    )
    lane_requests = _build_lane_scan_requests(lane_input)

    # --- Create SAST ---
    if "sast" in req.scan_types:
        scan_request_dict = lane_requests["sast"]
        task = _create_unified_scan_task(
            db,
            project,
            group_id,
            "sast",
            scan_request_dict,
            lane_callback_url,
        )
        task.triggered_by = triggered_by
        if req.ci_context:
            task.ci_build_number = req.ci_context.build_number
            task.ci_job_name = req.ci_context.job_name
        task_ids_by_module.setdefault("sast", []).append(task.id)
        dispatch_jobs.append(("scan", task, scan_request_dict))
        task_refs.append(
            TaskRef(
                scan_type=unified_scan_type_label(task),
                task_id=task.id,
                task_type="scan",
                status="pending",
            )
        )

    # --- Create Container/IaC ---
    if "container_iac" in req.scan_types:
        container_request = lane_requests["container_iac"]
        task = _create_unified_scan_task(
            db,
            project,
            group_id,
            "container_iac",
            container_request,
            lane_callback_url,
        )
        task.triggered_by = triggered_by
        if req.ci_context:
            task.ci_build_number = req.ci_context.build_number
            task.ci_job_name = req.ci_context.job_name
        task_ids_by_module.setdefault("sast", []).append(task.id)
        dispatch_jobs.append(("scan", task, container_request))
        task_refs.append(
            TaskRef(
                scan_type=unified_scan_type_label(task),
                task_id=task.id,
                task_type="scan",
                status="pending",
            )
        )

    # --- Create SBOM ---
    if "sbom" in req.scan_types:
        scan_req = {
            "project_name": req.project_name,
            "enable_sast": False,
            "enable_sca": True,
            "scan_mode": "sca",
            "branch": req.branch,
            "callback_url": lane_callback_url,
        }
        task = _create_unified_scan_task(
            db,
            project,
            group_id,
            "sbom",
            scan_req,
            lane_callback_url,
        )
        task.triggered_by = triggered_by
        task_ids_by_module.setdefault("sca", []).append(task.id)
        dispatch_jobs.append(("scan", task, scan_req))
        task_refs.append(
            TaskRef(
                scan_type=unified_scan_type_label(task),
                task_id=task.id,
                task_type="scan",
                status="pending",
            )
        )

    # --- Create SCA ---
    if "sca" in req.scan_types:
        scan_req = {
            "project_name": req.project_name, "enable_sast": False, "enable_sca": True,
            "scan_mode": "sca", "branch": req.branch, "enable_sca_denoise": req.enable_sca_denoise,
            "callback_url": lane_callback_url,
        }
        task = _create_unified_scan_task(
            db,
            project,
            group_id,
            "sca",
            scan_req,
            lane_callback_url,
        )
        task.triggered_by = triggered_by
        task_ids_by_module.setdefault("sca", []).append(task.id)
        dispatch_jobs.append(("scan", task, scan_req))
        task_refs.append(
            TaskRef(
                scan_type=unified_scan_type_label(task),
                task_id=task.id,
                task_type="scan",
                status="pending",
            )
        )

    # --- Create SCA Denoise (standalone, without SCA) ---
    if "sca-denoise" in req.scan_types and "sca" not in req.scan_types:
        scan_req = {
            "project_name": req.project_name,
            "scan_type": "sca",
            "scan_mode": "sca_denoise",
            "branch": req.branch,
            "callback_url": lane_callback_url,
        }
        task = _create_unified_scan_task(
            db,
            project,
            group_id,
            "sca-denoise",
            scan_req,
            lane_callback_url,
        )
        task.triggered_by = triggered_by
        task_ids_by_module.setdefault("sca", []).append(task.id)
        dispatch_jobs.append(("scan", task, scan_req))
        task_refs.append(
            TaskRef(
                scan_type=unified_scan_type_label(task),
                task_id=task.id,
                task_type="scan",
                status="pending",
            )
        )

    try:
        if resolved_callback:
            create_waiting_delivery(
                db,
                group_id=group_id,
                project_id=project.id,
                callback=resolved_callback,
            )
        consume_quota(
            db,
            units,
            reason="scan_create",
            task_type="unified_scan",
            task_ids=task_ids_by_module,
            project_id=project.id,
            request_id=f"unified:{group_id}",
            created_by=actor_user.id if actor_user else None,
            metadata=license_context,
        )
        db.commit()
    except LicenseBlocked as error:
        db.rollback()
        raise as_http_exception(error)
    except Exception:
        db.rollback()
        raise

    dispatch_updates = False
    dispatch_failures = 0
    task_refs_by_id = {
        (task_ref.task_type, task_ref.task_id): task_ref
        for task_ref in task_refs
    }
    for job_type, row, payload in dispatch_jobs:
        try:
            result = _dispatch_unified_job(
                job_type,
                row,
                payload,
                background_tasks,
            )
        except Exception as exc:
            row.status = "failed"
            row.completed_at = datetime.utcnow()
            row.error_message = f"Dispatch failed: {type(exc).__name__}"
            task_refs_by_id[(job_type, row.id)].status = "failed"
            dispatch_failures += 1
            dispatch_updates = True
            logger.exception(
                "Unified lane dispatch failed: group_id=%s task_type=%s "
                "task_id=%s",
                group_id,
                job_type,
                row.id,
            )
            continue
        if result.get("celery_task_id"):
            row.celery_task_id = result["celery_task_id"]
            dispatch_updates = True

    if dispatch_updates:
        db.commit()
    if dispatch_failures:
        notify_grc_group_terminal(group_id)

    logger.info(f"Unified scan created: group_id={group_id}, types={req.scan_types}, project={req.project_name}")

    return UnifiedScanResponse(
        group_id=group_id,
        status=(
            "failed"
            if dispatch_failures == len(dispatch_jobs)
            else "pending"
        ),
        tasks=task_refs,
        message=(
            f"Queued {len(task_refs) - dispatch_failures} of "
            f"{len(task_refs)} scan(s); {dispatch_failures} dispatch failed"
            if dispatch_failures
            else (
                f"Dispatched {len(task_refs)} scan(s): "
                f"{', '.join(req.scan_types)}"
            )
        ),
    )


# ---------------------------------------------------------------------------
# GET /api/scan/{group_id}/status
# ---------------------------------------------------------------------------

@router.get("/{group_id}/status")
async def get_group_status(
    group_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    """Get aggregated status for a unified scan group."""
    _authenticate_scan(request, db)

    scan_tasks = db.query(ScanTask).filter_by(group_id=group_id).all()
    vuln_tests = db.query(VulnTest).filter_by(group_id=group_id).all()

    if not scan_tasks and not vuln_tests:
        raise HTTPException(status_code=404, detail="Scan group not found")
    _require_unified_group_read_access(request, db, scan_tasks, vuln_tests)

    tasks = []
    statuses = []

    for t in scan_tasks:
        scan_type_label = unified_scan_type_label(t)
        summary = None
        if t.summary:
            try:
                summary = json.loads(t.summary)
            except Exception:
                pass
        tasks.append({
            "scan_type": scan_type_label,
            "task_id": t.id,
            "task_type": "scan",
            "status": t.status,
            "progress": t.progress or 0,
            "duration_ms": t.duration_ms,
            "summary": summary,
        })
        statuses.append(t.status)

    for t in vuln_tests:
        summary = None
        if t.summary:
            try:
                summary = json.loads(t.summary) if isinstance(t.summary, str) else t.summary
            except Exception:
                pass
        tasks.append({
            "scan_type": "dast",
            "task_id": t.id,
            "task_type": "vuln_test",
            "status": t.status,
            "progress": t.progress or 0,
            "duration_ms": t.duration_ms,
            "summary": summary,
        })
        statuses.append(t.status)

    # Compute overall status
    if all(s == "pending" for s in statuses):
        overall = "pending"
    elif all(s in ("completed", "completed_partial", "failed", "cancelled", "timeout") for s in statuses):
        if all(s == "completed" for s in statuses):
            overall = "completed"
        elif all(s in ("failed", "cancelled", "timeout") for s in statuses):
            overall = "failed"
        else:
            overall = "partial_failure"
    else:
        overall = "running"

    # Compute weighted progress
    total_progress = sum(t.get("progress", 0) for t in tasks)
    avg_progress = total_progress // len(tasks) if tasks else 0

    return {
        "group_id": group_id,
        "status": overall,
        "progress": avg_progress,
        "tasks": tasks,
    }


# ---------------------------------------------------------------------------
# GET /api/scan/{group_id}/results — CI-friendly aggregated results
# ---------------------------------------------------------------------------

@router.get("/{group_id}/results")
async def get_group_results(
    group_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    """Get CI-friendly aggregated results for a scan group."""
    _authenticate_scan(request, db)

    scan_tasks = db.query(ScanTask).filter_by(group_id=group_id).all()
    vuln_tests = db.query(VulnTest).filter_by(group_id=group_id).all()

    if not scan_tasks and not vuln_tests:
        raise HTTPException(status_code=404, detail="Scan group not found")
    _require_unified_group_read_access(request, db, scan_tasks, vuln_tests)

    # Check if all tasks are done
    all_statuses = [t.status for t in scan_tasks] + [t.status for t in vuln_tests]
    all_done = all(s in ("completed", "completed_partial", "failed", "cancelled", "timeout") for s in all_statuses)

    summary = {}
    total_findings = 0
    severity_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for t in scan_tasks:
        scan_type_label = unified_scan_type_label(t)
        # Count findings from DB
        finding_count = db.query(ScanFinding).filter_by(scan_task_id=t.id).count()
        sev_counts = {}
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            c = db.query(ScanFinding).filter_by(scan_task_id=t.id, severity=sev).count()
            if c > 0:
                sev_counts[sev.lower()] = c
                severity_totals[sev] += c
        sev_counts["total"] = finding_count
        total_findings += finding_count
        summary[scan_type_label] = {**sev_counts, "status": t.status}

    for t in vuln_tests:
        finding_count = db.query(VulnTestFinding).filter_by(vuln_test_id=t.id).count()
        sev_counts = {}
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            c = db.query(VulnTestFinding).filter_by(vuln_test_id=t.id, severity=sev).count()
            if c > 0:
                sev_counts[sev.lower()] = c
                severity_totals[sev] += c
        sev_counts["total"] = finding_count
        total_findings += finding_count
        summary["dast"] = {**sev_counts, "status": t.status}

    # Gate check: fail if any CRITICAL
    passed = severity_totals["CRITICAL"] == 0
    gate_reason = None
    if not passed:
        gate_reason = f"{severity_totals['CRITICAL']} CRITICAL finding(s) detected"

    overall = "completed" if all_done and all(s == "completed" for s in all_statuses) else (
        "partial_failure" if all_done else "running"
    )

    return {
        "group_id": group_id,
        "status": overall,
        "passed": passed,
        "exit_code": 0 if passed else 1,
        "total_findings": total_findings,
        "severity": {k.lower(): v for k, v in severity_totals.items() if v > 0},
        "summary": summary,
        "gate_result": {
            "passed": passed,
            "reason": gate_reason,
        } if not passed else None,
    }
