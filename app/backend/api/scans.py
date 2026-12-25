"""Scan task API endpoints."""

import json
import logging
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, field_validator
from sqlalchemy import and_, not_, or_
from sqlalchemy.orm import Session

from backend.api.scan_auth import (
    authenticate_scan as _authenticate,
    resolve_actor_user as _resolve_actor_user,
)
from backend.core.auth import get_current_user, require_project_role
from backend.core.audit import audit_logger
from backend.core.config import config
from backend.core.database import get_db
from backend.core.redact import redact_json_leaves, redact_text
from backend.core.license_entitlements import (
    LicenseBlocked,
    check_platform_project_limit,
    consume_quota,
    preflight_quota,
)
from backend.core.license_errors import as_http_exception
from backend.core.module_permissions import (
    get_user_project_ids_for_module,
    has_module_access,
    has_module_admin,
    has_module_write_access,
    require_module_write_access,
    is_module_restricted_user,
)
from backend.db.models import (
    DependencyEdge, Project, ProjectSBOM, ProjectVulnerability, SBOMComponent,
    ProjectGroup, ProjectGroupMapping, SCAVulnerability, ScanTask, ScanFinding,
    PRWebhookThrottleState, User, VulnSnapshot,
)
from backend.services.package_credential_resolver import (
    redact_package_secret_payload,
    redact_package_secret_text,
)
from backend.services.branch_policy import resolve_default_branch_from_policy
from backend.services.scan_lane_fanout import (
    create_lane_scan_tasks,
    normalize_container_iac_names,
    normalize_container_iac_target,
)
from backend.services.archive_safety import (
    UnsafeArchivePath,
    extract_zip_safely,
    reject_null_byte,
    safe_join,
)
from backend.services.scan_diagnostics import list_scan_diagnostics
from backend.services.scan_admission import acquire_global_scan_admission
from backend.services.standalone_scans import (
    new_source, remove_scan_workspace, remove_source, require_standalone_access,
    source_path, visible_standalone,
)
from backend.services.sast_findings_formatter import resolve_sast_verification_pv_ids
from backend.services.grc_auth import (
    GRCReadPrincipal,
    get_grc_read_principal,
    grc_accessible_project_ids,
    require_grc_project_read,
)
from backend.services.grc_callback import (
    require_grc_lane_delete_allowed,
    require_grc_lane_retry_allowed,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/scans", tags=["scans"])

ALLOWED_SCAN_MODES = {"full", "pr", "diff", "file", "retest", "sca", "sbom", "sca_denoise"}


class CIContext(BaseModel):
    build_number: str | None = None
    job_name: str | None = None
    service_name: str | None = None
    repository_name: str | None = None


class NotifyConfig(BaseModel):
    bitbucket_pr: dict | None = None  # {pr_id, project_key, repo_slug}
    gitlab_mr: dict | None = None
    lark_webhook: str | None = None


class ScanRequest(BaseModel):
    project_name: str
    enable_sast: bool = True       # SAST scan (legacy scan_type="ai")
    enable_sca: bool = False       # Unified SCA pipeline (legacy scan_type="tool" + tool_types=["sca"])
    enable_sca_denoise: bool = True  # AI denoise (only when enable_sca=True)
    enable_container_iac: bool = False
    enable_container_iac_ai: bool = True
    sca_policy_mode: str | None = None
    container_iac_policy_mode: str | None = None
    container_iac_target: dict | None = None
    container_iac_disabled_tools: list[str] | None = None
    container_iac_skill_mode: Literal[
        "auto_append", "auto_only", "manual_only", "disabled"
    ] | None = None
    container_iac_skill_overrides: list[str] | None = None
    container_iac_disabled_default_skills: list[str] | None = None
    scan_mode: str = "full"        # full | pr | diff | file | retest
    target_files: list[str] | None = None
    vuln_ids: list[int] | str | None = None  # For retest: list of IDs or "all_open"
    branch: str | None = None
    base_branch: str | None = None
    commit_sha: str | None = None
    base_commit_sha: str | None = None
    skill_override: str | None = None
    callback_url: str | None = None
    ci_context: CIContext | None = None
    notify: NotifyConfig | None = None
    # Deprecated — kept for backward compat with existing scan_config JSON in DB
    scan_type: str | None = None
    tool_types: list[str] | None = None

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


class ScanResponse(BaseModel):
    task_id: int
    status: str
    message: str
    group_id: str | None = None
    task_ids: dict[str, int] | None = None


def _normalize_scan_request(d: dict) -> dict:
    """Normalize old scan_type/tool_types format to enable_sast/enable_sca."""
    scan_type = d.get("scan_type")
    tool_types = d.get("tool_types")
    has_sca_tool = tool_types and ("sca" in tool_types or "grype" in tool_types)

    if d.get("scan_mode") == "sca":
        d["enable_sast"] = False
        d["enable_sca"] = True
    elif d.get("scan_mode") == "sbom":
        d["enable_sast"] = False
        d["enable_sca"] = True
    elif d.get("scan_mode") == "sca_denoise":
        return d
    elif scan_type == "both":
        d["enable_sast"] = True
        d["enable_sca"] = True
    elif scan_type in ("sast", "ai"):
        d["enable_sast"] = True
        d["enable_sca"] = False
    elif scan_type in ("sca", "grype"):
        d["enable_sast"] = False
        d["enable_sca"] = True
    elif scan_type == "tool":
        d["enable_sast"] = False
        d["enable_sca"] = not tool_types or bool(has_sca_tool)
    elif scan_type is None and has_sca_tool:
        d["enable_sast"] = False
        d["enable_sca"] = True
    elif "enable_sast" in d or "enable_sca" in d:
        return d  # Already new format
    else:
        # Known legacy types have already been normalized above.
        d["enable_sast"] = True
        d["enable_sca"] = False

    d.pop("scan_type", None)
    d.pop("tool_types", None)
    return d


def _scan_type_for_flags(
    enable_sast: bool,
    enable_sca: bool,
    enable_container_iac: bool = False,
) -> str:
    enabled = sum(bool(value) for value in (enable_sast, enable_sca, enable_container_iac))
    if enabled > 1:
        return "both"
    if enable_sca:
        return "sca"
    if enable_container_iac:
        return "container_iac"
    return "sast"


def _public_scan_type(task: ScanTask) -> str:
    """Return product-level scan type while tolerating legacy stored values."""
    if task.scan_type in ("sast", "sca", "both", "container_iac"):
        return task.scan_type
    if task.scan_config:
        try:
            cfg = json.loads(task.scan_config) or {}
            has_sast = bool(cfg.get("enable_sast"))
            has_sca = bool(cfg.get("enable_sca"))
            has_container_iac = bool(cfg.get("enable_container_iac"))
            if sum(bool(value) for value in (has_sast, has_sca, has_container_iac)) > 1:
                return "both"
            if has_container_iac:
                return "container_iac"
            if has_sca:
                return "sca"
            if has_sast:
                return "sast"
        except (json.JSONDecodeError, TypeError):
            pass
    if task.scan_mode in ("sca", "sbom", "sca_denoise"):
        return "sca"
    if task.scan_type == "tool":
        return "sca"
    if task.scan_type == "ai":
        return "sast"
    return task.scan_type or "sast"


def _scan_config_bool_clause(key: str, value: bool):
    expected = "true" if value else "false"
    return or_(
        ScanTask.scan_config.like(f'%"{key}": {expected}%'),
        ScanTask.scan_config.like(f'%"{key}":{expected}%'),
    )


def _scan_type_filter_clause(scan_type: str):
    """SQL predicate matching `_public_scan_type` product classification."""
    native_types = ("sast", "sca", "both", "container_iac")
    sca_modes = ("sca", "sbom", "sca_denoise")
    legacy_type = or_(
        ScanTask.scan_type.is_(None),
        not_(ScanTask.scan_type.in_(native_types)),
    )
    cfg_has_sast = _scan_config_bool_clause("enable_sast", True)
    cfg_has_sca = _scan_config_bool_clause("enable_sca", True)
    cfg_has_container_iac = _scan_config_bool_clause("enable_container_iac", True)
    cfg_missing_sca = or_(ScanTask.scan_config.is_(None), not_(cfg_has_sca))
    cfg_missing_container_iac = or_(
        ScanTask.scan_config.is_(None),
        not_(cfg_has_container_iac),
    )
    non_sca_mode = or_(
        ScanTask.scan_mode.is_(None),
        not_(ScanTask.scan_mode.in_(sca_modes)),
    )

    if scan_type == "sca":
        return or_(
            ScanTask.scan_type == "sca",
            and_(
                legacy_type,
                or_(
                    ScanTask.scan_mode.in_(sca_modes),
                    ScanTask.scan_type == "tool",
                    and_(cfg_has_sca, not_(cfg_has_sast)),
                ),
            ),
        )
    if scan_type == "sast":
        return or_(
            ScanTask.scan_type == "sast",
            and_(
                legacy_type,
                non_sca_mode,
                cfg_missing_container_iac,
                or_(
                    and_(ScanTask.scan_type.is_(None), ScanTask.scan_config.is_(None)),
                    and_(ScanTask.scan_type == "ai", cfg_missing_sca),
                    and_(cfg_has_sast, cfg_missing_sca),
                ),
            ),
        )
    if scan_type == "both":
        return or_(
            ScanTask.scan_type == "both",
            and_(
                legacy_type,
                or_(
                    and_(cfg_has_sast, cfg_has_sca),
                    and_(cfg_has_sast, cfg_has_container_iac),
                    and_(cfg_has_sca, cfg_has_container_iac),
                ),
            ),
        )
    if scan_type == "container_iac":
        return or_(
            ScanTask.scan_type == "container_iac",
            and_(
                legacy_type,
                cfg_has_container_iac,
                not_(cfg_has_sast),
                not_(cfg_has_sca),
            ),
        )
    return None


def _reject_ownerless_db_api_key(
    triggered_by: str,
    api_key_owner: str | None,
) -> None:
    if triggered_by.startswith("api-key:") and not api_key_owner:
        raise HTTPException(status_code=403, detail="API key owner not found")


def _require_scans_module(db: Session, user: User | None) -> None:
    if user and not has_module_access(db, user, "scans"):
        raise HTTPException(status_code=403, detail="No access to Scans module")


def _require_auto_project_create_access(db: Session, user: User | None) -> None:
    if user and is_module_restricted_user(db, user) and not has_module_admin(
        db, user, "scans"
    ):
        raise HTTPException(
            status_code=403,
            detail="Project creation requires Scans module admin",
        )


def _scan_project_ids(db: Session, user: User) -> list[int]:
    _require_scans_module(db, user)
    return get_user_project_ids_for_module(db, user, "scans")


def _require_active_project(db: Session, project_id: int) -> Project:
    project = db.query(Project).filter_by(id=project_id, is_active=True).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


def _require_scan_read_access(db: Session, user: User, task: ScanTask) -> Project | None:
    if task.project_id is None:
        require_standalone_access(db, user, task)
        return None
    project = _require_active_project(db, task.project_id)
    accessible_ids = _scan_project_ids(db, user)
    if task.project_id not in accessible_ids:
        raise HTTPException(status_code=403, detail="No access to this project")
    return project


def _require_scan_editor(db: Session, user: User, task: ScanTask) -> None:
    _require_scans_module(db, user)
    require_module_write_access(db, user, "scans")
    if task.project_id is None:
        require_standalone_access(db, user, task)
        return
    _require_active_project(db, task.project_id)
    if has_module_admin(db, user, "scans"):
        return
    require_project_role(db, user, task.project_id, min_role="editor")


def require_scan_principal_access(db: Session, principal: GRCReadPrincipal, task: ScanTask) -> Project | None:
    if task.project_id is None:
        require_standalone_access(db, principal.user if principal.auth_type == "jwt" else None, task)
        return None
    return require_grc_project_read(db, principal, task.project_id, module_key="scans")


def _serialize_scan_request(req: ScanRequest) -> dict:
    """Serialize ScanRequest to dict for Celery task."""
    data = req.model_dump()
    # Convert nested models to dicts
    if data.get("ci_context"):
        data["ci_context"] = dict(data["ci_context"])
    if data.get("notify"):
        data["notify"] = dict(data["notify"])
    return data


def _scan_license_units(req: ScanRequest) -> dict[str, int]:
    """Return module quota units required for a scan request."""
    if req.scan_mode == "retest":
        return {"sast_verify": 1}

    units: dict[str, int] = {}
    sast_family_units = int(req.enable_sast) + int(req.enable_container_iac)
    if sast_family_units:
        units["sast"] = sast_family_units
    if req.enable_sca:
        units["sca"] = 1
    return units


def _scan_quota_task_ids(units: dict[str, int], created_tasks: dict) -> dict[str, list[int]]:
    """Map license modules to created task ids, including SAST-family lanes."""
    task_ids: dict[str, list[int]] = {}
    if "sast" in units:
        sast_ids = [
            created_tasks[kind].id
            for kind in ("sast", "container_iac")
            if kind in created_tasks
        ]
        if sast_ids:
            task_ids["sast"] = sast_ids
    if "sca" in units and "sca" in created_tasks:
        task_ids["sca"] = [created_tasks["sca"].id]
    return task_ids


@router.post("", response_model=ScanResponse)
async def create_scan(
    req: ScanRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Trigger a new security scan."""
    triggered_by, api_key_project_id, api_key_owner = _authenticate(request, db)
    _reject_ownerless_db_api_key(triggered_by, api_key_owner)

    if req.scan_mode not in ALLOWED_SCAN_MODES:
        raise HTTPException(status_code=400, detail=f"Unsupported scan_mode: {req.scan_mode}")

    normalized_req_dict = _normalize_scan_request(_serialize_scan_request(req))
    req.enable_sast = bool(normalized_req_dict.get("enable_sast", True))
    req.enable_sca = bool(normalized_req_dict.get("enable_sca", False))
    req.enable_sca_denoise = bool(
        normalized_req_dict.get("enable_sca_denoise", True)
    )
    req.enable_container_iac = bool(
        normalized_req_dict.get("enable_container_iac", False)
    )
    req.enable_container_iac_ai = bool(
        normalized_req_dict.get("enable_container_iac_ai", True)
    )
    req.scan_type = _scan_type_for_flags(
        req.enable_sast,
        req.enable_sca,
        req.enable_container_iac,
    )

    # Concurrent scan control (runtime-configurable)
    from backend.core.config import get_setting
    max_concurrent = int(get_setting("max_concurrent_scans", str(config.MAX_CONCURRENT_SCANS)))
    required_scan_slots = 1
    if req.scan_mode != "retest":
        required_scan_slots = max(
            1,
            sum(
                bool(value)
                for value in (
                    req.enable_sast,
                    req.enable_sca,
                    req.enable_container_iac,
                )
            ),
        )
    acquire_global_scan_admission(db)
    active_count = (
        db.query(ScanTask)
        .filter(ScanTask.status.in_(["pending", "running"]))
        .count()
    )
    if active_count + required_scan_slots > max_concurrent:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Too many concurrent scans "
                f"({active_count}+{required_scan_slots}/{max_concurrent}). "
                "Try again later."
            ),
        )

    # Validate scan mode before any durable side effects.
    if req.scan_mode == "file" and not req.target_files:
        raise HTTPException(status_code=400, detail="target_files required for file mode")

    if req.scan_mode == "retest" and not req.vuln_ids:
        raise HTTPException(status_code=400, detail="vuln_ids required for retest mode (list of IDs or 'all_open')")

    # Force AI scan type for retest
    if req.scan_mode == "retest":
        req.scan_type = "sast"
        req.enable_sast = True
        req.enable_sca = False
        req.enable_container_iac = False
    elif not req.enable_sast and not req.enable_sca and not req.enable_container_iac:
        raise HTTPException(
            status_code=400,
            detail="At least one scan module must be enabled: SAST, SCA or Container/IaC",
        )

    units = _scan_license_units(req)
    license_context = {
        "entry_point": "scan",
        "project_name": req.project_name,
        "scan_mode": req.scan_mode,
    }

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

    # Find project and check permissions before license preflight, but do not
    # create or persist anything until all quota checks have passed.
    project = db.query(Project).filter_by(name=req.project_name).first()
    if api_key_project_id is not None:
        if not project or project.id != api_key_project_id:
            raise HTTPException(status_code=403, detail="API key is not scoped to this project")
    if not project:
        _require_auto_project_create_access(db, actor_user)
        try:
            check_platform_project_limit(
                db,
                requested_new=1,
                context=license_context,
            )
        except LicenseBlocked as error:
            raise as_http_exception(error)
    else:
        if not project.is_active:
            raise HTTPException(status_code=404, detail="Project not found")
        # For existing projects: verify access (API key with project_id bypasses this)
        if not api_key_project_id:
            if actor_user and not has_module_admin(db, actor_user, "scans"):
                require_project_role(db, actor_user, project.id, min_role="editor")

    try:
        preflight_quota(db, units, context=license_context)
    except LicenseBlocked as error:
        raise as_http_exception(error)

    if not project:
        project = Project(name=req.project_name)
        db.add(project)
        db.flush()
        # Auto-add creator as owner (for authenticated user-backed actors)
        if actor_user:
            from backend.db.models import ProjectMember
            membership = ProjectMember(project_id=project.id, user_id=actor_user.id, role="owner")
            db.add(membership)
        logger.info(f"Auto-created project: {req.project_name}")

    policy_default_branch = resolve_default_branch_from_policy(db, project.id)
    if not req.branch:
        req.branch = policy_default_branch
    if req.scan_mode == "pr" and not req.base_branch:
        req.base_branch = policy_default_branch or "main"

    # Resolve "all_open" vuln_ids
    retest_vuln_ids_json = None
    if req.scan_mode == "retest":
        branch = req.branch or "master"
        resolved_ids = resolve_sast_verification_pv_ids(
            db,
            project_id=project.id,
            branch=branch,
            vuln_ids=req.vuln_ids or [],
        )
        if not resolved_ids:
            detail = (
                f"No DAST-eligible SAST vulnerabilities on branch '{branch}'"
                if req.vuln_ids == "all_open"
                else "No DAST-eligible SAST vulnerabilities selected"
            )
            raise HTTPException(status_code=400, detail=detail)
        retest_vuln_ids_json = json.dumps(resolved_ids)

    base_scan_request = _serialize_scan_request(req)
    base_scan_request.update({
        "enable_sast": req.enable_sast,
        "enable_sca": req.enable_sca,
        "enable_sca_denoise": req.enable_sca_denoise,
        "scan_type": req.scan_type,
    })
    try:
        group = create_lane_scan_tasks(
            db=db,
            base_scan_request=base_scan_request,
            project=project,
            trigger_type="api" if not req.ci_context else "jenkins",
            triggered_by=triggered_by,
            scan_mode=req.scan_mode,
            branch=req.branch,
            base_branch=req.base_branch,
            commit_sha=req.commit_sha,
            base_commit_sha=req.base_commit_sha,
            target_files=req.target_files,
            retest_vuln_ids=retest_vuln_ids_json,
            callback_url=req.callback_url,
            ci_context=req.ci_context,
            created_by=actor_user.id if actor_user else None,
        )
        request_by_kind = group.request_by_kind
        created_tasks = group.tasks_by_kind
        primary_kind = group.primary_kind
        group_id = group.group_id
        split_multi = group.split_multi

        task_ids_for_quota = _scan_quota_task_ids(units, created_tasks)
        consume_quota(
            db,
            units,
            reason="scan_create",
            task_type="scan",
            task_ids=task_ids_for_quota,
            project_id=project.id,
            request_id=(
                f"scan-group:{group_id}" if split_multi
                else f"scan:{created_tasks[primary_kind].id}"
            ),
            created_by=actor_user.id if actor_user else None,
            metadata={
                "entry_point": "scan",
                "scan_mode": req.scan_mode,
                "split_from_multi": split_multi,
            },
        )
        db.commit()
        for task in created_tasks.values():
            db.refresh(task)
    except LicenseBlocked as error:
        db.rollback()
        raise as_http_exception(error)
    except Exception:
        db.rollback()
        raise

    # Dispatch scan via Celery or BackgroundTasks
    from backend.core.task_dispatcher import dispatch_scan
    dispatch_results = {}
    for kind, task in created_tasks.items():
        result = dispatch_scan(
            task_id=task.id,
            project_name=project.name,
            scan_request_dict=request_by_kind[kind],
            background_tasks=background_tasks,
            allow_unbounded_sast=actor_user is not None and not req.ci_context,
        )
        dispatch_results[kind] = result

        if result.get("celery_task_id"):
            task.celery_task_id = result["celery_task_id"]
    db.commit()

    scan_label = "+".join(filter(None, [
        "SAST" if req.enable_sast else None,
        "SCA" if req.enable_sca else None,
        "Container/IaC" if req.enable_container_iac else None,
    ])) or "none"
    primary_task = created_tasks[primary_kind]
    task_ids = {kind: task.id for kind, task in created_tasks.items()}
    audit_logger.log(
        action="scan.create", resource_type="scan", resource_id=str(primary_task.id),
        details={"project": req.project_name, "enable_sast": req.enable_sast, "enable_sca": req.enable_sca, "enable_container_iac": req.enable_container_iac, "scan_mode": req.scan_mode, "triggered_by": triggered_by, "group_id": group_id, "task_ids": task_ids},
        request=request,
    )

    dispatcher = next(
        (result.get("dispatcher") for result in dispatch_results.values()),
        "unknown",
    )
    return ScanResponse(
        task_id=primary_task.id,
        status="pending",
        message=(
            f"Scan queued via {dispatcher} ({scan_label}, mode={req.scan_mode})"
        ),
        group_id=group_id,
        task_ids=task_ids if split_multi else None,
    )


from backend.services.completion_display import completion_kind
from backend.services.result_quality import review_map, review_counts, sca_overlays, dimensions


@router.get("/projects/{project_id}/latest-reports")
def latest_project_reports(
    project_id: int,
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    if project_id not in grc_accessible_project_ids(db, principal, "scans"):
        raise HTTPException(403, "No access to this project")
    scans = db.query(ScanTask).filter(
        ScanTask.project_id == project_id,
        or_(ScanTask.scan_mode.is_(None), ~ScanTask.scan_mode.in_(
            ("sca_denoise", "upgrade_plan", "retest")
        )),
    )
    rows = []
    for kind in ("sca", "sast"):
        # Old combined tasks predate module flags. New combined tasks can include IaC.
        combined = and_(
            _scan_type_filter_clause("both"),
            or_(_scan_config_bool_clause("enable_" + kind, True),
                ScanTask.scan_config.is_(None),
                ~ScanTask.scan_config.contains('"enable_' + kind + '"')),
        )
        task = scans.filter(or_(_scan_type_filter_clause(kind), combined)).order_by(
            ScanTask.created_at.desc().nullslast(), ScanTask.id.desc()
        ).first()
        if task is None:
            continue
        report = None
        downloadable_sbom_id = None
        matching_status = None
        display_status = task.status
        if task.status not in {"pending", "running", "cancelling", "queued"}:
            if kind == "sca":
                from sqlalchemy.orm import defer
                from backend.services.sbom_service import sbom_status
                artifact = db.query(ProjectSBOM, (ProjectSBOM.raw_sbom != "").label("has_raw")).options(
                    defer(ProjectSBOM.raw_sbom)
                ).filter_by(project_id=project_id, scan_task_id=task.id).order_by(ProjectSBOM.id.desc()).first()
                if artifact:
                    snapshot, has_raw = artifact
                    report = {"type": "sbom", "id": snapshot.id}
                    display_status, matching_status, _ = sbom_status(db, snapshot)
                    if has_raw:
                        downloadable_sbom_id = snapshot.id
            elif task.status in {"completed", "completed_partial"} or db.query(ScanFinding.id).filter_by(scan_task_id=task.id).first():
                report = {"type": "scan", "id": task.id}
        outcome = sca_overlays(db, [task]).get(task.id, {}).get("completion_kind") or completion_kind(task)
        rows.append({"kind": kind, "task_id": task.id, "completion_kind": outcome, "status": display_status, "matching_status": matching_status,
                     "branch": task.branch, "created_at": task.created_at, "report": report, "sbom_id": downloadable_sbom_id})
    return rows


@router.get("")
async def list_scans(
    request: Request,
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
    project_id: int | None = None,
    project_group_id: int | None = Query(None),
    status: str | None = None,
    scan_type: str | None = Query(None, pattern="^(sast|sca|both|container_iac)$"),
    scan_mode: str | None = None,
    branch: str | None = None,
    trigger_type: str | None = None,
    search: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    order_by: str = "created_at",
    order: str = "desc",
    compact: bool = False,
):
    """List scan tasks with pagination and filters."""
    accessible_ids = grc_accessible_project_ids(db, principal, "scans")
    accessible = ScanTask.project_id.in_(accessible_ids)
    if principal.auth_type == "jwt" and principal.user is not None and project_id is None and project_group_id is None:
        accessible = or_(accessible, visible_standalone(db, principal.user))
    query = db.query(ScanTask).filter(accessible)

    if project_group_id is not None:
        group_exists = (
            db.query(ProjectGroup.id)
            .filter(ProjectGroup.id == project_group_id)
            .first()
        )
        if not group_exists:
            raise HTTPException(
                status_code=404,
                detail="Project group not found",
            )
        if principal.user is not None and not has_module_access(
            db,
            principal.user,
            "groups",
        ):
            raise HTTPException(
                status_code=403,
                detail="No access to Groups module",
            )
        group_project_ids = [
            mapped_project_id
            for (mapped_project_id,) in (
                db.query(ProjectGroupMapping.project_id)
                .filter(ProjectGroupMapping.group_id == project_group_id)
                .all()
            )
        ]
        if (
            principal.auth_type == "project_api_key"
            and principal.project_id not in group_project_ids
        ):
            raise HTTPException(
                status_code=404,
                detail="Project group not found",
            )
        if group_project_ids:
            accessible_id_set = set(accessible_ids)
            group_project_ids = [
                pid for pid in group_project_ids if pid in accessible_id_set
            ]
            if not group_project_ids:
                raise HTTPException(
                    status_code=404,
                    detail="Project group not found",
                )
        query = query.filter(ScanTask.project_id.in_(group_project_ids))

    if project_id:
        if project_id not in accessible_ids:
            raise HTTPException(status_code=403, detail="No access to this project")
        query = query.filter(ScanTask.project_id == project_id)
    if status:
        query = query.filter(ScanTask.status == status)
    if scan_type:
        query = query.filter(_scan_type_filter_clause(scan_type))
    if scan_mode:
        query = query.filter(ScanTask.scan_mode == scan_mode)
    if branch:
        query = query.filter(ScanTask.branch == branch)
    if trigger_type:
        query = query.filter(ScanTask.trigger_type == trigger_type)
    if search:
        # Search across display_name, branch, commit_sha, pr_id, ci_build_number
        like = f"%{search}%"
        query = query.filter(
            (ScanTask.display_name.like(like)) |
            (ScanTask.branch.like(like)) |
            (ScanTask.commit_sha.like(like)) |
            (ScanTask.pr_id.like(like)) |
            (ScanTask.ci_build_number.like(like))
        )

    total = query.count()

    allowed_order_cols = {
        "id": ScanTask.id,
        "created_at": ScanTask.created_at,
        "started_at": ScanTask.started_at,
        "completed_at": ScanTask.completed_at,
        "status": ScanTask.status,
        "progress": ScanTask.progress,
        "scan_type": ScanTask.scan_type,
    }
    order_col = allowed_order_cols.get(order_by, ScanTask.created_at)
    if order == "desc":
        query = query.order_by(order_col.desc())
    else:
        query = query.order_by(order_col.asc())

    from sqlalchemy.orm import defer
    tasks = query.options(defer(ScanTask.log_text)).offset((page - 1) * page_size).limit(page_size).all()

    # Build project_id -> name lookup
    project_ids = {t.project_id for t in tasks}
    project_map = {}
    if project_ids:
        projects = db.query(Project).filter(Project.id.in_(project_ids)).all()
        project_map = {p.id: p.name for p in projects}

    items = []
    from backend.services.risk_rollup import per_scan, task_counts
    observations = {} if compact else per_scan(db,tasks)
    overlays = sca_overlays(db, tasks)
    for t in tasks:
        d = _compact_task(t) if compact else _task_to_dict(t)
        d.update(overlays.get(t.id, {}))
        if t.id in observations and isinstance(d.get("summary"),dict):
            d["summary"].update(task_counts(observations[t.id]))
        pname = project_map.get(t.project_id, "")
        d["project_name"] = pname
        if not d["display_name"]:
            d["display_name"] = _build_display_name(t, pname)
        items.append(d)

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items,
    }


_REVIEW_SOURCES_TABLE_CACHE: dict[int, bool] = {}


@router.get("/{scan_id}")
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    """Get scan task details with findings."""
    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan not found")

    project = require_scan_principal_access(db, principal, task)

    result = _task_to_dict(task)
    pname = project.name if project else ""
    result["project_name"] = pname
    if not result["display_name"]:
        result["display_name"] = _build_display_name(task, pname)
    from backend.services.scan_history import scan_history
    result["scan_history"] = scan_history(db, task)
    from backend.services.risk_rollup import distinct_findings, explanation
    unique = distinct_findings(task.findings)
    if task.scan_type in ("sast","sca","both") and task.scan_mode!="retest" and unique and isinstance(result.get("summary"),dict):
        from backend.services.risk_rollup import task_counts
        result["summary"].update(task_counts(unique))
    result["findings"] = [_finding_to_dict(f) for f in unique]
    result.update(sca_overlays(db, [task]).get(task.id, {}))
    completion = (result.get('summary') or {}).get('audit_completion') or {}
    attribution = review_map(task.findings, completion.get('finding_reviews'))
    from backend.services.result_scope import classify
    labels, result['scope_counts'] = classify(db, task, unique, attribution)
    for item in result['findings']:
        item['result_scope'] = labels.get(item['id'])
    if attribution:
        result['review_counts'] = review_counts({f.id:attribution[f.id] for f in unique if f.id in attribution})
        for item in result['findings']:
            if item['id'] in attribution:
                item['review_state'] = attribution[item['id']][0]
                if item['result_scope'] in ('待复核','未完成检查'):
                    item['review_note'] = explanation(*attribution[item['id']])
    if task.scan_type in ('sast','sca','both') and task.scan_mode != 'retest':
        result['result_quality'] = dimensions(task, result.get('completion_kind'), result.get('review_counts', {}))
    if principal.auth_type == "jwt" and principal.user is not None:
        from backend.core.auth import get_project_role
        result["capabilities"] = {"manage": has_module_write_access(db, principal.user, "scans") and (
            has_module_admin(db, principal.user, "scans")
            or task.project_id is None
            or get_project_role(db, principal.user, task.project_id) in {"admin", "owner", "editor"}
        )}
    else:
        result["capabilities"] = {"manage": False}

    if task.project_id and principal.auth_type == "jwt" and principal.user is not None:
        from importlib.util import find_spec
        from sqlalchemy import inspect
        if find_spec("backend.api.pentest_review_sources") and has_module_access(db, principal.user, "vuln_tests"):
            bind = db.get_bind()
            cache_key = id(bind)
            has_tables = _REVIEW_SOURCES_TABLE_CACHE.get(cache_key)
            if has_tables is None:
                schema = inspect(db.connection())
                has_tables = all(schema.has_table(table) for table in (
                    "pentest_review_sources", "pentest_evidence_reviews", "pentest_project_bindings"))
                _REVIEW_SOURCES_TABLE_CACHE[cache_key] = has_tables
            result["capabilities"]["review_sources"] = has_tables

    # Include child (supplementary) tasks if any
    if task.child_tasks:
        result["child_tasks"] = [
            {"id": c.id, "status": c.status, "skill_used": c.skill_used,
             "display_name": c.display_name, "summary": json.loads(c.summary) if c.summary else None}
            for c in task.child_tasks
        ]

    # Include parent task reference if this is a supplementary scan
    if task.parent_task_id:
        result["parent_task_id"] = task.parent_task_id

    return _redact_scan_secret_payload(
        _redact_scan_detail_package_fields(result)
    )


@router.get("/{scan_id}/status")
async def get_scan_status(
    scan_id: int,
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    """Get Celery task status + progress for a scan."""
    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan not found")

    require_scan_principal_access(db, principal, task)

    result = {
        "id": task.id,
        "status": task.status,
        "progress": task.progress or 0,
        "celery_task_id": task.celery_task_id,
    }

    # Optionally get Celery task state
    if task.celery_task_id and task.status in ("pending", "running"):
        try:
            from backend.core.celery_app import celery_app
            async_result = celery_app.AsyncResult(task.celery_task_id)
            result["celery_state"] = async_result.state
            if async_result.info and isinstance(async_result.info, dict):
                result["progress"] = async_result.info.get("progress", task.progress or 0)
                result["stage"] = async_result.info.get("stage", "")
        except Exception:
            pass

    return result


@router.post("/{scan_id}/cancel")
async def cancel_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Cancel a running or pending scan. Requires editor role."""
    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan not found")

    _require_scan_editor(db, user, task)

    if task.status not in ("pending", "running"):
        raise HTTPException(status_code=400, detail=f"Cannot cancel scan in {task.status} status")

    try:
        summary = json.loads(task.summary or '{}')
    except (TypeError, ValueError):
        summary = {}
    cooperative_sast_cancel = (task.status == 'running' and isinstance(summary, dict)
                               and summary.get('execution_flow') == 'autonomous_cli')

    grc_group_id = task.group_id
    task.status = "cancelled"
    task.completed_at = datetime.utcnow()
    task.error_message = "Cancelled by user"
    task.progress = 100
    if task.started_at:
        task.duration_ms = int((task.completed_at - task.started_at).total_seconds() * 1000)
    db.commit()

    if task.celery_task_id:
        try:
            from backend.core.celery_app import celery_app
            # Let the audit loop reap its CLI process group after observing cancellation.
            celery_app.control.revoke(task.celery_task_id, terminate=not cooperative_sast_cancel, signal="SIGTERM")
        except Exception as e:
            logger.warning(f"Failed to revoke Celery task: {e}")

    try:
        from backend.tasks.grc_callback_task import (
            notify_grc_group_terminal,
        )

        notify_grc_group_terminal(grc_group_id)
    except Exception:
        logger.exception(
            "Failed to finalize GRC callback for cancelled scan %s",
            scan_id,
        )

    audit_logger.log(action="scan.cancel", user=user, resource_type="scan", resource_id=str(scan_id))

    return {"id": task.id, "status": "cancelled"}


@router.delete("/{scan_id}")
async def delete_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Delete a scan and its findings. Requires editor role."""
    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan not found")

    _require_scan_editor(db, user, task)
    if task.standalone_source:
        acquire_global_scan_admission(db)
        task = db.query(ScanTask).filter_by(id=scan_id).populate_existing().first()
        if not task:
            raise HTTPException(404, "Scan not found")

    if task.status in ("pending", "running"):
        raise HTTPException(status_code=400, detail="Cannot delete a running scan. Cancel it first.")

    require_grc_lane_delete_allowed(db, task.group_id)

    # Delete all FK references before deleting the scan task:
    # 1. SBOM chain: dependency_edges → SCA vulns → components → SBOM
    sboms = db.query(ProjectSBOM).filter_by(scan_task_id=scan_id).all()
    for sbom in sboms:
        db.query(DependencyEdge).filter_by(sbom_id=sbom.id).delete()
        db.query(SCAVulnerability).filter_by(sbom_id=sbom.id).delete()
        db.query(SBOMComponent).filter_by(sbom_id=sbom.id).delete()
    db.query(ProjectSBOM).filter_by(scan_task_id=scan_id).delete()

    # 2. Vuln snapshots
    db.query(VulnSnapshot).filter_by(scan_task_id=scan_id).delete()

    # 3. Project vulnerabilities (nullify references instead of deleting)
    db.query(ProjectVulnerability).filter(
        ProjectVulnerability.first_seen_scan_id == scan_id
    ).update({"first_seen_scan_id": None})
    db.query(ProjectVulnerability).filter(
        ProjectVulnerability.last_seen_scan_id == scan_id
    ).update({"last_seen_scan_id": None})
    db.query(ProjectVulnerability).filter(
        ProjectVulnerability.fixed_by_scan_id == scan_id
    ).update({"fixed_by_scan_id": None})

    # 4. Child scan tasks (nullify parent reference)
    db.query(ScanTask).filter(
        ScanTask.parent_task_id == scan_id
    ).update({"parent_task_id": None})

    # 5. Clear the complete discovery anchor projection. The task-id FK uses
    # SET NULL, while the timestamp and ID snapshot are semantically part of
    # the same anchor and must not survive task deletion.
    db.query(PRWebhookThrottleState).filter(
        PRWebhookThrottleState.last_sast_discovery_task_id == scan_id
    ).update(
        {
            "last_sast_discovery_task_id": None,
            "last_sast_discovery_completed_at": None,
            "last_sast_discovery_vulnerability_ids_json": None,
        },
        synchronize_session=False,
    )

    # 6. Findings and the scan itself.
    # NULL latest_finding_id refs first — they FK into scan_findings.id.
    db.query(ProjectVulnerability).filter(
        ProjectVulnerability.latest_finding_id.in_(
            db.query(ScanFinding.id).filter_by(scan_task_id=scan_id)
        )
    ).update({"latest_finding_id": None}, synchronize_session=False)
    db.query(ScanFinding).filter_by(scan_task_id=scan_id).delete()
    standalone_source = task.standalone_source
    last_source_reference = bool(standalone_source) and not db.query(ScanTask.id).filter(
        ScanTask.standalone_source == standalone_source, ScanTask.id != scan_id
    ).first()
    db.delete(task)
    db.commit()
    if standalone_source:
        remove_scan_workspace(standalone_source, scan_id)
        if last_source_reference:
            remove_source(standalone_source)

    audit_logger.log(action="scan.delete", user=user, resource_type="scan", resource_id=str(scan_id))

    return {"message": f"Scan #{scan_id} deleted"}


@router.get("/{scan_id}/diagnostic")
async def get_scan_diagnostic(
    scan_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Return a self-contained diagnostic bundle for support/debug use.

    Combines scan metadata, execution log, error, finding counts by source,
    and project repo context into a single JSON payload users can export
    and send to an operator. Used by the UI "Export diagnostic" button.
    """
    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan not found")
    project = _require_scan_read_access(db, user, task)

    from sqlalchemy import func
    counts = (
        db.query(ScanFinding.source, func.count(ScanFinding.id))
        .filter_by(scan_task_id=scan_id)
        .group_by(ScanFinding.source)
        .all()
    )
    diagnostic_events = list_scan_diagnostics(
        db,
        project_id=task.project_id,
        task_type="scan",
        task_id=task.id,
    )
    try:
        parsed_scan_config = json.loads(task.scan_config or "{}")
    except (TypeError, json.JSONDecodeError):
        parsed_scan_config = {}
    try:
        parsed_summary = json.loads(task.summary) if task.summary else None
    except (TypeError, json.JSONDecodeError):
        parsed_summary = None
    sast_resolution = _scan_sast_resolution(parsed_scan_config, parsed_summary)
    payload = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "scan": {
            "id": task.id,
            "status": task.status,
            "progress": task.progress,
            "scan_type": _public_scan_type(task),
            "scan_mode": task.scan_mode,
            "branch": task.branch,
            "base_branch": task.base_branch,
            "commit_sha": task.commit_sha,
            "started_at": task.started_at.isoformat() + "Z" if task.started_at else None,
            "completed_at": task.completed_at.isoformat() + "Z" if task.completed_at else None,
            "duration_ms": task.duration_ms,
            "error_message": task.error_message,
            "celery_task_id": task.celery_task_id,
            "trigger_type": task.trigger_type,
            "sast_resolution": sast_resolution,
            "rejected_verdict_ids": (
                sast_resolution.get("rejected_verdict_ids")
                if isinstance(sast_resolution, dict)
                else None
            ),
            "missing_verdict_count": (
                sast_resolution.get("missing_verdict_count")
                if isinstance(sast_resolution, dict)
                else None
            ),
        },
        "project": {
            "id": project.id if project else None,
            "name": project.name if project else None,
            "repo_url": project.repo_url if project else None,
            "language": project.language if project else None,
            "framework": project.framework if project else None,
        } if project else None,
        "finding_counts_by_source": {src or "unknown": n for src, n in counts},
        "diagnostic_events": diagnostic_events["events"],
        "diagnostic_events_truncated": diagnostic_events["truncated"],
        "log_text": task.log_text or "",
    }
    return _redact_scan_secret_payload(redact_package_secret_payload(payload))


@router.get('/{scan_id}/audit')
async def get_scan_audit(scan_id: int, view: Literal['units', 'candidates', 'followups'] = 'units',
                         page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
                         pending_only: bool = False,
                         db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Project-authorized, paged review metadata; never serves raw source snapshots."""
    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        raise HTTPException(404, 'Scan not found')
    _require_scan_read_access(db, user, task)
    from backend.services.sast_review import AUDIT_ROOT
    path = AUDIT_ROOT / f'scan-{scan_id}' / 'ledger.json'
    if not path.is_file() or path.is_symlink() or path.parent.is_symlink():
        return {'available': False, 'summary': {}, 'items': [], 'total': 0, 'page': page, 'page_size': page_size}
    try:
        ledger = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise HTTPException(503, 'Audit ledger is temporarily unavailable')
    if ledger.get('task_id') != scan_id or ledger.get('project_id') != task.project_id:
        raise HTTPException(409, 'Audit ledger scope mismatch')
    rows = ledger.get(view, [])
    if view == 'units':
        rows = [row for row in rows if row.get('in_scope', True) or row.get('required_dependency')]
    if pending_only:
        closed = {'units': {'reviewed'}, 'candidates': {'confirmed', 'rejected', 'out_of_scope'}, 'followups': {'resolved'}}[view]
        rows = [row for row in rows if row.get('state') not in closed]
    public = [{key: value for key, value in row.items() if key != 'content'} for row in rows[(page - 1) * page_size:page * page_size]]
    return _redact_scan_secret_payload(redact_package_secret_payload({
        'available': True, 'summary': ledger.get('summary', {}), 'budget': ledger.get('budget', {}),
        'items': public, 'total': len(rows), 'page': page, 'page_size': page_size}))


@router.get("/{scan_id}/logs")
async def get_scan_logs(
    scan_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Return the execution log captured for this scan.

    The worker writes structured log lines (stage transitions, errors,
    tracebacks) into ScanTask.log_text via scan_log(). This endpoint lets
    the UI and support engineers retrieve them without needing shell access
    to the worker container. See docs/pitfalls/database.md § retry.
    """
    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan not found")
    _require_scan_read_access(db, user, task)
    payload = {
        "scan_id": scan_id,
        "status": task.status,
        "progress": task.progress,
        "error_message": task.error_message,
        "log_text": task.log_text or "",
    }
    return _redact_scan_secret_payload(redact_package_secret_payload(payload))


@router.get("/{scan_id}/findings")
async def get_scan_findings(
    scan_id: int,
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
    severity: str | None = None,
    source: str | None = None,
):
    """Get findings for a scan, optionally filtered."""
    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if task:
        require_scan_principal_access(db, principal, task)
    else:
        grc_accessible_project_ids(db, principal, "scans")

    query = db.query(ScanFinding).filter_by(scan_task_id=scan_id)
    if severity:
        query = query.filter(ScanFinding.severity == severity.upper())
    if source:
        query = query.filter(ScanFinding.source == source)

    from backend.services.risk_rollup import distinct_findings, explanation
    findings = distinct_findings(query.all())
    from backend.services.result_scope import classify
    from backend.services.result_integrity import json_object
    labels, attribution = {}, {}
    if task:
        completion = json_object(task.summary).get("audit_completion") or {}
        attribution = review_map(task.findings, completion.get("finding_reviews"))
        labels, _ = classify(db, task, findings, attribution)
    return _redact_scan_secret_payload({
        "total": len(findings),
        "findings": [
            _redact_finding_package_fields(dict(_finding_to_dict(f), result_scope=labels.get(f.id),
                review_note=explanation(*attribution[f.id]) if labels.get(f.id) in ("待复核","未完成检查") else None))
            for f in findings
        ],
    })


@router.post("/{scan_id}/retry", response_model=ScanResponse)
async def retry_scan(
    scan_id: int,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Create a new attempt while preserving the finished scan and its findings."""
    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan not found")

    _require_scan_editor(db, user, task)

    if task.status not in ("failed", "completed", "completed_partial", "cancelled", "timeout"):
        raise HTTPException(status_code=400, detail=f"Cannot retry scan in {task.status} status")

    if task.trigger_type == "pr_webhook":
        raise HTTPException(
            status_code=409,
            detail={
                "code": "pr_webhook_retry_not_supported",
                "message": (
                    "PR webhook scans are managed by webhook throttle state; "
                    "push a new PR update to request another scan."
                ),
            },
        )

    require_grc_lane_retry_allowed(db, task.group_id)
    if task.standalone_source:
        return _retry_standalone_scan(db, user, task, background_tasks)

    # Reuse normal admission, permission, quota and request validation. Never reset
    # or delete the original task, findings, supplementary children or PV anchors.
    try:
        cfg = json.loads(task.scan_config or "{}")
    except (json.JSONDecodeError, TypeError):
        cfg = {}
    if not isinstance(cfg, dict):
        cfg = {}
    project = db.query(Project).filter_by(id=task.project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    try:
        targets = json.loads(task.target_files or "null")
        vuln_ids = json.loads(task.retest_vuln_ids or "null")
    except (json.JSONDecodeError, TypeError):
        raise HTTPException(status_code=409, detail="Original scan scope is invalid; create a new scan explicitly")
    options = {key: value for key, value in cfg.items() if key in ScanRequest.model_fields}
    options.update(project_name=project.name, scan_type=_public_scan_type(task),
        scan_mode=task.scan_mode, branch=task.branch, base_branch=task.base_branch,
        commit_sha=task.commit_sha, base_commit_sha=task.base_commit_sha,
        target_files=targets if isinstance(targets, list) else None,
        vuln_ids=vuln_ids, callback_url=task.callback_url)
    scan_req = ScanRequest(**options)
    response = await create_scan(scan_req, request, background_tasks, db)
    for new_id in (response.task_ids or {"primary": response.task_id}).values():
        new_task = db.query(ScanTask).filter_by(id=new_id).one()
        new_cfg = json.loads(new_task.scan_config or "{}")
        new_cfg["retry_of_scan_id"] = scan_id
        new_task.scan_config = json.dumps(new_cfg)
    db.commit()
    audit_logger.log(action="scan.retry", user=user, resource_type="scan", resource_id=str(response.task_id))
    response.message = "New scan attempt queued; original results preserved"
    return response


def _retry_standalone_scan(db, user, task, background_tasks):
    from backend.core.config import get_setting
    from backend.core.task_dispatcher import dispatch_scan

    acquire_global_scan_admission(db)
    original = db.query(ScanTask).filter_by(id=task.id).populate_existing().first()
    if not original or not original.standalone_source or not source_path(original.standalone_source).is_dir():
        raise HTTPException(409, "Standalone scan source is unavailable")
    limit = int(get_setting("max_concurrent_scans", str(config.MAX_CONCURRENT_SCANS)))
    active = db.query(ScanTask).filter(ScanTask.status.in_(("pending", "running"))).count()
    if active >= limit:
        raise HTTPException(429, f"Too many concurrent scans ({active}/{limit})")
    options = json.loads(original.scan_config)
    request_data = ScanRequest.model_validate(options)
    units = _scan_license_units(request_data)
    new_task = ScanTask(
        status="pending", trigger_type="upload", scan_type=original.scan_type,
        scan_mode=original.scan_mode, display_name=original.display_name,
        standalone_source=original.standalone_source, standalone_owner_id=original.standalone_owner_id,
        standalone_language=original.standalone_language, triggered_by=user.username,
        scan_config=json.dumps({**options, "retry_of_scan_id": original.id}),
    )
    try:
        preflight_quota(db, units, context={"entry_point": "standalone_retry"})
        db.add(new_task)
        db.flush()
        consume_quota(
            db, units, reason="scan_create", task_type="scan",
            task_ids={module: [new_task.id] for module in units},
            project_id=None, request_id=f"scan:{new_task.id}", created_by=user.id,
            metadata={"entry_point": "standalone_retry", "original_scan_id": original.id},
        )
        db.commit()
    except LicenseBlocked as error:
        db.rollback()
        raise as_http_exception(error)
    dispatched = dispatch_scan(new_task.id, request_data.project_name, options, background_tasks)
    if dispatched.get("celery_task_id"):
        new_task.celery_task_id = dispatched["celery_task_id"]
        db.commit()
    audit_logger.log(action="scan.retry", user=user, resource_type="scan", resource_id=str(new_task.id))
    return ScanResponse(task_id=new_task.id, status="pending", message="New standalone scan queued")


def _build_display_name(task: ScanTask, project_name: str = "") -> str:
    """Build display name like: #SCAN_ID | repo | branch | PR_ID | commit"""
    build_id = task.ci_build_number or str(task.id)
    repo = project_name or ""
    branch = task.branch or ""
    pr_id = task.pr_id or ""
    commit = (task.commit_sha or "")[:10]
    parts = [f"#{build_id}", repo, branch]
    if pr_id:
        parts.append(pr_id)
    if commit:
        parts.append(commit)
    return " | ".join(p for p in parts if p)


def _scan_pr_throttle(scan_config: dict | None) -> dict | None:
    if not isinstance(scan_config, dict):
        return None
    value = scan_config.get("pr_throttle")
    if not isinstance(value, dict):
        return None

    public: dict[str, str | int | None] = {}
    state_id = value.get("state_id")
    if isinstance(state_id, int):
        public["state_id"] = state_id
    for key in ("decision", "reason", "latest_commit"):
        raw = value.get(key)
        public[key] = str(raw) if isinstance(raw, (str, int, float, bool)) else None
    coalesced_updates = value.get("coalesced_updates")
    if isinstance(coalesced_updates, int):
        public["coalesced_updates"] = coalesced_updates
    return public or None


def _public_int(value, *, minimum: int = 0, maximum: int = 10000) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < minimum or value > maximum:
        return None
    return value


def _public_str(value, *, max_len: int = 160) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value:
        return None
    return value[:max_len]


def _public_int_list(value, *, maximum_items: int = 1000) -> list[int] | None:
    if not isinstance(value, list):
        return None
    items: list[int] = []
    for item in value[:maximum_items]:
        if isinstance(item, bool) or not isinstance(item, int) or item <= 0:
            continue
        items.append(item)
    return items


def _scan_sast_resolution(
    scan_config: dict | None,
    summary: dict | None = None,
) -> dict | None:
    if not isinstance(scan_config, dict):
        return None
    value = scan_config.get("sast_resolution")
    if not isinstance(value, dict):
        return None

    public: dict[str, str | int | list[int]] = {}
    for key in (
        "requested_mode",
        "resolved_sast_mode",
        "resolution_reason",
        "baseline_completed_at",
    ):
        text = _public_str(value.get(key))
        if text is not None:
            public[key] = text

    for key in (
        "baseline_task_id",
        "baseline_vulnerability_count",
        "window_days",
    ):
        integer = _public_int(value.get(key))
        if integer is not None:
            public[key] = integer

    if isinstance(summary, dict):
        rejected_ids = _public_int_list(summary.get("rejected_verdict_ids"))
        if rejected_ids is not None:
            public["rejected_verdict_ids"] = rejected_ids
        missing_count = _public_int(summary.get("missing_verdict_count"))
        if missing_count is not None:
            public["missing_verdict_count"] = missing_count

    return public or None


def _compact_task(task: ScanTask) -> dict:
    """List fields only. Never traverse evidence, source excerpts or tool logs."""
    result = {key: getattr(task, key) for key in (
        "id", "project_id", "display_name", "status", "trigger_type", "scan_mode",
        "branch", "duration_ms", "parent_task_id")}
    result.update(completion_kind=completion_kind(task), scan_type=_public_scan_type(task), progress=task.progress or 0,
                  created_at=task.created_at.isoformat() if task.created_at else None)
    if task.status in ("pending", "running"):
        from backend.services.result_integrity import json_object
        summary = json_object(task.summary)
        result["summary"] = {
            "execution_flow": summary.get("execution_flow"),
            "scan_activity": {"findings_saved": json_object(summary.get("scan_activity")).get("findings_saved")},
            "audit": {key: json_object(summary.get("audit")).get(key)
                      for key in ("units_reviewed", "units_total")},
        }
    return _redact_scan_secret_payload(result)


def _task_to_dict(task: ScanTask) -> dict:
    try:
        parsed_scan_config = json.loads(task.scan_config or "{}")
    except (TypeError, json.JSONDecodeError):
        parsed_scan_config = {}
    try:
        parsed_summary = json.loads(task.summary) if task.summary else None
    except (TypeError, json.JSONDecodeError):
        parsed_summary = None
    return _redact_scan_secret_payload({
        "id": task.id,
        "project_id": task.project_id,
        "display_name": task.display_name,
        "completion_kind": completion_kind(task, parsed_summary),
        "status": task.status,
        "trigger_type": task.trigger_type,
        "scan_type": _public_scan_type(task),
        "scan_mode": task.scan_mode,
        "branch": task.branch,
        "base_branch": task.base_branch,
        "commit_sha": task.commit_sha,
        "pr_id": task.pr_id,
        "pr_url": task.pr_url,
        "pr_throttle": _scan_pr_throttle(parsed_scan_config),
        "sast_resolution": _scan_sast_resolution(
            parsed_scan_config,
            parsed_summary,
        ),
        "ci_build_number": task.ci_build_number,
        "ci_job_name": task.ci_job_name,
        "skill_used": task.skill_used,
        "triggered_by": task.triggered_by,
        "callback_url": task.callback_url,
        "celery_task_id": task.celery_task_id,
        "progress": task.progress or 0,
        "started_at": task.started_at.isoformat() if task.started_at else None,
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
        "duration_ms": task.duration_ms,
        "error_message": task.error_message,
        "summary": parsed_summary,
        "parent_task_id": task.parent_task_id,
        "created_at": task.created_at.isoformat() if task.created_at else None,
    })


def _redact_scan_secret_payload(value):
    """Mask secret-keyed and labeled text in public scan payloads."""
    return _redact_scan_secret_text(redact_json_leaves(value))


def _redact_scan_secret_text(value):
    if isinstance(value, dict):
        return {
            key: _redact_scan_secret_text(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_scan_secret_text(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_scan_secret_text(item) for item in value)
    if isinstance(value, str):
        return redact_text(value)
    return value


def _redact_package_secret_text_only(value):
    """Redact package secrets in strings without masking count/meta keys."""
    if value is None:
        return None
    if isinstance(value, dict):
        return {
            key: _redact_package_secret_text_only(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_package_secret_text_only(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_package_secret_text_only(item) for item in value)
    if isinstance(value, str):
        return redact_package_secret_text(value)
    return value


def _redact_finding_package_fields(finding: dict) -> dict:
    """Redact package secrets only from finding text/raw-evidence fields."""
    redacted = dict(finding)
    for key in (
        "description",
        "recommendation",
        "vulnerable_code",
        "package_version",
        "raw_json",
    ):
        redacted[key] = _redact_package_secret_text_only(redacted.get(key))
    return redacted


def _redact_scan_detail_package_fields(payload: dict) -> dict:
    """Redact package secrets from scan detail text fields only."""
    redacted = dict(payload)
    if redacted.get("error_message") is not None:
        redacted["error_message"] = redact_package_secret_text(
            redacted["error_message"]
        )
    redacted["summary"] = _redact_package_secret_text_only(
        redacted.get("summary")
    )
    redacted["findings"] = [
        _redact_finding_package_fields(finding)
        for finding in redacted.get("findings", [])
    ]
    if "child_tasks" in redacted:
        redacted["child_tasks"] = [
            {
                **child,
                "summary": _redact_package_secret_text_only(
                    child.get("summary")
                ),
            }
            for child in redacted["child_tasks"]
        ]
    return redacted


def _finding_to_dict(f: ScanFinding) -> dict:
    return {
        "id": f.id,
        "source": f.source,
        "title": f.title,
        "severity": f.severity,
        "file_path": f.file_path,
        "line_number": f.line_number,
        "description": f.description,
        "recommendation": f.recommendation,
        "vulnerable_code": f.vulnerable_code,
        "cwe_id": f.cwe_id,
        "cve_id": f.cve_id,
        "package_name": f.package_name,
        "package_version": f.package_version,
        "is_fp": f.is_fp,
        "priority": f.priority,
        "status": f.status or "open",
        "fingerprint": f.fingerprint,
        "raw_json": f.raw_json,
    }


# --------------- Quick Scan (upload code) ---------------

@router.post("/quick", response_model=ScanResponse)
async def quick_scan(
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    file: UploadFile | None = File(None),
    code: str | None = Form(None),
    filename: str | None = Form(None),
    language: str | None = Form(None),
    scan_type: str = Form("sast"),
    skill_override: str | None = Form(None),
    scan_mode: str = Form("full"),
    auto_denoise: bool = Form(False),
    standalone: bool = False,
):
    """Quick scan: upload a code archive (.zip/.tar.gz) or paste a code snippet.

    The legacy default creates a project named 'Quick Scan N'. A signed-in
    user can request standalone=True to keep the scan outside project scope.

    scan_mode: "full" (SAST/code scan) or "sca" (SBOM + SCA vulnerability scan).
    auto_denoise: when True and scan_mode="sca", automatically trigger AI denoise after SCA completes.
    """
    import os
    import shutil
    import tempfile
    import zipfile
    import tarfile

    if not file and not code:
        raise HTTPException(status_code=400, detail="Provide either a file upload or code snippet")

    triggered_by, api_key_project_id, api_key_owner = _authenticate(request, db)
    _reject_ownerless_db_api_key(triggered_by, api_key_owner)
    actor_user = _resolve_actor_user(
        request,
        db,
        api_key_project_id,
        api_key_owner,
    )
    _require_scans_module(db, actor_user)
    if actor_user is not None:
        require_module_write_access(db, actor_user, "scans")
    if api_key_project_id is not None:
        raise HTTPException(status_code=403, detail="Project-scoped API keys cannot create quick scans")
    if standalone:
        if actor_user is None or request.headers.get("X-API-Key"):
            raise HTTPException(403, "Standalone scans require a signed-in user")
        if file is not None and code:
            raise HTTPException(400, "Choose either one file or one code snippet")
        if code and len(code.encode("utf-8")) > 1024 * 1024:
            raise HTTPException(413, "Code snippet exceeds the 1 MiB limit")
        if auto_denoise or scan_type not in ("sast", "sca"):
            raise HTTPException(400, "Unsupported standalone scan options")
        if language and len(language) > 80:
            raise HTTPException(400, "Language exceeds 80 characters")
    else:
        _require_auto_project_create_access(db, actor_user)

    # Concurrent scan control
    from backend.core.config import get_setting
    max_concurrent = int(get_setting("max_concurrent_scans", str(config.MAX_CONCURRENT_SCANS)))
    acquire_global_scan_admission(db)
    active_count = db.query(ScanTask).filter(ScanTask.status.in_(["pending", "running"])).count()
    if active_count >= max_concurrent:
        raise HTTPException(status_code=429, detail=f"Too many concurrent scans ({active_count}/{max_concurrent})")

    # Validate and preflight license before project/workspace/file side effects.
    if scan_mode not in ("full", "sca"):
        raise HTTPException(status_code=400, detail="scan_mode must be 'full' or 'sca'")
    if scan_mode == "sca" and not file:
        raise HTTPException(status_code=400, detail="SCA scan requires a file/archive upload")

    project_name = "独立快速扫描"
    if not standalone:
        existing_count = db.query(Project).filter(Project.name.like("Quick Scan %")).count()
        project_name = f"Quick Scan {existing_count + 1}"
    effective_scan_type = "sca" if scan_mode == "sca" else (
        "sast" if scan_type == "ai" else scan_type
    )
    scan_req = ScanRequest(
        project_name=project_name,
        enable_sast=scan_mode != "sca",
        enable_sca=scan_mode == "sca",
        scan_type=effective_scan_type,
        scan_mode=scan_mode,
        skill_override=skill_override,
    )
    units = _scan_license_units(scan_req)
    license_context = {
        "entry_point": "quick_scan",
        "project_name": project_name,
        "scan_mode": scan_mode,
    }
    try:
        if not standalone:
            check_platform_project_limit(db, requested_new=1, context=license_context)
        preflight_quota(db, units, context=license_context)
    except LicenseBlocked as error:
        raise as_http_exception(error)

    # Prepare workspace
    from backend.services.git_manager import get_persistent_workspace
    source_key = None
    if standalone:
        source_key, source = new_source()
        workspace = str(source)
    else:
        workspace = get_persistent_workspace(project_name)

    def safe_workspace_path(name: str) -> str:
        try:
            return safe_join(workspace, name)
        except UnsafeArchivePath as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    def cleanup_staged_workspace() -> None:
        if source_key:
            remove_source(source_key)
            return
        base = os.path.abspath(config.WORKSPACE_BASE_DIR)
        target = os.path.abspath(workspace)
        if target != base and target.startswith(base + os.sep):
            shutil.rmtree(target, ignore_errors=True)

    def extract_tar(archive) -> None:
        if not standalone:
            archive.extractall(workspace, filter="data")
            return
        total_size = 0
        for index, member in enumerate(archive, start=1):
            total_size += member.size
            if index > 10_000 or total_size > 256 * 1024 * 1024:
                raise HTTPException(413, "Expanded archive exceeds the standalone limit")
            if not (member.isdir() or member.isfile()):
                raise UnsafeArchivePath("Standalone archives accept regular files and directories only")
            archive.extract(member, workspace, filter="data")

    try:
        if file:
            fname = file.filename or "upload"
            reject_null_byte(fname, "upload filename")
            upload_limit = 50 * 1024 * 1024
            content = await file.read(upload_limit + 1) if standalone else await file.read()
            if standalone and len(content) > upload_limit:
                raise HTTPException(413, "Upload exceeds the 50 MiB limit")

            if fname.endswith(".zip"):
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".zip")
                tmp.write(content)
                tmp.close()
                try:
                    with zipfile.ZipFile(tmp.name, "r") as zf:
                        if standalone and (len(zf.infolist()) > 10_000 or sum(
                            member.file_size for member in zf.infolist()
                        ) > 256 * 1024 * 1024):
                            raise HTTPException(413, "Expanded archive exceeds the standalone limit")
                        extract_zip_safely(zf, workspace)
                finally:
                    os.unlink(tmp.name)
            elif fname.endswith((".tar.gz", ".tgz")):
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".tar.gz")
                tmp.write(content)
                tmp.close()
                try:
                    with tarfile.open(tmp.name, "r:gz") as tf:
                        extract_tar(tf)
                finally:
                    os.unlink(tmp.name)
            elif fname.endswith(".tar"):
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".tar")
                tmp.write(content)
                tmp.close()
                try:
                    with tarfile.open(tmp.name, "r:") as tf:
                        extract_tar(tf)
                finally:
                    os.unlink(tmp.name)
            else:
                # Single file upload
                dest = safe_workspace_path(fname)
                with open(dest, "wb") as f:
                    f.write(content)
        elif code:
            # Code snippet → save as file
            ext = _lang_ext(language)
            dest_name = filename or f"snippet{ext}"
            reject_null_byte(dest_name, "filename")
            with open(safe_workspace_path(dest_name), "w") as f:
                f.write(code)
    except (zipfile.BadZipFile, tarfile.TarError, UnsafeArchivePath) as e:
        if source_key:
            remove_source(source_key)
        raise HTTPException(status_code=400, detail=f"Invalid archive: {e}")
    except Exception:
        if source_key:
            remove_source(source_key)
        raise

    task = ScanTask(
        status="pending",
        trigger_type="upload",
        scan_type=effective_scan_type,
        scan_mode=scan_mode,
        triggered_by=triggered_by,
        standalone_source=source_key,
        standalone_owner_id=actor_user.id if standalone else None,
        standalone_language=language if standalone else None,
    )
    try:
        if not standalone:
            project = Project(name=project_name, language=language, local_path=workspace)
            db.add(project)
            db.flush()
            if actor_user:
                from backend.db.models import ProjectMember
                db.add(ProjectMember(project_id=project.id, user_id=actor_user.id, role="owner"))
            task.project_id = project.id
        else:
            display_source = (file.filename or "源码文件") if file else (filename or "源码片段")
            task.display_name = "快速扫描 · " + os.path.basename(display_source)[:160]
            task.scan_config = json.dumps(_serialize_scan_request(scan_req))
        db.add(task)
        db.flush()
        consume_quota(
            db,
            units,
            reason="scan_create",
            task_type="scan",
            task_ids={module: [task.id] for module in units},
            project_id=task.project_id,
            request_id=f"scan:{task.id}",
            created_by=actor_user.id if actor_user else None,
            metadata={
                "entry_point": "quick_scan",
                "scan_mode": scan_mode,
            },
        )
        if scan_mode == "sca" and auto_denoise:
            task.target_files = json.dumps({"auto_denoise": True})
        db.commit()
        db.refresh(task)
    except LicenseBlocked as error:
        db.rollback()
        cleanup_staged_workspace()
        raise as_http_exception(error)
    except Exception:
        db.rollback()
        cleanup_staged_workspace()
        raise

    # Dispatch
    from backend.core.task_dispatcher import dispatch_scan
    result = dispatch_scan(
        task_id=task.id,
        project_name=project_name,
        scan_request_dict=_serialize_scan_request(scan_req),
        background_tasks=background_tasks,
    )
    if result.get("celery_task_id"):
        task.celery_task_id = result["celery_task_id"]
        db.commit()

    audit_logger.log(
        action="scan.quick", resource_type="scan", resource_id=str(task.id),
        details={"project": None if standalone else project_name, "upload": bool(file), "language": language, "scan_mode": scan_mode},
        request=request,
    )

    mode_label = "SCA" if scan_mode == "sca" else "Code"
    return ScanResponse(
        task_id=task.id,
        status="pending",
        message=f"Standalone {mode_label} scan queued" if standalone else f"Quick {mode_label} scan started for '{project_name}'",
    )


def _lang_ext(language: str | None) -> str:
    """Map language name to file extension."""
    mapping = {
        "python": ".py", "java": ".java", "javascript": ".js", "typescript": ".ts",
        "go": ".go", "rust": ".rs", "c++": ".cpp", "c": ".c", "kotlin": ".kt",
        "swift": ".swift", "ruby": ".rb", "php": ".php", "solidity": ".sol",
    }
    return mapping.get((language or "").lower(), ".txt")
