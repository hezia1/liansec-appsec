"""Project GRC configuration and scoped evidence-read API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse
from fastapi.routing import APIRoute
from sqlalchemy.orm import Session

from backend.core.audit import audit_logger
from backend.core.auth import get_current_user
from backend.core.config import get_setting
from backend.core.database import get_db
from backend.core.module_permissions import has_module_access, has_module_admin, require_module_write_access
from backend.db.models import (
    GRCCallbackAttempt,
    GRCCallbackDelivery,
    Project,
    ProjectMember,
    ProjectSBOM,
    SBOMComponent,
    ScanFinding,
    ScanTask,
    User,
    VulnTest,
)
from backend.services.grc_callback_config import (
    ProjectGRCIntegrationUpdate,
    load_project_grc_config,
    serialize_project_grc_integration,
    upsert_project_grc_integration,
)
from backend.services.grc_http import redact_callback_text
from backend.services.grc_auth import (
    GRCReadPrincipal,
    get_grc_read_principal,
    require_grc_project_read,
)
from backend.services.grc_result_assembler import (
    GRC_FINDING_NOT_FOUND,
    GRC_GROUP_NOT_FOUND,
    GRC_GROUP_PROJECT_MISMATCH,
    GRC_PROJECT_NOT_FOUND,
    assemble_code_evidence,
    assemble_component_paths,
    get_project_license_detail,
    list_project_licenses,
)
from backend.services.sbom_service import (
    get_npm_declarations,
    get_package_install_evidence,
    get_sbom_components,
    get_sca_vulnerabilities,
    get_workspace_source_evidence,
)
from backend.services.sca_license_semantics import (
    LicenseBudgets,
    bounded_license_projection,
    get_license_budgets,
)


GRC_SCAN_NOT_FOUND = {
    "code": "GRC_SCAN_NOT_FOUND",
    "message": "Scan not found",
}
GRC_SBOM_NOT_FOUND = {
    "code": "GRC_SBOM_NOT_FOUND",
    "message": "SBOM not found for this scan",
}


class GRCAPIRoute(APIRoute):
    """Give only GRC routes the stable validation error contract."""

    def get_route_handler(self):
        original = super().get_route_handler()

        async def handler(request: Request):
            try:
                return await original(request)
            except RequestValidationError as exc:
                first = exc.errors()[0] if exc.errors() else {}
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "GRC_VALIDATION_ERROR",
                        "message": str(first.get("msg", "Invalid request")),
                    },
                ) from exc

        return handler


router = APIRouter(prefix="/api", tags=["grc"], route_class=GRCAPIRoute)


def _grc_error(status_code: int, detail: dict[str, str]) -> HTTPException:
    return HTTPException(status_code=status_code, detail=dict(detail))


def _iso(value) -> str | None:
    return value.isoformat() if value is not None else None


def _require_grc_project_read_stable(
    db: Session,
    principal: GRCReadPrincipal,
    project_id: int,
    module_key: str | None,
) -> Project:
    project = (
        db.query(Project)
        .filter(Project.id == project_id, Project.is_active.is_(True))
        .first()
    )
    if project is None:
        raise _grc_error(404, GRC_PROJECT_NOT_FOUND)
    require_grc_project_read(db, principal, project_id, module_key)
    return project


def require_grc_scan_read(
    db: Session,
    principal: GRCReadPrincipal,
    scan_id: int,
) -> ScanTask:
    """Load one scan and enforce its active project and scan-read scope."""
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if scan is None:
        raise _grc_error(404, GRC_SCAN_NOT_FOUND)
    if scan.project_id is None:
        from backend.api.scans import require_scan_principal_access
        require_scan_principal_access(db, principal, scan)
    else:
        _require_grc_project_read_stable(db, principal, scan.project_id, module_key="scans")
    return scan


def require_scan_finding(
    db: Session,
    scan_id: int,
    finding_id: int,
) -> ScanFinding:
    """Load only a finding whose authoritative parent is the requested scan."""
    finding = (
        db.query(ScanFinding)
        .filter(
            ScanFinding.id == finding_id,
            ScanFinding.scan_task_id == scan_id,
        )
        .first()
    )
    if finding is None:
        raise _grc_error(404, GRC_FINDING_NOT_FOUND)
    return finding


def _require_scan_sbom(db: Session, scan: ScanTask) -> ProjectSBOM:
    sbom = (
        db.query(ProjectSBOM)
        .filter(
            ProjectSBOM.scan_task_id == scan.id,
            ProjectSBOM.project_id == scan.project_id,
        )
        .order_by(ProjectSBOM.created_at.desc(), ProjectSBOM.id.desc())
        .first()
    )
    if sbom is None:
        raise _grc_error(404, GRC_SBOM_NOT_FOUND)
    return sbom


def _component_dto(
    component: SBOMComponent,
    *,
    license_budgets: LicenseBudgets,
) -> dict:
    license_projection = bounded_license_projection(
        component.licenses_json,
        component.license,
        budgets=license_budgets,
    )
    return {
        "id": component.id,
        "name": component.name,
        "version": component.version,
        "type": component.type,
        "purl": component.purl,
        "license": license_projection.display,
        "is_direct": bool(component.is_direct),
        "vuln_count": component.vuln_count or 0,
        "highest_severity": component.highest_severity,
    }


def _callback_attempt_limit() -> int:
    raw = get_setting(
        "grc_callback_retry_delays_seconds",
        "30,60,120,300,600",
    )
    try:
        delays = tuple(
            int(part.strip()) for part in str(raw).split(",") if part.strip()
        )
    except (TypeError, ValueError):
        delays = ()
    if len(delays) != 5 or any(delay < 1 or delay > 86400 for delay in delays):
        delays = (30, 60, 120, 300, 600)
    return len(delays) + 1


def _callback_response_body_limit() -> int:
    raw = get_setting("grc_callback_response_body_max_bytes", "4096")
    try:
        return min(65536, max(0, int(raw)))
    except (TypeError, ValueError):
        return 4096


def _bounded_redacted_text(value, byte_limit: int) -> str:
    safe = redact_callback_text(value or "")
    encoded = safe.encode("utf-8")
    if len(encoded) <= byte_limit:
        return safe
    return encoded[:byte_limit].decode("utf-8", errors="ignore")


def assemble_callback_log(
    db: Session,
    principal: GRCReadPrincipal,
    group_id: str,
) -> dict:
    """Serialize one bounded, credential-free callback delivery history."""
    delivery = (
        db.query(GRCCallbackDelivery)
        .filter(GRCCallbackDelivery.group_id == group_id)
        .first()
    )
    scans = db.query(ScanTask).filter(ScanTask.group_id == group_id).all()
    vuln_tests = db.query(VulnTest).filter(VulnTest.group_id == group_id).all()
    lanes = [*scans, *vuln_tests]
    if delivery is None or not lanes:
        raise _grc_error(404, GRC_GROUP_NOT_FOUND)
    project_ids = {lane.project_id for lane in lanes}
    if (
        None in project_ids
        or len(project_ids) != 1
        or delivery.project_id not in project_ids
    ):
        raise _grc_error(409, GRC_GROUP_PROJECT_MISMATCH)
    project_id = next(iter(project_ids))
    _require_grc_project_read_stable(
        db,
        principal,
        project_id,
        module_key="scans",
    )

    attempts = (
        db.query(GRCCallbackAttempt)
        .filter(GRCCallbackAttempt.delivery_id == delivery.id)
        .order_by(
            GRCCallbackAttempt.attempt_no.asc(),
            GRCCallbackAttempt.id.asc(),
        )
        .limit(_callback_attempt_limit())
        .all()
    )
    response_limit = _callback_response_body_limit()
    return {
        "group_id": delivery.group_id,
        "status": delivery.status,
        "payload_hash": delivery.payload_hash,
        "created_at": _iso(delivery.created_at),
        "completed_at": _iso(delivery.completed_at),
        "next_retry_at": _iso(delivery.next_attempt_at),
        "attempts": [
            {
                "attempt_no": row.attempt_no,
                "requested_at": _iso(row.requested_at),
                "duration_ms": row.duration_ms,
                "response_status": row.response_status,
                "response_body": _bounded_redacted_text(
                    row.response_body,
                    response_limit,
                ),
                "error": _bounded_redacted_text(row.error_message, 2000),
                "success": bool(row.success),
            }
            for row in attempts
        ],
    }


def _require_project_editor(
    db: Session,
    user: User,
    project_id: int,
    write: bool = False,
) -> Project:
    if write:
        require_module_write_access(db, user, "projects")
    project = (
        db.query(Project)
        .filter(Project.id == project_id, Project.is_active.is_(True))
        .first()
    )
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    if not has_module_access(db, user, "projects"):
        raise HTTPException(
            status_code=403,
            detail="No access to Projects module",
        )
    if user.role == "admin" or has_module_admin(db, user, "projects"):
        return project
    membership = (
        db.query(ProjectMember)
        .filter(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == user.id,
        )
        .first()
    )
    if membership is None:
        raise HTTPException(
            status_code=403,
            detail="No access to this project",
        )
    if membership.role not in {"owner", "editor"}:
        raise HTTPException(
            status_code=403,
            detail="Requires at least 'editor' role on this project",
        )
    return project


@router.get("/projects/{project_id}/grc-integration")
def get_grc_integration(
    project_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_project_editor(db, user, project_id)
    return serialize_project_grc_integration(
        load_project_grc_config(db, project_id)
    )


@router.put("/projects/{project_id}/grc-integration")
def put_grc_integration(
    project_id: int,
    body: ProjectGRCIntegrationUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_project_editor(db, user, project_id, write=True)
    row, changed_fields = upsert_project_grc_integration(
        db,
        project_id,
        user.id,
        body,
    )
    db.commit()
    db.refresh(row)
    audit_logger.log(
        action="grc.integration.update",
        user=user,
        resource_type="project",
        resource_id=str(project_id),
        details={
            "fields": changed_fields,
            "secret_configured": bool(row.secret_ciphertext),
        },
        request=request,
    )
    return serialize_project_grc_integration(row)


@router.delete(
    "/projects/{project_id}/grc-integration",
    status_code=204,
)
def delete_grc_integration(
    project_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_project_editor(db, user, project_id, write=True)
    row = load_project_grc_config(db, project_id)
    fields = []
    if row is not None:
        fields = [
            "enabled",
            "url",
            "app_id",
            "allow_private_network",
            "secret",
        ]
        db.delete(row)
        db.commit()
    audit_logger.log(
        action="grc.integration.delete",
        user=user,
        resource_type="project",
        resource_id=str(project_id),
        details={"fields": fields, "secret_configured": False},
        request=request,
    )
    return Response(status_code=204)


@router.get("/scan/{group_id}/callback-log")
def get_callback_log(
    group_id: str,
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    return assemble_callback_log(db, principal, group_id)


@router.get("/scans/{scan_id}/findings/{finding_id}/code")
def get_finding_code(
    scan_id: int,
    finding_id: int,
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    scan = require_grc_scan_read(db, principal, scan_id)
    finding = require_scan_finding(db, scan.id, finding_id)
    return _bounded_scan_evidence(assemble_code_evidence(scan, finding))


def _bounded_scan_evidence(payload: dict) -> dict:
    """Apply the established scan-read text redaction to code evidence."""
    from backend.api.scans import _redact_scan_secret_payload

    return _redact_scan_secret_payload(payload)


@router.get("/scans/{scan_id}/sbom/components")
def get_scan_sbom_components(
    scan_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    name: str | None = Query(None),
    type: str | None = Query(None),
    license: str | None = Query(None),
    is_direct: bool | None = Query(None),
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    scan = require_grc_scan_read(db, principal, scan_id)
    sbom = _require_scan_sbom(db, scan)
    license_budgets = get_license_budgets()
    items, total = get_sbom_components(
        db,
        sbom.id,
        page=page,
        page_size=page_size,
        name_filter=name,
        type_filter=type,
        license_filter=license,
        is_direct_filter=is_direct,
    )
    install_records = get_package_install_evidence(sbom)
    declarations = get_npm_declarations(sbom)
    workspace_evidence = get_workspace_source_evidence(sbom)
    components = []
    for component in items:
        item = _component_dto(component, license_budgets=license_budgets)
        if component.purl in install_records:
            item["install_evidence"] = install_records[component.purl]
        if component.name in declarations and component.resolved_by == "npm_manifest":
            item["npm_declaration"] = declarations[component.name]
        if component.purl in workspace_evidence:
            item["source_evidence"] = workspace_evidence[component.purl]
        components.append(item)
    return {
        "scan_id": scan.id,
        "project_id": scan.project_id,
        "total": total,
        "npm_declaration_count": len(declarations),
        "page": page,
        "page_size": page_size,
        "items": components,
    }


@router.get("/scans/{scan_id}/sca/vulnerabilities")
def get_scan_sca_vulnerabilities(
    scan_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    severity: str | None = Query(None),
    package_name: str | None = Query(None),
    fix_state: str | None = Query(None),
    search: str | None = Query(None),
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    scan = require_grc_scan_read(db, principal, scan_id)
    sbom = _require_scan_sbom(db, scan)
    items, total = get_sca_vulnerabilities(
        db,
        sbom.id,
        page=page,
        page_size=page_size,
        severity=severity,
        package_name=package_name,
        fix_state=fix_state,
        search=search,
    )
    return {
        "scan_id": scan.id,
        "project_id": scan.project_id,
        "total": total,
        "npm_declaration_count": len(get_npm_declarations(sbom)),
        "page": page,
        "page_size": page_size,
        "items": items,
    }


@router.get("/projects/{project_id}/licenses")
def get_project_licenses(
    project_id: int,
    branch: str | None = Query(None),
    scan_id: int | None = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    _require_grc_project_read_stable(
        db,
        principal,
        project_id,
        module_key=None,
    )
    return list_project_licenses(
        db,
        project_id,
        branch,
        scan_id,
        page,
        page_size,
    )


@router.get(
    "/projects/{project_id}/licenses/",
    include_in_schema=False,
)
def redirect_project_licenses_trailing_slash(
    project_id: int,
    request: Request,
):
    return RedirectResponse(
        url=str(request.url.replace(path=request.url.path.rstrip("/"))),
        status_code=307,
    )


@router.get("/projects/{project_id}/licenses/{license_id:path}")
def get_project_license(
    project_id: int,
    license_id: str,
    branch: str | None = Query(None),
    scan_id: int | None = Query(None),
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    _require_grc_project_read_stable(
        db,
        principal,
        project_id,
        module_key=None,
    )
    return get_project_license_detail(
        db,
        project_id,
        license_id,
        branch,
        scan_id,
    )


@router.get("/projects/{project_id}/sbom/components/{component_id}/paths")
def get_component_paths(
    project_id: int,
    component_id: int,
    db: Session = Depends(get_db),
    principal: GRCReadPrincipal = Depends(get_grc_read_principal),
):
    _require_grc_project_read_stable(
        db,
        principal,
        project_id,
        module_key=None,
    )
    return assemble_component_paths(db, project_id, component_id)
