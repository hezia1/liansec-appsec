"""Read-only MCP tools for security administrator analytics."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from contextlib import contextmanager
import json
import logging
import re
from typing import Any

from sqlalchemy import case, func, or_
from sqlalchemy.orm import Query, Session

from backend.core.database import SessionLocal
from backend.core.module_permissions import get_user_project_ids_for_module
from backend.core.redact import redact_json_leaves, redact_text
from backend.core.version_utils import _version_in_range
from backend.db.models import (
    Project,
    ProjectGroup,
    ProjectGroupMapping,
    ProjectSBOM,
    ProjectVulnerability,
    SBOMComponent,
    SCAVulnerability,
    ScanFinding,
    ScanTask,
    User,
)
from backend.mcp.auth import get_mcp_user_id
from backend.mcp.security_admin_filters import (
    normalize_bool_filter,
    normalize_severities,
    normalize_statuses,
    parse_time_range,
)
from backend.mcp.server import mcp
from backend.services.mcd_license_policy import classify_mcd_license_entries
from backend.services.sca_license_semantics import (
    bounded_license_projection,
    classify_generic_license_entries,
    get_license_budgets,
    is_license_projection_overflow,
)

logger = logging.getLogger(__name__)

MAX_ANALYTICS_ROWS = 5000
MAX_SCAN_HEALTH_ROWS = 2000
MAX_DETAIL_BYTES = 8192
MAX_DETAIL_DEPTH = 4
MAX_DETAIL_ITEMS = 40
MAX_DETAIL_STRING = 1000
MAX_SCA_EXPOSURE_SCAN_ROWS = 5000
MAX_FIX_VERSIONS = 20
MAX_FIX_VERSION_STRING = 200


@contextmanager
def _db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _error_response(message: str, code: str = "error") -> dict:
    return {"error": True, "code": code, "message": message}


def _safe_limit(limit: int | None, default: int = 50, maximum: int = 200) -> int:
    if limit is None:
        return default
    try:
        parsed = int(limit)
    except (TypeError, ValueError):
        return default
    return max(1, min(parsed, maximum))


def _accessible_project_ids(db: Session) -> list[int]:
    user_id = get_mcp_user_id()
    if not user_id:
        return []

    user = db.query(User).filter_by(id=int(user_id), is_active=True).first()
    if not user:
        return []

    return list(get_user_project_ids_for_module(db, user, "scans"))


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        values = value
    else:
        values = [value]
    return [str(item).strip() for item in values if str(item).strip()]


def _normalize_severity_filter(value: Any) -> tuple[list[str], list[str]]:
    normalized_values: list[str] = []
    invalid_values: list[str] = []
    for raw_value in _string_list(value):
        normalized_input = (
            "info" if raw_value.lower() == "informational" else raw_value
        )
        normalized = normalize_severities([normalized_input])
        if normalized:
            normalized_values.extend(normalized)
        else:
            invalid_values.append(raw_value)
    return normalized_values, invalid_values


def _normalize_status_filter(value: Any) -> tuple[list[str], list[str]]:
    normalized_values: list[str] = []
    invalid_values: list[str] = []
    for raw_value in _string_list(value):
        normalized = normalize_statuses([raw_value])
        if normalized:
            normalized_values.extend(normalized)
        else:
            invalid_values.append(raw_value)
    return normalized_values, invalid_values


def _filter_metadata(
    filters: dict[str, Any],
    key: str,
    invalid_values: list[str],
) -> dict[str, Any] | None:
    if key in filters and invalid_values:
        return {"field": key, "values": invalid_values}
    return None


def _parse_int_filter(
    filters: dict[str, Any],
    key: str,
) -> tuple[list[int] | None, list[str]]:
    if key not in filters:
        return None, []

    ids: list[int] = []
    invalid_values: list[str] = []
    for item in _string_list(filters.get(key)):
        try:
            ids.append(int(item))
        except ValueError:
            invalid_values.append(item)
    return ids, invalid_values


def _parse_bool_filter(
    filters: dict[str, Any],
    key: str,
) -> tuple[bool | None, list[str]]:
    if key not in filters:
        return None, []

    normalized = normalize_bool_filter(filters.get(key))
    raw_values = _string_list(filters.get(key))
    if normalized is None and raw_values:
        return None, raw_values
    return normalized, []


def _parse_time_range_filter(
    filters: dict[str, Any],
    key: str = "time_range",
) -> tuple[Any, Any, list[str]]:
    if key not in filters:
        return None, None, []

    raw_value = filters.get(key)
    if raw_value in (None, {}):
        return None, None, []
    if not isinstance(raw_value, Mapping):
        return None, None, _string_list(raw_value) or [str(raw_value)]

    since, until = parse_time_range(raw_value)
    invalid_values: list[str] = []

    preset = str(raw_value.get("preset") or "").strip().lower()
    valid_presets = {
        "today",
        "yesterday",
        "last_7_days",
        "last_30_days",
        "last_90_days",
        "custom",
        "",
    }
    has_bounds = bool(raw_value.get("since") or raw_value.get("until"))
    if preset not in valid_presets and not has_bounds:
        invalid_values.append(preset)

    if raw_value.get("since") and since is None:
        invalid_values.append("since")
    if raw_value.get("until") and until is None:
        invalid_values.append("until")
    if invalid_values:
        return None, None, invalid_values

    return since, until, invalid_values


def _matched_projects(
    db: Session,
    *,
    project_query: str | None = None,
    group_query: str | None = None,
    project_ids: list[int] | None = None,
    group_ids: list[int] | None = None,
) -> list[Project]:
    accessible_ids = _accessible_project_ids(db)
    if not accessible_ids:
        return []

    query = db.query(Project).filter(
        Project.id.in_(accessible_ids),
        Project.is_active.is_(True),
    )

    if project_ids is not None:
        if not project_ids:
            return []
        requested_ids = sorted(set(project_ids).intersection(accessible_ids))
        if not requested_ids:
            return []
        query = query.filter(Project.id.in_(requested_ids))

    project_query = (project_query or "").strip()
    if project_query:
        query = query.filter(Project.name.ilike(f"%{project_query}%"))

    group_query = (group_query or "").strip()
    if group_query or group_ids:
        query = (
            query.join(
                ProjectGroupMapping,
                ProjectGroupMapping.project_id == Project.id,
            )
            .join(ProjectGroup, ProjectGroup.id == ProjectGroupMapping.group_id)
        )
        if group_query:
            query = query.filter(ProjectGroup.name.ilike(f"%{group_query}%"))
        if group_ids is not None:
            if not group_ids:
                return []
            query = query.filter(ProjectGroup.id.in_(group_ids))

    return query.distinct().order_by(Project.name.asc()).all()


def _project_groups(db: Session, project_id: int) -> list[str]:
    rows = (
        db.query(ProjectGroup.name)
        .join(ProjectGroupMapping, ProjectGroupMapping.group_id == ProjectGroup.id)
        .filter(ProjectGroupMapping.project_id == project_id)
        .order_by(ProjectGroup.name.asc())
        .all()
    )
    return [row[0] for row in rows]


def _project_groups_map(db: Session, project_ids: list[int]) -> dict[int, list[str]]:
    if not project_ids:
        return {}

    grouped: dict[int, list[str]] = defaultdict(list)
    rows = (
        db.query(ProjectGroupMapping.project_id, ProjectGroup.name)
        .join(ProjectGroup, ProjectGroup.id == ProjectGroupMapping.group_id)
        .filter(ProjectGroupMapping.project_id.in_(project_ids))
        .order_by(ProjectGroup.name.asc())
        .all()
    )
    for project_id, group_name in rows:
        grouped[project_id].append(group_name)
    return dict(grouped)


def _latest_scan_ids(
    db: Session,
    project_ids: list[int],
    *,
    scan_type: str | None,
    branch: str | None,
) -> dict[int, int]:
    result: dict[int, int] = {}
    for project_id in project_ids:
        query = db.query(ScanTask).filter(
            ScanTask.project_id == project_id,
            ScanTask.status == "completed",
        )
        if scan_type:
            query = query.filter(ScanTask.scan_type == scan_type)
        if branch:
            query = query.filter(ScanTask.branch == branch)

        scan = (
            query.order_by(
                ScanTask.completed_at.desc(),
                ScanTask.created_at.desc(),
                ScanTask.id.desc(),
            )
            .first()
        )
        if scan:
            result[project_id] = scan.id
    return result


def _scan_summary(scan: ScanTask) -> dict[str, Any]:
    if not scan.summary:
        return {}

    try:
        raw_summary = json.loads(scan.summary)
    except (TypeError, json.JSONDecodeError):
        return {}

    if not isinstance(raw_summary, dict):
        return {}

    return {
        key: raw_summary.get(key, 0)
        for key in ["critical", "high", "medium", "low", "info", "total"]
    }


def _scan_row(scan: ScanTask, project: Project) -> dict[str, Any]:
    return {
        "scan_id": scan.id,
        "project_id": project.id,
        "project_name": project.name,
        "scan_type": scan.scan_type,
        "scan_mode": scan.scan_mode,
        "branch": scan.branch,
        "status": scan.status,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
        "completed_at": (
            scan.completed_at.isoformat() if scan.completed_at else None
        ),
        "duration_ms": scan.duration_ms,
        "severity_summary": _scan_summary(scan),
        "diagnostic_health": {
            "ai_scan_succeeded": scan.ai_scan_succeeded,
            "grype_scan_succeeded": scan.grype_scan_succeeded,
            "has_error": bool(scan.error_message),
            "error_message": scan.error_message,
        },
    }


def _latest_sbom_ids(
    db: Session,
    project_ids: list[int],
    *,
    branch: str | None,
) -> dict[int, int]:
    result: dict[int, int] = {}
    for project_id in project_ids:
        query = db.query(ProjectSBOM).filter(ProjectSBOM.project_id == project_id)
        if branch:
            query = query.filter(ProjectSBOM.branch == branch)

        sbom = (
            query.order_by(
                ProjectSBOM.generated_at.desc(),
                ProjectSBOM.created_at.desc(),
                ProjectSBOM.id.desc(),
            )
            .first()
        )
        if sbom:
            result[project_id] = sbom.id
    return result


def _parse_fix_versions(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        parsed = [raw]
    if isinstance(parsed, list):
        values = parsed
    elif parsed is None:
        return []
    else:
        values = [parsed]

    fix_versions: list[str] = []
    for item in values[:MAX_FIX_VERSIONS]:
        if item is None:
            continue
        value = redact_text(str(item))
        if len(value) > MAX_FIX_VERSION_STRING:
            value = f"{value[:MAX_FIX_VERSION_STRING]}...[truncated]"
        fix_versions.append(value)
    if len(values) > MAX_FIX_VERSIONS:
        fix_versions.append("...[truncated]")
    return fix_versions


def _parse_version_range(
    version_range: str | None,
) -> tuple[str | None, bool, str | None, bool]:
    """Parse simple comma-separated ranges like '>=2.0,<2.17.1'."""
    if not version_range:
        return None, True, None, True

    min_version: str | None = None
    max_version: str | None = None
    min_inclusive = True
    max_inclusive = True
    for part in [item.strip() for item in version_range.split(",") if item.strip()]:
        if part.startswith(">="):
            min_version = part[2:].strip()
            min_inclusive = True
        elif part.startswith(">"):
            min_version = part[1:].strip()
            min_inclusive = False
        elif part.startswith("<="):
            max_version = part[2:].strip()
            max_inclusive = True
        elif part.startswith("<"):
            max_version = part[1:].strip()
            max_inclusive = False
        elif re.match(r"^[0-9A-Za-z_.+-]+$", part):
            min_version = part
            max_version = part
            min_inclusive = True
            max_inclusive = True
    return min_version, min_inclusive, max_version, max_inclusive


def _component_version_in_range(
    version: str | None,
    version_range: str | None,
) -> bool:
    if not version_range:
        return True
    if not version:
        return False

    min_version, min_inclusive, max_version, max_inclusive = (
        _parse_version_range(version_range)
    )
    if not _version_in_range(version, min_version, max_version):
        return False

    try:
        from packaging.version import Version

        parsed = Version(version)
        if min_version and not min_inclusive and parsed == Version(min_version):
            return False
        if max_version and not max_inclusive and parsed == Version(max_version):
            return False
    except Exception:
        if min_version and not min_inclusive and version == min_version:
            return False
        if max_version and not max_inclusive and version == max_version:
            return False
    return True


def _license_risk_summary(
    license_name: str | None,
    generic_risk: str,
    *,
    projection_overflow: bool,
) -> dict[str, str]:
    if projection_overflow:
        return {
            "level": "unknown",
            "reason": "license_projection_overflow",
        }
    value = (license_name or "").lower()
    if not value:
        return {"level": "unknown", "reason": "missing_license"}
    if generic_risk == "unknown":
        return {"level": "unknown", "reason": "unclassified_license"}
    if generic_risk in {"medium_risk", "high_risk"} and any(
        token in value for token in ["gpl", "agpl", "lgpl"]
    ):
        return {"level": "review", "reason": "copyleft_license"}
    if generic_risk in {"medium_risk", "high_risk"} and any(
        token in value for token in ["mpl", "epl", "cddl"]
    ):
        return {"level": "review", "reason": "weak_copyleft_license"}
    if generic_risk == "low_risk":
        return {"level": "low", "reason": "permissive_license"}
    return {"level": "review", "reason": "restricted_license"}


def _escape_like(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )


def _json_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str) or not value.strip():
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _isoformat(value: Any) -> str | None:
    return value.isoformat() if value else None


def _truncate_detail_string(value: str) -> str:
    if len(value) <= MAX_DETAIL_STRING:
        return value
    return f"{value[:MAX_DETAIL_STRING]}...[truncated]"


def _sanitize_detail_value(value: Any, *, depth: int = 0) -> Any:
    if depth >= MAX_DETAIL_DEPTH:
        return _truncate_detail_string(redact_text(str(value)))
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _truncate_detail_string(redact_text(value))
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_DETAIL_ITEMS:
                sanitized["truncated"] = True
                break
            sanitized[_truncate_detail_string(redact_text(str(key)))] = (
                _sanitize_detail_value(item, depth=depth + 1)
            )
        return sanitized
    if isinstance(value, (list, tuple)):
        items = [
            _sanitize_detail_value(item, depth=depth + 1)
            for item in value[:MAX_DETAIL_ITEMS]
        ]
        if len(value) > MAX_DETAIL_ITEMS:
            items.append({"truncated": True})
        return items
    return _truncate_detail_string(redact_text(str(value)))


def _sanitize_detail_payload(payload: dict[str, Any]) -> dict[str, Any]:
    redacted = redact_json_leaves(payload)
    sanitized = _sanitize_detail_value(redacted)
    if not isinstance(sanitized, dict):
        return {}
    size = len(json.dumps(sanitized, default=str, sort_keys=True))
    if size <= MAX_DETAIL_BYTES:
        return sanitized
    return {
        "truncated": True,
        "size_bytes": size,
        "title": sanitized.get("title"),
        "severity": sanitized.get("severity"),
        "status": sanitized.get("status"),
        "source": sanitized.get("source"),
        "project_id": sanitized.get("project_id"),
        "id": sanitized.get("id"),
    }


@mcp.tool()
def search_projects(
    project_query: str | None = None,
    group_query: str | None = None,
    language: str | None = None,
    limit: int = 50,
) -> dict:
    """Search projects visible to the current user by fuzzy project/group names."""
    try:
        with _db_session() as db:
            requested_limit = _safe_limit(limit)
            projects = _matched_projects(
                db,
                project_query=project_query,
                group_query=group_query,
            )
            if language:
                language_filter = language.strip().lower()
                projects = [
                    project
                    for project in projects
                    if (project.language or "").lower() == language_filter
                ]

            items = []
            for project in projects[:requested_limit]:
                latest = _latest_scan_ids(
                    db,
                    [project.id],
                    scan_type=None,
                    branch=None,
                )
                items.append({
                    "project_id": project.id,
                    "project_name": project.name,
                    "groups": _project_groups(db, project.id),
                    "language": project.language,
                    "latest_scan_id": latest.get(project.id),
                })

            return {
                "items": items,
                "total": len(projects),
                "truncated": len(projects) > requested_limit,
            }
    except Exception as exc:
        logger.exception("mcp.search_projects error")
        return _error_response(str(exc))


@mcp.tool()
def get_latest_scan(
    project_query: str | None = None,
    group_query: str | None = None,
    scan_type: str | None = None,
    branch: str | None = None,
    status: str | None = "completed",
    limit: int = 50,
) -> dict:
    """Return latest scans for matched visible projects."""
    try:
        with _db_session() as db:
            requested_limit = _safe_limit(limit)
            projects = _matched_projects(
                db,
                project_query=project_query,
                group_query=group_query,
            )
            items = []
            for project in projects:
                query = db.query(ScanTask).filter(ScanTask.project_id == project.id)
                if status:
                    query = query.filter(ScanTask.status == status)
                if scan_type:
                    query = query.filter(ScanTask.scan_type == scan_type)
                if branch:
                    query = query.filter(ScanTask.branch == branch)

                scan = (
                    query.order_by(
                        ScanTask.completed_at.desc(),
                        ScanTask.created_at.desc(),
                        ScanTask.id.desc(),
                    )
                    .first()
                )
                if scan:
                    items.append(_scan_row(scan, project))
                if len(items) >= requested_limit:
                    break

            return {
                "items": items,
                "total": len(items),
                "truncated": len(items) == requested_limit and len(projects) > len(items),
            }
    except Exception as exc:
        logger.exception("mcp.get_latest_scan error")
        return _error_response(str(exc))


@mcp.tool()
def sca_exposure_search(
    component_query: str | None = None,
    version_range: str | None = None,
    cve: str | None = None,
    license_query: str | None = None,
    direct_only: bool = False,
    project_ids: list[int] | None = None,
    group_query: str | None = None,
    group_ids: list[int] | None = None,
    latest_only: bool = True,
    branch: str | None = None,
    limit: int = 100,
) -> dict:
    """Search dependency, CVE, and license exposure across accessible SBOMs."""
    try:
        with _db_session() as db:
            license_budgets = get_license_budgets()
            requested_limit = _safe_limit(limit, default=100, maximum=500)
            projects = _matched_projects(
                db,
                project_ids=project_ids,
                group_query=group_query,
                group_ids=group_ids,
            )
            matched_project_ids = [project.id for project in projects]
            if not matched_project_ids:
                return {"items": [], "total": 0, "truncated": False}

            allowed_sbom_ids: list[int] = []
            if latest_only:
                sbom_ids_by_project = _latest_sbom_ids(
                    db,
                    matched_project_ids,
                    branch=branch,
                )
                allowed_sbom_ids = list(sbom_ids_by_project.values())

            query = (
                db.query(Project, ProjectSBOM, SBOMComponent, SCAVulnerability)
                .join(ProjectSBOM, ProjectSBOM.project_id == Project.id)
                .join(SBOMComponent, SBOMComponent.sbom_id == ProjectSBOM.id)
                .outerjoin(
                    SCAVulnerability,
                    SCAVulnerability.sbom_component_id == SBOMComponent.id,
                )
                .filter(Project.id.in_(matched_project_ids))
            )
            if latest_only:
                if not allowed_sbom_ids:
                    query = query.filter(False)
                else:
                    query = query.filter(ProjectSBOM.id.in_(allowed_sbom_ids))
            if branch:
                query = query.filter(ProjectSBOM.branch == branch)
            component_text = (component_query or "").strip()
            if component_text:
                escaped_component_query = _escape_like(component_text)
                component_pattern = f"%{escaped_component_query}%"
                query = query.filter(
                    or_(
                        SBOMComponent.name.ilike(component_pattern, escape="\\"),
                        SBOMComponent.purl.ilike(component_pattern, escape="\\"),
                    )
                )
            if cve:
                query = query.filter(SCAVulnerability.cve_id == cve.strip())
            license_text = (license_query or "").strip()
            if license_text:
                escaped_license_query = _escape_like(license_text)
                query = query.filter(
                    SBOMComponent.license.ilike(
                        f"%{escaped_license_query}%",
                        escape="\\",
                    ),
                )
            if direct_only:
                query = query.filter(SBOMComponent.is_direct.is_(True))

            ordered_query = query.order_by(
                Project.name.asc(),
                ProjectSBOM.branch.asc(),
                SBOMComponent.name.asc(),
                SBOMComponent.version.asc(),
                SCAVulnerability.severity.desc(),
            )

            page_size = min(max(requested_limit * 5, 100), 1000)
            offset = 0
            scanned_rows = 0
            items = []
            while (
                len(items) <= requested_limit
                and scanned_rows < MAX_SCA_EXPOSURE_SCAN_ROWS
            ):
                remaining_budget = MAX_SCA_EXPOSURE_SCAN_ROWS - scanned_rows
                current_page_size = min(page_size, remaining_budget)
                rows = ordered_query.limit(current_page_size).offset(offset).all()
                if not rows:
                    break
                scanned_rows += len(rows)

                for project, sbom, component, vuln in rows:
                    if not _component_version_in_range(component.version, version_range):
                        continue
                    license_projection = bounded_license_projection(
                        component.licenses_json,
                        component.license,
                        budgets=license_budgets,
                    )
                    generic_license_risk = classify_generic_license_entries(
                        license_projection.entries,
                        license_projection.display,
                        None,
                        budgets=license_budgets,
                    )
                    mcd_license = classify_mcd_license_entries(
                        license_projection.entries,
                        license_projection.display,
                        budgets=license_budgets,
                    )
                    items.append({
                        "project_id": project.id,
                        "project_name": project.name,
                        "sbom_id": sbom.id,
                        "branch": sbom.branch,
                        "component_id": component.id,
                        "component_name": component.name,
                        "component_version": component.version,
                        "purl": component.purl,
                        "license": license_projection.display,
                        "license_risk": _license_risk_summary(
                            license_projection.display,
                            generic_license_risk,
                            projection_overflow=is_license_projection_overflow(
                                license_projection.entries,
                            ),
                        ),
                        "mcd_license_category": mcd_license.category,
                        "mcd_license_reason": mcd_license.reason,
                        "mcd_license_recommendation": (
                            mcd_license.recommendation
                        ),
                        "is_direct": component.is_direct,
                        "dependency_relation": (
                            "direct" if component.is_direct else "transitive"
                        ),
                        "is_internal": component.is_internal,
                        "cve_id": vuln.cve_id if vuln else None,
                        "severity": vuln.severity if vuln else None,
                        "fix_state": vuln.fix_state if vuln else None,
                        "fix_versions": _parse_fix_versions(
                            vuln.fix_versions if vuln else None,
                        ),
                    })
                    if len(items) > requested_limit:
                        break

                if len(rows) < current_page_size:
                    break
                offset += len(rows)

            returned_items = items[:requested_limit]
            budget_exhausted = scanned_rows >= MAX_SCA_EXPOSURE_SCAN_ROWS
            return {
                "items": returned_items,
                "total": len(returned_items),
                "truncated": len(items) > requested_limit or budget_exhausted,
                "scanned_rows": scanned_rows,
                "scan_budget": MAX_SCA_EXPOSURE_SCAN_ROWS,
            }
    except Exception as exc:
        logger.exception("mcp.sca_exposure_search error")
        return _error_response(str(exc))


def _filtered_findings_query(
    db: Session,
    filters: dict[str, Any] | None,
) -> tuple[Query, list[Project], list[dict[str, Any]]]:
    filters = filters or {}
    invalid_filters: list[dict[str, Any]] = []
    requested_project_ids, invalid_project_ids = _parse_int_filter(
        filters,
        "project_ids",
    )
    requested_group_ids, invalid_group_ids = _parse_int_filter(
        filters,
        "group_ids",
    )
    invalid = _filter_metadata(filters, "project_ids", invalid_project_ids)
    if invalid:
        invalid_filters.append(invalid)
    invalid = _filter_metadata(filters, "group_ids", invalid_group_ids)
    if invalid:
        invalid_filters.append(invalid)

    projects = _matched_projects(
        db,
        project_query=filters.get("project_query"),
        group_query=filters.get("group_query"),
        project_ids=requested_project_ids,
        group_ids=requested_group_ids,
    )
    project_ids = [project.id for project in projects]

    query = (
        db.query(ScanFinding, ScanTask, Project)
        .join(ScanTask, ScanTask.id == ScanFinding.scan_task_id)
        .join(Project, Project.id == ScanTask.project_id)
    )
    if not project_ids:
        return query.filter(False), [], invalid_filters

    query = query.filter(ScanTask.project_id.in_(project_ids))

    severities, invalid_severities = _normalize_severity_filter(
        filters.get("severity"),
    )
    invalid = _filter_metadata(filters, "severity", invalid_severities)
    if invalid:
        invalid_filters.append(invalid)
    if severities:
        query = query.filter(func.lower(ScanFinding.severity).in_(severities))

    adjusted, invalid_adjusted = _normalize_severity_filter(
        filters.get("adjusted_severity"),
    )
    invalid = _filter_metadata(
        filters,
        "adjusted_severity",
        invalid_adjusted,
    )
    if invalid:
        invalid_filters.append(invalid)
    if adjusted:
        query = query.outerjoin(
            ProjectVulnerability,
            ProjectVulnerability.latest_finding_id == ScanFinding.id,
        )
        query = query.filter(
            func.lower(ProjectVulnerability.adjusted_severity).in_(adjusted),
        )

    statuses, invalid_statuses = _normalize_status_filter(filters.get("status"))
    invalid = _filter_metadata(filters, "status", invalid_statuses)
    if invalid:
        invalid_filters.append(invalid)
    if statuses:
        query = query.filter(func.lower(ScanFinding.status).in_(statuses))

    is_fp, invalid_is_fp = _parse_bool_filter(filters, "is_fp")
    invalid = _filter_metadata(filters, "is_fp", invalid_is_fp)
    if invalid:
        invalid_filters.append(invalid)

    seen_since, seen_until, invalid_time_range = _parse_time_range_filter(
        filters,
    )
    invalid = _filter_metadata(filters, "time_range", invalid_time_range)
    if invalid:
        invalid_filters.append(invalid)

    invalid_only_project_ids = (
        "project_ids" in filters
        and not requested_project_ids
        and bool(invalid_project_ids)
    )
    invalid_only_group_ids = (
        "group_ids" in filters
        and not requested_group_ids
        and bool(invalid_group_ids)
    )
    invalid_only_severity = (
        "severity" in filters
        and not severities
        and bool(invalid_severities)
    )
    invalid_only_adjusted = (
        "adjusted_severity" in filters
        and not adjusted
        and bool(invalid_adjusted)
    )
    invalid_only_status = (
        "status" in filters
        and not statuses
        and bool(invalid_statuses)
    )
    invalid_only_is_fp = (
        "is_fp" in filters
        and is_fp is None
        and bool(invalid_is_fp)
    )
    invalid_only_time_range = (
        "time_range" in filters
        and seen_since is None
        and seen_until is None
        and bool(invalid_time_range)
    )
    if (
        invalid_only_project_ids
        or invalid_only_group_ids
        or invalid_only_severity
        or invalid_only_adjusted
        or invalid_only_status
        or invalid_only_is_fp
        or invalid_only_time_range
    ):
        return query.filter(False), projects, invalid_filters

    if is_fp is not None:
        query = query.filter(ScanFinding.is_fp.is_(is_fp))

    sources = _string_list(filters.get("source"))
    if sources:
        query = query.filter(ScanFinding.source.in_(sources))

    cwes = _string_list(filters.get("cwe"))
    if cwes:
        query = query.filter(ScanFinding.cwe_id.in_(cwes))

    cves = _string_list(filters.get("cve"))
    if cves:
        query = query.filter(ScanFinding.cve_id.in_(cves))

    package_query = str(filters.get("package_query") or "").strip()
    if package_query:
        query = query.filter(ScanFinding.package_name.ilike(f"%{package_query}%"))

    if seen_since:
        query = query.filter(ScanFinding.created_at >= seen_since)
    if seen_until:
        query = query.filter(ScanFinding.created_at <= seen_until)

    scan_type = str(filters.get("scan_type") or "").strip() or None
    branch = str(filters.get("branch") or "").strip() or None
    if filters.get("latest_only"):
        latest = _latest_scan_ids(
            db,
            project_ids,
            scan_type=scan_type,
            branch=branch,
        )
        scan_ids = list(latest.values())
        query = (
            query.filter(ScanFinding.scan_task_id.in_(scan_ids))
            if scan_ids
            else query.filter(False)
        )
    else:
        if scan_type:
            query = query.filter(ScanTask.scan_type == scan_type)
        if branch:
            query = query.filter(ScanTask.branch == branch)

    return query, projects, invalid_filters


@mcp.tool()
def aggregate_findings(
    filters: dict[str, Any] | None = None,
    group_by: list[str] | None = None,
) -> dict:
    """Aggregate findings by group/project/severity for administrator summaries."""
    try:
        with _db_session() as db:
            query, _projects, invalid_filters = _filtered_findings_query(
                db,
                filters,
            )
            rows = query.limit(MAX_ANALYTICS_ROWS + 1).all()
            truncated = len(rows) > MAX_ANALYTICS_ROWS
            rows = rows[:MAX_ANALYTICS_ROWS]
            group_by = group_by or ["group", "project"]
            grouped: dict[str, dict[str, Any]] = {}
            groups_by_project = (
                _project_groups_map(
                    db,
                    sorted({project.id for _finding, _scan, project in rows}),
                )
                if "group" in group_by
                else {}
            )

            for finding, _scan, project in rows:
                group_names = (
                    groups_by_project.get(project.id, [])
                    if "group" in group_by
                    else ["all"]
                )
                if not group_names:
                    group_names = ["Ungrouped"]

                for group_name in group_names:
                    key_project_id = project.id if "project" in group_by else "all"
                    key = f"{group_name}:{key_project_id}"
                    group = grouped.setdefault(
                        key,
                        {
                            "group_name": (
                                group_name if "group" in group_by else None
                            ),
                            "project_id": (
                                project.id if "project" in group_by else None
                            ),
                            "project_name": (
                                project.name if "project" in group_by else None
                            ),
                            "total": 0,
                            "severity_counts": defaultdict(int),
                            "projects": {},
                        },
                    )
                    group["total"] += 1
                    severity = (finding.severity or "unknown").lower()
                    group["severity_counts"][severity] += 1

                    if "project" in group_by:
                        project_row = group["projects"].setdefault(
                            project.id,
                            {
                                "project_id": project.id,
                                "project_name": project.name,
                                "total": 0,
                                "severity_counts": defaultdict(int),
                            },
                        )
                        project_row["total"] += 1
                        project_row["severity_counts"][severity] += 1

            result_groups = []
            for group in grouped.values():
                projects = []
                for project_row in group["projects"].values():
                    project_row["severity_counts"] = dict(
                        project_row["severity_counts"],
                    )
                    projects.append(project_row)

                group["projects"] = sorted(
                    projects,
                    key=lambda item: item["project_name"],
                )
                group["severity_counts"] = dict(group["severity_counts"])
                result_groups.append(group)

            return {
                "groups": sorted(
                    result_groups,
                    key=lambda item: (
                        item.get("group_name") or "",
                        item.get("project_name") or "",
                    ),
                ),
                "total": len(rows),
                "truncated": truncated,
                "invalid_filters": invalid_filters,
            }
    except Exception as exc:
        logger.exception("mcp.aggregate_findings error")
        return _error_response(str(exc))


def _finding_row(finding: ScanFinding, include_fix_summary: bool) -> dict[str, Any]:
    item = {
        "id": finding.id,
        "title": finding.title,
        "severity": finding.severity,
        "status": finding.status,
        "source": finding.source,
        "cwe": finding.cwe_id,
        "cve": finding.cve_id,
        "package_name": finding.package_name,
        "package_version": finding.package_version,
        "location": (
            f"{finding.file_path}:{finding.line_number}"
            if finding.line_number
            else finding.file_path
        ),
    }
    if include_fix_summary:
        item["fix_summary"] = finding.recommendation
    return item


def _vulnerability_event_time():
    return case(
        (ProjectVulnerability.status == "fixed", ProjectVulnerability.fixed_at),
        else_=func.coalesce(
            ProjectVulnerability.last_seen_at,
            ProjectVulnerability.updated_at,
            ProjectVulnerability.created_at,
        ),
    )


def _filtered_project_vulnerabilities_query(
    db: Session,
    filters: dict[str, Any] | None,
) -> tuple[Query, list[Project], list[dict[str, Any]]]:
    filters = filters or {}
    invalid_filters: list[dict[str, Any]] = []
    requested_project_ids, invalid_project_ids = _parse_int_filter(
        filters,
        "project_ids",
    )
    requested_group_ids, invalid_group_ids = _parse_int_filter(
        filters,
        "group_ids",
    )
    invalid = _filter_metadata(filters, "project_ids", invalid_project_ids)
    if invalid:
        invalid_filters.append(invalid)
    invalid = _filter_metadata(filters, "group_ids", invalid_group_ids)
    if invalid:
        invalid_filters.append(invalid)

    projects = _matched_projects(
        db,
        project_query=filters.get("project_query"),
        group_query=filters.get("group_query"),
        project_ids=requested_project_ids,
        group_ids=requested_group_ids,
    )
    project_ids = [project.id for project in projects]

    query = (
        db.query(ProjectVulnerability, Project)
        .join(Project, Project.id == ProjectVulnerability.project_id)
    )
    if not project_ids:
        return query.filter(False), [], invalid_filters

    query = query.filter(ProjectVulnerability.project_id.in_(project_ids))

    severities, invalid_severities = _normalize_severity_filter(
        filters.get("severity"),
    )
    invalid = _filter_metadata(filters, "severity", invalid_severities)
    if invalid:
        invalid_filters.append(invalid)
    if severities:
        query = query.filter(func.lower(ProjectVulnerability.severity).in_(severities))

    adjusted, invalid_adjusted = _normalize_severity_filter(
        filters.get("adjusted_severity"),
    )
    invalid = _filter_metadata(
        filters,
        "adjusted_severity",
        invalid_adjusted,
    )
    if invalid:
        invalid_filters.append(invalid)
    if adjusted:
        query = query.filter(
            func.lower(ProjectVulnerability.adjusted_severity).in_(adjusted),
        )

    statuses, invalid_statuses = _normalize_status_filter(filters.get("status"))
    invalid = _filter_metadata(filters, "status", invalid_statuses)
    if invalid:
        invalid_filters.append(invalid)
    if statuses:
        query = query.filter(func.lower(ProjectVulnerability.status).in_(statuses))

    is_fp, invalid_is_fp = _parse_bool_filter(filters, "is_fp")
    invalid = _filter_metadata(filters, "is_fp", invalid_is_fp)
    if invalid:
        invalid_filters.append(invalid)

    since, until, invalid_time_range = _parse_time_range_filter(filters)
    invalid = _filter_metadata(filters, "time_range", invalid_time_range)
    if invalid:
        invalid_filters.append(invalid)

    invalid_only_project_ids = (
        "project_ids" in filters
        and not requested_project_ids
        and bool(invalid_project_ids)
    )
    invalid_only_group_ids = (
        "group_ids" in filters
        and not requested_group_ids
        and bool(invalid_group_ids)
    )
    invalid_only_severity = (
        "severity" in filters
        and not severities
        and bool(invalid_severities)
    )
    invalid_only_adjusted = (
        "adjusted_severity" in filters
        and not adjusted
        and bool(invalid_adjusted)
    )
    invalid_only_status = (
        "status" in filters
        and not statuses
        and bool(invalid_statuses)
    )
    invalid_only_is_fp = (
        "is_fp" in filters
        and is_fp is None
        and bool(invalid_is_fp)
    )
    invalid_only_time_range = (
        "time_range" in filters
        and since is None
        and until is None
        and bool(invalid_time_range)
    )
    if (
        invalid_only_project_ids
        or invalid_only_group_ids
        or invalid_only_severity
        or invalid_only_adjusted
        or invalid_only_status
        or invalid_only_is_fp
        or invalid_only_time_range
    ):
        return query.filter(False), projects, invalid_filters

    if is_fp is not None:
        query = query.filter(ProjectVulnerability.is_fp.is_(is_fp))

    sources = _string_list(filters.get("source"))
    if sources:
        query = query.filter(ProjectVulnerability.source.in_(sources))

    cwes = _string_list(filters.get("cwe"))
    if cwes:
        query = query.filter(ProjectVulnerability.cwe_id.in_(cwes))

    cves = _string_list(filters.get("cve"))
    if cves:
        query = query.filter(ProjectVulnerability.cve_id.in_(cves))

    package_query = str(filters.get("package_query") or "").strip()
    if package_query:
        query = query.filter(
            ProjectVulnerability.package_name.ilike(f"%{package_query}%"),
        )

    branch = str(filters.get("branch") or "").strip()
    if branch:
        query = query.filter(ProjectVulnerability.branch == branch)

    event_time = _vulnerability_event_time()
    if since:
        query = query.filter(event_time >= since)
    if until:
        query = query.filter(event_time <= until)

    return query, projects, invalid_filters


@mcp.tool()
def list_findings_by_project(
    filters: dict[str, Any] | None = None,
    limit_per_project: int = 20,
    include_fix_summary: bool = False,
) -> dict:
    """Return findings grouped by project, suitable for chat answers."""
    try:
        with _db_session() as db:
            requested_limit = _safe_limit(
                limit_per_project,
                default=20,
                maximum=100,
            )
            query, _projects, invalid_filters = _filtered_findings_query(
                db,
                filters,
            )
            rows = (
                query.order_by(
                    Project.name.asc(),
                    ScanTask.completed_at.desc(),
                    ScanTask.created_at.desc(),
                    ScanFinding.id.desc(),
                )
                .limit(MAX_ANALYTICS_ROWS + 1)
                .all()
            )
            cap_truncated = len(rows) > MAX_ANALYTICS_ROWS
            rows = rows[:MAX_ANALYTICS_ROWS]
            grouped: dict[int, dict[str, Any]] = {}
            skipped = 0

            for finding, scan, project in rows:
                bucket = grouped.setdefault(
                    project.id,
                    {
                        "project_id": project.id,
                        "project_name": project.name,
                        "latest_scan_id": scan.id,
                        "findings": [],
                    },
                )
                if len(bucket["findings"]) >= requested_limit:
                    skipped += 1
                    continue

                bucket["findings"].append(
                    _finding_row(finding, include_fix_summary),
                )

            projects = sorted(
                grouped.values(),
                key=lambda item: item["project_name"],
            )
            return {
                "projects": projects,
                "total_findings": sum(len(project["findings"]) for project in projects),
                "truncated": cap_truncated or skipped > 0,
                "invalid_filters": invalid_filters,
            }
    except Exception as exc:
        logger.exception("mcp.list_findings_by_project error")
        return _error_response(str(exc))


@mcp.tool()
def scan_health_summary(
    scan_type: str | None = None,
    project_query: str | None = None,
    group_query: str | None = None,
    time_range: dict | None = None,
) -> dict:
    """Summarize scan status and duration health for matched projects."""
    try:
        with _db_session() as db:
            projects = _matched_projects(
                db,
                project_query=project_query,
                group_query=group_query,
            )
            project_ids = [project.id for project in projects]
            query = (
                db.query(ScanTask).filter(ScanTask.project_id.in_(project_ids))
                if project_ids
                else db.query(ScanTask).filter(False)
            )

            if scan_type:
                query = query.filter(ScanTask.scan_type == scan_type)

            time_filters = (
                {"time_range": time_range}
                if time_range is not None
                else {}
            )
            since, until, invalid_time_range = _parse_time_range_filter(
                time_filters,
            )
            invalid_filters = []
            invalid = _filter_metadata(
                time_filters,
                "time_range",
                invalid_time_range,
            )
            if invalid:
                invalid_filters.append(invalid)
            if invalid_filters and since is None and until is None:
                query = query.filter(False)
            if since:
                query = query.filter(ScanTask.created_at >= since)
            if until:
                query = query.filter(ScanTask.created_at <= until)

            rows = query.limit(MAX_SCAN_HEALTH_ROWS + 1).all()
            truncated = len(rows) > MAX_SCAN_HEALTH_ROWS
            rows = rows[:MAX_SCAN_HEALTH_ROWS]
            counts: dict[str, int] = defaultdict(int)
            durations = []
            for row in rows:
                counts[row.status or "unknown"] += 1
                if row.duration_ms is not None:
                    durations.append(row.duration_ms)

            avg_duration = (
                int(sum(durations) / len(durations)) if durations else None
            )
            return {
                "total": len(rows),
                "status_counts": dict(counts),
                "average_duration_ms": avg_duration,
                "truncated": truncated,
                "invalid_filters": invalid_filters,
            }
    except Exception as exc:
        logger.exception("mcp.scan_health_summary error")
        return _error_response(str(exc))


def _classification_key(
    finding: ScanFinding,
    project: Project,
    group_by: str,
    groups_by_project: dict[int, list[str]],
) -> list[str]:
    if group_by == "cwe":
        return [finding.cwe_id or "unknown"]
    if group_by == "cve":
        return [finding.cve_id or "unknown"]
    if group_by == "package":
        return [finding.package_name or "unknown"]
    if group_by == "source":
        return [finding.source or "unknown"]
    if group_by == "status":
        return [finding.status or "unknown"]
    if group_by == "severity":
        return [(finding.severity or "unknown").lower()]
    if group_by == "project":
        return [project.name or f"project:{project.id}"]
    if group_by == "group":
        return groups_by_project.get(project.id) or ["Ungrouped"]
    if group_by == "file_path_prefix":
        return [_file_path_prefix(finding.file_path)]
    if group_by == "owasp_category":
        return [_owasp_category(finding.cwe_id)]
    if group_by == "agent_category":
        return [_agent_category(finding)]
    return ["unknown"]


GENERIC_PATH_PREFIXES = {
    "src",
    "app",
    "backend",
    "frontend",
    "lib",
    "packages",
    "services",
    "modules",
}


def _file_path_prefix(file_path: str | None) -> str:
    normalized = str(file_path or "").replace("\\", "/").strip("/")
    if not normalized:
        return "unknown"

    segments = [segment for segment in normalized.split("/") if segment]
    if not segments:
        return "unknown"
    if len(segments) >= 2 and segments[0].lower() in GENERIC_PATH_PREFIXES:
        return "/".join(segments[:2])
    return segments[0]


def _normalized_cwe(cwe_id: str | None) -> str:
    value = str(cwe_id or "").strip().upper()
    if not value:
        return ""
    if value.isdigit():
        return f"CWE-{value}"
    return value


def _owasp_category(cwe_id: str | None) -> str:
    mapping = {
        "CWE-89": "A03:2021-Injection",
        "CWE-79": "A03:2021-Injection",
        "CWE-22": "A01:2021-Broken Access Control",
        "CWE-352": "A01:2021-Broken Access Control",
        "CWE-798": "A07:2021-Identification and Authentication Failures",
        "CWE-259": "A07:2021-Identification and Authentication Failures",
        "CWE-321": "A07:2021-Identification and Authentication Failures",
        "CWE-918": "A10:2021-Server-Side Request Forgery",
    }
    return mapping.get(_normalized_cwe(cwe_id), "unknown")


def _agent_category(finding: ScanFinding) -> str:
    source = str(finding.source or "").strip().lower()
    context = " ".join(
        str(value or "").lower()
        for value in [finding.source, finding.title, finding.package_name]
    )
    if source.startswith("ai"):
        return "ai_sast"
    if source.startswith("semgrep"):
        return "semgrep"
    if source.startswith(("grype", "syft", "sca")) or any(
        token in context for token in ["grype", "syft", "sca"]
    ):
        return "sca"
    if source.startswith(("gitleaks", "secret")) or "secret" in context:
        return "secret"
    if source.startswith(("agent", "rule", "sandbox")) or any(
        token in context for token in ["agent", "rule", "sandbox"]
    ):
        return "agent_scan"
    return source or "unknown"


@mcp.tool()
def classify_findings(
    filters: dict[str, Any] | None = None,
    group_by: str = "cwe",
) -> dict:
    """Classify findings by security, project, source, and location groupings."""
    try:
        with _db_session() as db:
            query, _projects, invalid_filters = _filtered_findings_query(
                db,
                filters,
            )
            rows = (
                query.order_by(ScanFinding.id.desc())
                .limit(MAX_ANALYTICS_ROWS + 1)
                .all()
            )
            truncated = len(rows) > MAX_ANALYTICS_ROWS
            rows = rows[:MAX_ANALYTICS_ROWS]
            group_by = (group_by or "cwe").strip().lower()
            groups_by_project = (
                _project_groups_map(
                    db,
                    sorted({project.id for _finding, _scan, project in rows}),
                )
                if group_by == "group"
                else {}
            )
            counts: dict[str, int] = defaultdict(int)
            for finding, _scan, project in rows:
                for key in _classification_key(
                    finding,
                    project,
                    group_by,
                    groups_by_project,
                ):
                    counts[key] += 1

            items = [
                {"key": key, "total": total}
                for key, total in sorted(
                    counts.items(),
                    key=lambda item: (-item[1], item[0]),
                )
            ]
            return {
                "items": items,
                "total": sum(counts.values()),
                "group_by": group_by,
                "truncated": truncated,
                "invalid_filters": invalid_filters,
            }
    except Exception as exc:
        logger.exception("mcp.classify_findings error")
        return _error_response(str(exc))


def _is_new_in_range(row: ProjectVulnerability, filters: dict[str, Any]) -> bool:
    if not row.first_seen_at:
        return False

    since, until, invalid_time_range = _parse_time_range_filter(filters)
    if invalid_time_range:
        return False
    if since and row.first_seen_at < since:
        return False
    if until and row.first_seen_at > until:
        return False
    return True


def _empty_progress(invalid_filters: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "total": 0,
        "total_open": 0,
        "total_fixed": 0,
        "total_new": 0,
        "total_reopened": None,
        "reopened_reason": "unsupported_by_current_schema",
        "mean_time_to_fix_days": None,
        "total_suppressed": 0,
        "total_accepted_risk": 0,
        "total_false_positive": 0,
        "groups": [],
        "truncated": False,
        "invalid_filters": invalid_filters,
    }


@mcp.tool()
def remediation_progress(
    filters: dict[str, Any] | None = None,
    group_by: list[str] | None = None,
) -> dict:
    """Summarize vulnerability lifecycle remediation progress."""
    try:
        with _db_session() as db:
            filters = filters or {}
            query, projects, invalid_filters = _filtered_project_vulnerabilities_query(
                db,
                filters,
            )
            rows = (
                query.order_by(Project.name.asc(), ProjectVulnerability.id.desc())
                .limit(MAX_ANALYTICS_ROWS + 1)
                .all()
            )
            truncated = len(rows) > MAX_ANALYTICS_ROWS
            rows = rows[:MAX_ANALYTICS_ROWS]
            if not rows:
                empty = _empty_progress(invalid_filters)
                empty["truncated"] = truncated
                return empty

            vulnerabilities = [vulnerability for vulnerability, _project in rows]
            actionable_vulnerabilities = [
                vulnerability
                for vulnerability in vulnerabilities
                if not vulnerability.is_fp
            ]
            total_false_positive = sum(1 for row in vulnerabilities if row.is_fp)
            total_open = sum(
                1 for row in actionable_vulnerabilities if row.status == "open"
            )
            total_fixed = sum(
                1 for row in actionable_vulnerabilities if row.status == "fixed"
            )
            total_suppressed = sum(
                1 for row in actionable_vulnerabilities if row.status == "suppressed"
            )
            total_accepted = sum(
                1 for row in actionable_vulnerabilities if row.status == "accepted_risk"
            )
            total_new = sum(
                1
                for row in actionable_vulnerabilities
                if _is_new_in_range(row, filters)
            )
            mttr_values = [
                (row.fixed_at - row.first_seen_at).total_seconds() / 86400
                for row in actionable_vulnerabilities
                if row.status == "fixed" and row.fixed_at and row.first_seen_at
            ]
            mean_time_to_fix_days = (
                round(sum(mttr_values) / len(mttr_values), 2)
                if mttr_values
                else None
            )

            grouping = group_by or []
            groups: dict[str, dict[str, Any]] = {}
            groups_by_project = (
                _project_groups_map(
                    db,
                    sorted({vulnerability.project_id for vulnerability in vulnerabilities}),
                )
                if "group" in grouping
                else {}
            )
            project_by_id = {project.id: project for project in projects}
            if "group" in grouping or "project" in grouping:
                for vulnerability in vulnerabilities:
                    project = project_by_id.get(vulnerability.project_id)
                    group_names = (
                        groups_by_project.get(vulnerability.project_id, [])
                        if "group" in grouping
                        else ["all"]
                    )
                    if not group_names:
                        group_names = ["Ungrouped"]

                    for group_name in group_names:
                        project_id = (
                            vulnerability.project_id
                            if "project" in grouping
                            else "all"
                        )
                        key = f"{group_name}:{project_id}"
                        bucket = groups.setdefault(
                            key,
                            {
                                "group_name": (
                                    group_name if "group" in grouping else None
                                ),
                                "project_id": (
                                    vulnerability.project_id
                                    if "project" in grouping
                                    else None
                                ),
                                "project_name": (
                                    project.name
                                    if project and "project" in grouping
                                    else None
                                ),
                                "total": 0,
                                "open": 0,
                                "fixed": 0,
                                "new": 0,
                                "suppressed": 0,
                                "accepted_risk": 0,
                                "false_positive": 0,
                            },
                        )
                        bucket["total"] += 1
                        if vulnerability.is_fp:
                            bucket["false_positive"] += 1
                            continue

                        status = vulnerability.status
                        if status == "open":
                            bucket["open"] += 1
                        elif status == "fixed":
                            bucket["fixed"] += 1
                        elif status == "suppressed":
                            bucket["suppressed"] += 1
                        elif status == "accepted_risk":
                            bucket["accepted_risk"] += 1
                        if _is_new_in_range(vulnerability, filters):
                            bucket["new"] += 1

            return {
                "total": len(rows),
                "total_open": total_open,
                "total_fixed": total_fixed,
                "total_new": total_new,
                "total_reopened": None,
                "reopened_reason": "unsupported_by_current_schema",
                "mean_time_to_fix_days": mean_time_to_fix_days,
                "total_suppressed": total_suppressed,
                "total_accepted_risk": total_accepted,
                "total_false_positive": total_false_positive,
                "groups": sorted(
                    groups.values(),
                    key=lambda item: (
                        item.get("group_name") or "",
                        item.get("project_name") or "",
                    ),
                ),
                "truncated": truncated,
                "invalid_filters": invalid_filters,
            }
    except Exception as exc:
        logger.exception("mcp.remediation_progress error")
        return _error_response(str(exc))


RAW_DETAIL_FIELDS = {
    "fix_strategy",
    "fix_code_example",
    "data_flow",
    "reachability",
    "evidence",
    "source_class",
    "owasp_category",
    "agent_category",
}


def _finding_detail_row(finding: ScanFinding, scan: ScanTask) -> dict[str, Any]:
    raw_detail = _json_mapping(finding.raw_json)
    item = {
        "id": finding.id,
        "project_id": scan.project_id,
        "scan_task_id": finding.scan_task_id,
        "title": finding.title,
        "severity": finding.severity,
        "status": finding.status,
        "source": finding.source,
        "cwe": finding.cwe_id,
        "cve": finding.cve_id,
        "package_name": finding.package_name,
        "package_version": finding.package_version,
        "location": (
            f"{finding.file_path}:{finding.line_number}"
            if finding.line_number
            else finding.file_path
        ),
        "description": finding.description,
        "recommendation": finding.recommendation,
        "vulnerable_code": finding.vulnerable_code,
        "fingerprint": finding.fingerprint,
        "is_fp": finding.is_fp,
        "created_at": _isoformat(finding.created_at),
        "scan_report_url": f"/scans/{finding.scan_task_id}",
        "owasp_category": _owasp_category(finding.cwe_id),
        "agent_category": _agent_category(finding),
    }
    for key in RAW_DETAIL_FIELDS:
        if key in raw_detail:
            item[key] = raw_detail[key]
    return _sanitize_detail_payload(item)


def _vulnerability_detail_row(
    db: Session,
    vulnerability: ProjectVulnerability,
    accessible_project_ids: set[int],
) -> dict[str, Any]:
    item = {
        "id": vulnerability.id,
        "project_id": vulnerability.project_id,
        "title": vulnerability.title,
        "severity": vulnerability.severity,
        "adjusted_severity": vulnerability.adjusted_severity,
        "status": vulnerability.status,
        "source": vulnerability.source,
        "branch": vulnerability.branch,
        "fingerprint": vulnerability.fingerprint,
        "cwe": vulnerability.cwe_id,
        "cve": vulnerability.cve_id,
        "package_name": vulnerability.package_name,
        "package_version": vulnerability.package_version,
        "location": vulnerability.file_path,
        "first_seen_at": _isoformat(vulnerability.first_seen_at),
        "last_seen_at": _isoformat(vulnerability.last_seen_at),
        "fixed_at": _isoformat(vulnerability.fixed_at),
        "is_fp": vulnerability.is_fp,
        "latest_finding_id": vulnerability.latest_finding_id,
        "vulnerability_url": (
            f"/projects/{vulnerability.project_id}/vulnerabilities/{vulnerability.id}"
        ),
    }
    if vulnerability.latest_finding_id:
        row = (
            db.query(ScanFinding, ScanTask)
            .join(ScanTask, ScanTask.id == ScanFinding.scan_task_id)
            .filter(ScanFinding.id == vulnerability.latest_finding_id)
            .first()
        )
        if row:
            finding, scan = row
            if scan.project_id in accessible_project_ids:
                item["latest_finding_detail"] = _finding_detail_row(finding, scan)
    return _sanitize_detail_payload(item)


def _finding_by_scan_fingerprint(
    db: Session,
    accessible_project_ids: set[int],
    scan_id: int | None,
    fingerprint: str | None,
) -> tuple[ScanFinding, ScanTask] | None:
    if scan_id is None or not fingerprint:
        return None
    return (
        db.query(ScanFinding, ScanTask)
        .join(ScanTask, ScanTask.id == ScanFinding.scan_task_id)
        .filter(
            ScanFinding.scan_task_id == scan_id,
            ScanFinding.fingerprint == fingerprint,
            ScanTask.project_id.in_(accessible_project_ids),
        )
        .order_by(ScanFinding.id.desc())
        .first()
    )


def _matched_project_ids_for_detail(
    db: Session,
    accessible_project_ids: set[int],
    project_id: int | None,
    project_query: str | None,
) -> list[int]:
    if project_id is not None:
        return [project_id] if project_id in accessible_project_ids else []
    if project_query:
        projects = _matched_projects(db, project_query=project_query)
        return [project.id for project in projects]
    return sorted(accessible_project_ids)


def _finding_by_cve_package_project(
    db: Session,
    accessible_project_ids: set[int],
    *,
    project_id: int | None,
    project_query: str | None,
    cve: str | None,
    package_query: str | None,
    package_name: str | None,
) -> tuple[ScanFinding, ScanTask] | None:
    project_ids = _matched_project_ids_for_detail(
        db,
        accessible_project_ids,
        project_id,
        project_query,
    )
    if not project_ids:
        return None

    cve = str(cve or "").strip()
    package_query = str(package_query or "").strip()
    package_name = str(package_name or "").strip()
    if not cve and not package_query and not package_name:
        return None

    query = (
        db.query(ScanFinding, ScanTask)
        .join(ScanTask, ScanTask.id == ScanFinding.scan_task_id)
        .filter(ScanTask.project_id.in_(project_ids))
    )
    if cve:
        query = query.filter(ScanFinding.cve_id == cve)
    if package_name:
        query = query.filter(ScanFinding.package_name == package_name)
    elif package_query:
        query = query.filter(ScanFinding.package_name.ilike(f"%{package_query}%"))

    return (
        query.order_by(
            ScanFinding.created_at.desc(),
            ScanFinding.id.desc(),
        )
        .first()
    )


@mcp.tool()
def finding_detail(
    finding_id: int | None = None,
    project_vulnerability_id: int | None = None,
    scan_id: int | None = None,
    fingerprint: str | None = None,
    project_id: int | None = None,
    project_query: str | None = None,
    cve: str | None = None,
    package_query: str | None = None,
    package_name: str | None = None,
) -> dict:
    """Return display-safe detail for one accessible finding or vulnerability."""
    try:
        with _db_session() as db:
            accessible_project_ids = set(_accessible_project_ids(db))
            if finding_id is not None:
                row = (
                    db.query(ScanFinding, ScanTask)
                    .join(ScanTask, ScanTask.id == ScanFinding.scan_task_id)
                    .filter(ScanFinding.id == finding_id)
                    .first()
                )
                if not row:
                    return _error_response("Finding not found", code="not_found")

                finding, scan = row
                if scan.project_id not in accessible_project_ids:
                    return _error_response("Finding not found", code="not_found")
                return _finding_detail_row(finding, scan)

            if project_vulnerability_id is not None:
                vulnerability = (
                    db.query(ProjectVulnerability)
                    .filter(ProjectVulnerability.id == project_vulnerability_id)
                    .first()
                )
                if (
                    not vulnerability
                    or vulnerability.project_id not in accessible_project_ids
                ):
                    return _error_response(
                        "Vulnerability not found",
                        code="not_found",
                    )
                return _vulnerability_detail_row(
                    db,
                    vulnerability,
                    accessible_project_ids,
                )

            row = _finding_by_scan_fingerprint(
                db,
                accessible_project_ids,
                scan_id,
                fingerprint,
            )
            if row:
                finding, scan = row
                return _finding_detail_row(finding, scan)

            row = _finding_by_cve_package_project(
                db,
                accessible_project_ids,
                project_id=project_id,
                project_query=project_query,
                cve=cve,
                package_query=package_query,
                package_name=package_name,
            )
            if row:
                finding, scan = row
                return _finding_detail_row(finding, scan)

            if scan_id is not None or fingerprint:
                return _error_response("Finding not found", code="not_found")

            if project_id is not None or project_query or cve or package_query or package_name:
                return _error_response("Finding not found", code="not_found")

            return _error_response(
                "finding_id, project_vulnerability_id, or lookup tuple is required",
                code="invalid_input",
            )
    except Exception as exc:
        logger.exception("mcp.finding_detail error")
        return _error_response(str(exc))
