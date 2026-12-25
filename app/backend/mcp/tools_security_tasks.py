"""Read-only MCP tools for unified security task and report coverage."""

from __future__ import annotations

from collections import Counter, defaultdict
import re
from typing import Any

from sqlalchemy import func, or_

from backend.agent_scan.models import AgentScanFinding, AgentScanTarget, AgentScanTask
from backend.agent_scan.retest import is_active_agent_scan_finding
from backend.db.models import (
    BatchJob,
    Project,
    ProjectMember,
    ScanFinding,
    ScanTask,
    SRCPeriodicExecution,
    SRCPeriodicTask,
    SRCReport,
    SRCReportFinding,
    VulnTest,
    VulnTestFinding,
)
from backend.mcp import security_task_utils as utils
from backend.mcp.security_task_utils import (
    apply_time_filter,
    can_read_agent_task,
    can_read_owner_row,
    current_user,
    db_session,
    error_response,
    is_admin_user,
    iso,
    list_metadata,
    normalize_severity_filter,
    parse_json,
    project_group_names,
    project_lookup,
    redact_json,
    redact_text,
    safe_limit,
    safe_offset,
    severity_counts,
)
from backend.mcp.server import mcp

KIND_MODULES = {
    "scan": "scans",
    "agent_scan": "agent_scan",
    "vuln_test": "vuln_tests",
    "src_report": "src_reports",
    "src_periodic_task": "src_reports",
    "src_periodic_execution": "src_reports",
    "batch_job": "projects",
}

DEFAULT_KINDS = list(KIND_MODULES)
DOMAIN_COLLECTION_LIMIT = 1000
LOCAL_ABSOLUTE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])/(?:Users|app|tmp)/[^\s,;\"')\]]+"
)


def _project_ids_for_module(db, module_key: str) -> list[int]:
    return utils.accessible_project_ids(db, module_key)


def _has_module_access(db, module_key: str) -> bool:
    return bool(utils.has_module(db, module_key))


def _owner_domain_access(db, module_key: str) -> bool:
    user = current_user(db)
    if not user or not _has_module_access(db, module_key):
        return False
    if utils.is_module_admin_user(db, user, module_key) or _project_ids_for_module(
        db, module_key
    ):
        return True
    has_project_membership = (
        db.query(ProjectMember.id).filter(ProjectMember.user_id == user.id).first()
        is not None
    )
    return not has_project_membership


def _project_ids_for_filters(
    db,
    module_key: str,
    *,
    project_query: str | None = None,
    project_ids: list[int] | None = None,
    group_query: str | None = None,
    group_ids: list[int] | None = None,
) -> list[int]:
    accessible = set(_project_ids_for_module(db, module_key))
    if not accessible:
        return []

    query = db.query(Project.id).filter(
        Project.id.in_(accessible),
        Project.is_active.is_(True),
    )
    if project_ids is not None:
        requested = set()
        for value in project_ids:
            try:
                requested.add(int(value))
            except (TypeError, ValueError):
                continue
        if not requested:
            return []
        query = query.filter(Project.id.in_(requested))
    if project_query:
        query = query.filter(Project.name.ilike(f"%{project_query.strip()}%"))
    if group_query or group_ids:
        from backend.db.models import ProjectGroup, ProjectGroupMapping

        query = query.join(
            ProjectGroupMapping,
            ProjectGroupMapping.project_id == Project.id,
        ).join(ProjectGroup, ProjectGroup.id == ProjectGroupMapping.group_id)
        if group_query:
            query = query.filter(ProjectGroup.name.ilike(f"%{group_query.strip()}%"))
        if group_ids:
            selected_group_ids = []
            for value in group_ids:
                try:
                    selected_group_ids.append(int(value))
                except (TypeError, ValueError):
                    continue
            if not selected_group_ids:
                return []
            query = query.filter(ProjectGroup.id.in_(selected_group_ids))
    return [project_id for (project_id,) in query.distinct().all()]


def _can_read_project_row(
    db,
    project_id: int | None,
    module_key: str,
    created_by: int | None = None,
) -> bool:
    return utils.can_read_project_row(db, project_id, module_key, created_by)


def _safe_text(value: Any, limit: int = 500) -> str | None:
    text = redact_text(value, limit)
    if text is None:
        return None
    return LOCAL_ABSOLUTE_PATH_RE.sub("[local-path-hidden]", text)


def _safe_path(value: Any, limit: int = 500) -> str | None:
    text = redact_text(value, limit)
    if text is None:
        return None
    stripped = text.strip()
    if stripped.startswith(("http://", "https://")):
        return text
    if stripped.startswith(("/Users/", "/app/", "/tmp/")):
        return "[local-path-hidden]"
    return LOCAL_ABSOLUTE_PATH_RE.sub("[local-path-hidden]", text)


def _safe_json(value: Any) -> Any:
    redacted = redact_json(value)
    if isinstance(redacted, dict):
        return {key: _safe_json(item) for key, item in redacted.items()}
    if isinstance(redacted, list):
        return [_safe_json(item) for item in redacted]
    if isinstance(redacted, str):
        return LOCAL_ABSOLUTE_PATH_RE.sub("[local-path-hidden]", redacted)
    return redacted


def _string_filter(value: Any) -> list[str]:
    if value is None:
        return []
    values = value if isinstance(value, list) else [value]
    return [
        str(item).strip().lower()
        for item in values
        if item is not None and str(item).strip()
    ]


def _status_filter(value: Any) -> list[str]:
    return _string_filter(value)


def _source_filter(value: Any) -> list[str]:
    return _string_filter(value)


def _matches_severity(counts: dict[str, int], requested: list[str]) -> bool:
    return not requested or any(counts.get(severity, 0) > 0 for severity in requested)


def _summary_counts_from_json(value: Any) -> dict[str, int]:
    parsed = parse_json(value, {}) or {}
    return {
        severity: int(parsed.get(severity, 0) or parsed.get(severity.upper(), 0) or 0)
        for severity in utils.SEVERITIES
    }


def _created_sort_value(item: dict[str, Any]) -> str:
    return (
        item.get("_sort_at")
        or item.get("created_at")
        or item.get("completed_at")
        or item.get("started_at")
        or ""
    )


def _project_dict(project: Project | None) -> dict[str, Any] | None:
    if not project:
        return None
    return {"id": project.id, "name": project.name}


def _item_status_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    return dict(Counter(str(item.get("status") or "unknown") for item in items))


def _batch_item_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for item in items:
        counts[str(item.get("status") or "unknown")] += 1
    return dict(counts)


def _capped_rows(query, limit: int | None = None) -> tuple[list[Any], bool]:
    effective_limit = limit or DOMAIN_COLLECTION_LIMIT
    rows = query.limit(effective_limit + 1).all()
    return rows[:effective_limit], len(rows) > effective_limit


def _mark_collection_truncated(items: list[dict[str, Any]], truncated: bool) -> None:
    if not truncated:
        return
    for item in items:
        item["_collection_truncated"] = True


def _result_from_items(
    items: list[dict[str, Any]],
    *,
    limit: int,
    offset: int,
    requested_limit: int | None,
) -> dict[str, Any]:
    collection_truncated = any(
        item.pop("_collection_truncated", False) for item in items
    )
    for item in items:
        item.pop("_sort_at", None)
    total = len(items)
    end_offset = offset + limit
    result = {"items": items[offset:end_offset]}
    result.update(list_metadata(total, offset, limit, requested_limit))
    result["collection_truncated"] = collection_truncated
    if collection_truncated:
        result["truncated"] = True
    return result


def _paginate_wrapper_items(
    base_result: dict[str, Any],
    items: list[dict[str, Any]],
    *,
    requested_limit: int | None,
    offset: int | None,
) -> dict[str, Any]:
    limit_value = safe_limit(requested_limit, maximum=DOMAIN_COLLECTION_LIMIT)
    offset_value = safe_offset(offset)
    total = len(items)
    end_offset = offset_value + limit_value
    result = {"items": items[offset_value:end_offset]}
    result.update(list_metadata(total, offset_value, limit_value, requested_limit))
    result["collection_truncated"] = bool(base_result.get("collection_truncated"))
    return result


def _redacted_batch_failures(
    items: list[dict[str, Any]], accessible_project_ids: set[int]
) -> list[dict[str, Any]]:
    failures: list[dict[str, Any]] = []
    for item in items:
        status = str(item.get("status") or "").lower()
        if status not in {"failed", "error", "cancelled"} and not item.get("error"):
            continue
        try:
            project_id = int(item.get("project_id")) if item.get("project_id") else None
        except (TypeError, ValueError):
            project_id = None
        project_visible = (
            project_id is not None and project_id in accessible_project_ids
        )
        failures.append(
            {
                "project_id": project_id if project_visible else None,
                "project_name": (
                    _safe_text(item.get("project_name"), 160)
                    if project_visible
                    else "[hidden]"
                ),
                "status": item.get("status"),
                "task_id": item.get("task_id") if project_visible else None,
                "error_summary": _safe_text(item.get("error"), 240),
            }
        )
    return failures[:10]


def _scan_items(
    db,
    *,
    status_filter,
    severity_filter,
    source_filter,
    branch,
    time_range,
    project_query=None,
    project_ids=None,
    group_query=None,
    group_ids=None,
):
    allowed_project_ids = _project_ids_for_filters(
        db,
        "scans",
        project_query=project_query,
        project_ids=project_ids,
        group_query=group_query,
        group_ids=group_ids,
    )
    if not allowed_project_ids:
        return []

    query = db.query(ScanTask).filter(ScanTask.project_id.in_(allowed_project_ids))
    if status_filter:
        query = query.filter(func.lower(ScanTask.status).in_(status_filter))
    if branch:
        query = query.filter(ScanTask.branch == branch)
    query = apply_time_filter(query, ScanTask.created_at, time_range)
    if source_filter:
        matching_scan_ids = (
            db.query(ScanFinding.scan_task_id)
            .filter(func.lower(ScanFinding.source).in_(source_filter))
            .distinct()
        )
        query = query.filter(ScanTask.id.in_(matching_scan_ids))

    rows, collection_truncated = _capped_rows(
        query.order_by(ScanTask.created_at.desc(), ScanTask.id.desc())
    )
    projects = project_lookup(db, [row.project_id for row in rows])
    groups = project_group_names(db, [row.project_id for row in rows])
    items = []
    for row in rows:
        counts = _summary_counts_from_json(row.summary)
        if not _matches_severity(counts, severity_filter):
            continue
        project = projects.get(row.project_id)
        items.append(
            {
                "task_ref": {"kind": "scan", "id": row.id},
                "kind": "scan",
                "id": row.id,
                "project_id": row.project_id,
                "project_name": project.name if project else None,
                "group_names": groups.get(row.project_id, []),
                "title": _safe_text(
                    row.display_name
                    or f"{(row.scan_type or 'scan').upper()} scan #{row.id}"
                ),
                "status": row.status,
                "type": row.scan_type,
                "mode": row.scan_mode,
                "branch": row.branch,
                "severity_counts": counts,
                "finding_count": sum(counts.values()),
                "started_at": iso(row.started_at),
                "completed_at": iso(row.completed_at),
                "created_at": iso(row.created_at),
                "duration_ms": row.duration_ms,
                "summary": (
                    _safe_text(row.error_message, 240) if row.error_message else None
                ),
            }
        )
    _mark_collection_truncated(items, collection_truncated)
    return items


def _agent_scan_items(
    db,
    *,
    status_filter,
    severity_filter,
    source_filter,
    time_range,
):
    if not _owner_domain_access(db, "agent_scan"):
        return []

    query = db.query(AgentScanTask).join(
        AgentScanTarget, AgentScanTarget.id == AgentScanTask.target_id
    )
    if status_filter:
        query = query.filter(func.lower(AgentScanTask.status).in_(status_filter))
    query = apply_time_filter(query, AgentScanTask.created_at, time_range)
    rows, collection_truncated = _capped_rows(
        query.order_by(AgentScanTask.created_at.desc(), AgentScanTask.id.desc())
    )
    task_ids = [row.id for row in rows]

    finding_query = (
        db.query(AgentScanFinding).filter(
            AgentScanFinding.scan_task_id.in_(task_ids),
            AgentScanFinding.suppression_type.is_(None),
        )
        if task_ids
        else None
    )
    if finding_query is not None and source_filter:
        finding_query = finding_query.filter(
            func.lower(AgentScanFinding.source).in_(source_filter)
        )
    findings = finding_query.all() if finding_query is not None else []
    by_task: dict[int, list[str | None]] = defaultdict(list)
    tasks_by_id = {row.id: row for row in rows}
    for finding in findings:
        task = tasks_by_id.get(finding.scan_task_id)
        if task is None:
            continue
        if task.current_run_id is not None and finding.scan_run_id != task.current_run_id:
            continue
        if not is_active_agent_scan_finding(finding):
            continue
        by_task[finding.scan_task_id].append(
            finding.effective_severity or finding.severity
        )

    items = []
    for row in rows:
        if not can_read_agent_task(db, row):
            continue
        if source_filter and row.id not in by_task:
            continue
        counts = severity_counts(by_task.get(row.id, []))
        if not _matches_severity(counts, severity_filter):
            continue
        items.append(
            {
                "task_ref": {"kind": "agent_scan", "id": row.id},
                "kind": "agent_scan",
                "id": row.id,
                "project_id": None,
                "project_name": None,
                "group_names": [],
                "title": _safe_text(
                    row.target.name if row.target else f"Agent Scan #{row.id}"
                ),
                "status": row.status,
                "type": row.target_type,
                "mode": row.scan_mode,
                "branch": None,
                "severity_counts": counts,
                "finding_count": sum(counts.values()),
                "started_at": iso(row.started_at),
                "completed_at": iso(row.completed_at),
                "created_at": iso(row.created_at),
                "duration_ms": row.duration_ms,
                "summary": {
                    "trust_score": row.trust_score,
                    "sandbox_status": row.sandbox_status,
                },
            }
        )
    _mark_collection_truncated(items, collection_truncated)
    return items


def _vuln_test_items(
    db,
    *,
    status_filter,
    severity_filter,
    source_filter,
    deploy_ref,
    time_range,
    project_query=None,
    project_ids=None,
    group_query=None,
    group_ids=None,
):
    allowed_project_ids = set(
        _project_ids_for_filters(
            db,
            "vuln_tests",
            project_query=project_query,
            project_ids=project_ids,
            group_query=group_query,
            group_ids=group_ids,
        )
    )
    user = current_user(db)
    if not user or not _has_module_access(db, "vuln_tests"):
        return []

    query = db.query(VulnTest)
    if allowed_project_ids:
        query = query.filter(
            or_(
                VulnTest.project_id.in_(allowed_project_ids),
                VulnTest.project_id.is_(None),
            )
        )
    else:
        query = query.filter(VulnTest.project_id.is_(None))
    if status_filter:
        query = query.filter(func.lower(VulnTest.status).in_(status_filter))
    if deploy_ref:
        query = query.filter(VulnTest.deploy_ref == deploy_ref)
    if source_filter:
        query = query.filter(
            or_(
                func.lower(VulnTest.test_type).in_(source_filter),
                func.lower(VulnTest.test_mode).in_(source_filter),
            )
        )
    query = apply_time_filter(query, VulnTest.created_at, time_range)
    rows, collection_truncated = _capped_rows(
        query.order_by(VulnTest.created_at.desc(), VulnTest.id.desc())
    )
    rows = [
        row
        for row in rows
        if row.project_id in allowed_project_ids
        or row.project_id is None
        and (is_admin_user(user) or row.created_by == user.id)
    ]

    task_ids = [row.id for row in rows]
    findings = (
        db.query(VulnTestFinding.vuln_test_id, VulnTestFinding.severity)
        .filter(VulnTestFinding.vuln_test_id.in_(task_ids))
        .all()
        if task_ids
        else []
    )
    by_task: dict[int, list[str | None]] = defaultdict(list)
    for task_id, severity in findings:
        by_task[task_id].append(severity)

    projects = project_lookup(db, [row.project_id for row in rows if row.project_id])
    groups = project_group_names(db, [row.project_id for row in rows if row.project_id])
    items = []
    for row in rows:
        counts = severity_counts(by_task.get(row.id, []))
        if not _matches_severity(counts, severity_filter):
            continue
        project = projects.get(row.project_id)
        items.append(
            {
                "task_ref": {"kind": "vuln_test", "id": row.id},
                "kind": "vuln_test",
                "id": row.id,
                "project_id": row.project_id,
                "project_name": project.name if project else None,
                "group_names": groups.get(row.project_id, []),
                "title": _safe_text(
                    row.display_name or row.target_url or f"Vuln Test #{row.id}"
                ),
                "status": row.status,
                "type": row.test_type,
                "mode": row.test_mode,
                "branch": row.deploy_ref,
                "severity_counts": counts,
                "finding_count": sum(counts.values()),
                "started_at": iso(row.started_at),
                "completed_at": iso(row.completed_at),
                "created_at": iso(row.created_at),
                "duration_ms": row.duration_ms,
                "summary": (
                    _safe_text(row.error_message, 240)
                    if row.error_message
                    else _safe_json(parse_json(row.summary, {}) or {})
                ),
            }
        )
    _mark_collection_truncated(items, collection_truncated)
    return items


def _src_report_items(
    db,
    *,
    status_filter,
    severity_filter,
    source_filter,
    time_range,
    project_query=None,
    project_ids=None,
    group_query=None,
    group_ids=None,
):
    allowed_project_ids = set(
        _project_ids_for_filters(
            db,
            "src_reports",
            project_query=project_query,
            project_ids=project_ids,
            group_query=group_query,
            group_ids=group_ids,
        )
    )
    user = current_user(db)
    if not user or not _has_module_access(db, "src_reports"):
        return []

    query = db.query(SRCReport)
    if allowed_project_ids:
        query = query.filter(
            or_(
                SRCReport.project_id.in_(allowed_project_ids),
                SRCReport.project_id.is_(None),
            )
        )
    else:
        query = query.filter(SRCReport.project_id.is_(None))
    if status_filter:
        query = query.filter(
            or_(
                func.lower(SRCReport.liansec_status).in_(status_filter),
                func.lower(SRCReport.parse_status).in_(status_filter),
            )
        )
    if source_filter:
        query = query.filter(func.lower(SRCReport.source_type).in_(source_filter))
    query = apply_time_filter(query, SRCReport.created_at, time_range)
    rows, collection_truncated = _capped_rows(
        query.order_by(
            SRCReport.last_seen_at.desc(),
            SRCReport.submitted_at.desc(),
            SRCReport.created_at.desc(),
            SRCReport.id.desc(),
        )
    )
    rows = [
        row
        for row in rows
        if row.project_id in allowed_project_ids
        or row.project_id is None
        and (is_admin_user(user) or row.created_by == user.id)
    ]

    report_ids = [row.id for row in rows]
    finding_rows = (
        db.query(SRCReportFinding.report_id, SRCReportFinding.severity)
        .filter(SRCReportFinding.report_id.in_(report_ids))
        .all()
        if report_ids
        else []
    )
    by_report: dict[int, list[str | None]] = defaultdict(list)
    for report_id, severity in finding_rows:
        by_report[report_id].append(severity)

    projects = project_lookup(db, [row.project_id for row in rows if row.project_id])
    groups = project_group_names(db, [row.project_id for row in rows if row.project_id])
    items = []
    for row in rows:
        severities = list(by_report.get(row.id, []))
        if not severities:
            report_level_severity = row.display_severity or row.external_severity
            if report_level_severity:
                severities.append(report_level_severity)
        counts = severity_counts(severities)
        if not _matches_severity(counts, severity_filter):
            continue
        project = projects.get(row.project_id)
        items.append(
            {
                "task_ref": {"kind": "src_report", "id": row.id},
                "kind": "src_report",
                "id": row.id,
                "project_id": row.project_id,
                "project_name": project.name if project else None,
                "group_names": groups.get(row.project_id, []),
                "title": _safe_text(row.external_title or row.filename, 500),
                "status": row.liansec_status or row.parse_status,
                "type": row.source_type,
                "mode": row.file_type,
                "branch": None,
                "external_id": row.external_id,
                "external_state": row.external_state,
                "external_state_group": row.external_state_group,
                "external_severity": row.external_severity,
                "display_severity": row.display_severity,
                "submitted_at": iso(row.submitted_at),
                "last_seen_at": iso(row.last_seen_at),
                "severity_counts": counts,
                "finding_count": row.findings_count or sum(counts.values()),
                "started_at": None,
                "completed_at": iso(row.last_synced_at),
                "created_at": iso(row.created_at),
                "_sort_at": iso(row.last_seen_at)
                or iso(row.submitted_at)
                or iso(row.created_at),
                "duration_ms": None,
                "summary": _safe_text(row.raw_text, 240),
            }
        )
    _mark_collection_truncated(items, collection_truncated)
    return items


def _src_periodic_task_items(
    db,
    *,
    status_filter,
    severity_filter,
    time_range,
    project_query=None,
    project_ids=None,
    group_query=None,
    group_ids=None,
):
    allowed_project_ids = set(
        _project_ids_for_filters(
            db,
            "src_reports",
            project_query=project_query,
            project_ids=project_ids,
            group_query=group_query,
            group_ids=group_ids,
        )
    )
    user = current_user(db)
    if not user or not _has_module_access(db, "src_reports"):
        return []

    query = db.query(SRCPeriodicTask)
    if allowed_project_ids:
        query = query.filter(
            or_(
                SRCPeriodicTask.project_id.in_(allowed_project_ids),
                SRCPeriodicTask.project_id.is_(None),
            )
        )
    else:
        query = query.filter(SRCPeriodicTask.project_id.is_(None))
    if status_filter:
        query = query.filter(func.lower(SRCPeriodicTask.status).in_(status_filter))
    query = apply_time_filter(query, SRCPeriodicTask.created_at, time_range)
    rows, collection_truncated = _capped_rows(
        query.order_by(SRCPeriodicTask.created_at.desc(), SRCPeriodicTask.id.desc())
    )
    rows = [
        row
        for row in rows
        if row.project_id in allowed_project_ids
        or row.project_id is None
        and (is_admin_user(user) or row.created_by == user.id)
    ]

    task_ids = [row.id for row in rows]
    report_rows = (
        db.query(SRCReport.periodic_task_id, SRCReport.display_severity)
        .filter(SRCReport.periodic_task_id.in_(task_ids))
        .all()
        if task_ids
        else []
    )
    severities_by_task: dict[int, list[str | None]] = defaultdict(list)
    for task_id, severity in report_rows:
        severities_by_task[task_id].append(severity)

    latest_executions: dict[int, SRCPeriodicExecution] = {}
    if task_ids:
        executions = (
            db.query(SRCPeriodicExecution)
            .filter(SRCPeriodicExecution.task_id.in_(task_ids))
            .order_by(
                SRCPeriodicExecution.task_id.asc(),
                SRCPeriodicExecution.created_at.desc(),
                SRCPeriodicExecution.id.desc(),
            )
            .all()
        )
        for execution in executions:
            latest_executions.setdefault(execution.task_id, execution)

    projects = project_lookup(db, [row.project_id for row in rows if row.project_id])
    groups = project_group_names(db, [row.project_id for row in rows if row.project_id])
    items = []
    for row in rows:
        counts = severity_counts(severities_by_task.get(row.id, []))
        if not _matches_severity(counts, severity_filter):
            continue
        project = projects.get(row.project_id)
        latest_execution = latest_executions.get(row.id)
        items.append(
            {
                "task_ref": {"kind": "src_periodic_task", "id": row.id},
                "kind": "src_periodic_task",
                "id": row.id,
                "project_id": row.project_id,
                "project_name": project.name if project else None,
                "group_names": groups.get(row.project_id, []),
                "title": _safe_text(row.name, 300),
                "status": row.status,
                "type": row.source_kind,
                "mode": row.schedule_type,
                "branch": None,
                "severity_counts": counts,
                "finding_count": sum(counts.values()),
                "started_at": iso(row.last_sync_started_at),
                "completed_at": iso(row.last_sync_completed_at),
                "created_at": iso(row.created_at),
                "duration_ms": None,
                "summary": {
                    "schedule_type": row.schedule_type,
                    "last_fetched_at": iso(row.last_fetched_at),
                    "total_reports_processed": row.total_reports_processed,
                    "mcp_profile": (
                        {
                            "id": row.mcp_credential_profile_id,
                            "server_name": row.mcp_server_name,
                        }
                        if row.source_kind == "mcp"
                        else None
                    ),
                    "recent_execution": (
                        {
                            "id": latest_execution.id,
                            "status": latest_execution.status,
                            "reports_fetched": latest_execution.reports_fetched,
                            "findings_parsed": latest_execution.findings_parsed,
                            "completed_at": iso(latest_execution.completed_at),
                        }
                        if latest_execution
                        else None
                    ),
                },
            }
        )
    _mark_collection_truncated(items, collection_truncated)
    return items


def _src_periodic_execution_items(
    db,
    *,
    status_filter,
    severity_filter,
    time_range,
    project_query=None,
    project_ids=None,
    group_query=None,
    group_ids=None,
):
    allowed_project_ids = set(
        _project_ids_for_filters(
            db,
            "src_reports",
            project_query=project_query,
            project_ids=project_ids,
            group_query=group_query,
            group_ids=group_ids,
        )
    )
    user = current_user(db)
    if not user or not _has_module_access(db, "src_reports"):
        return []

    query = db.query(SRCPeriodicExecution).join(SRCPeriodicTask)
    if allowed_project_ids:
        query = query.filter(
            or_(
                SRCPeriodicTask.project_id.in_(allowed_project_ids),
                SRCPeriodicTask.project_id.is_(None),
            )
        )
    else:
        query = query.filter(SRCPeriodicTask.project_id.is_(None))
    if status_filter:
        query = query.filter(func.lower(SRCPeriodicExecution.status).in_(status_filter))
    query = apply_time_filter(query, SRCPeriodicExecution.created_at, time_range)
    rows, collection_truncated = _capped_rows(
        query.order_by(
            SRCPeriodicExecution.created_at.desc(), SRCPeriodicExecution.id.desc()
        )
    )
    rows = [
        row
        for row in rows
        if row.task
        and (
            row.task.project_id in allowed_project_ids
            or row.task.project_id is None
            and (is_admin_user(user) or row.task.created_by == user.id)
        )
    ]

    execution_ids = [row.id for row in rows]
    finding_rows = (
        db.query(SRCReportFinding.periodic_execution_id, SRCReportFinding.severity)
        .filter(SRCReportFinding.periodic_execution_id.in_(execution_ids))
        .all()
        if execution_ids
        else []
    )
    by_execution: dict[int, list[str | None]] = defaultdict(list)
    for execution_id, severity in finding_rows:
        by_execution[execution_id].append(severity)

    project_ids_for_rows = [
        row.task.project_id for row in rows if row.task and row.task.project_id
    ]
    projects = project_lookup(db, project_ids_for_rows)
    groups = project_group_names(db, project_ids_for_rows)
    items = []
    for row in rows:
        counts = severity_counts(by_execution.get(row.id, []))
        if not _matches_severity(counts, severity_filter):
            continue
        task = row.task
        project = projects.get(task.project_id) if task else None
        items.append(
            {
                "task_ref": {"kind": "src_periodic_execution", "id": row.id},
                "kind": "src_periodic_execution",
                "id": row.id,
                "project_id": task.project_id if task else None,
                "project_name": project.name if project else None,
                "group_names": groups.get(task.project_id, []) if task else [],
                "title": _safe_text(
                    f"{task.name if task else 'SRC periodic'} execution #{row.id}"
                ),
                "status": row.status,
                "type": "src_periodic_execution",
                "mode": row.phase,
                "branch": None,
                "severity_counts": counts,
                "finding_count": sum(counts.values()),
                "started_at": iso(row.started_at),
                "completed_at": iso(row.completed_at),
                "created_at": iso(row.created_at),
                "duration_ms": None,
                "summary": {
                    "reports_fetched": row.reports_fetched,
                    "findings_parsed": row.findings_parsed,
                    "phase": row.phase,
                    "error_message": _safe_text(row.error_message, 240),
                },
            }
        )
    _mark_collection_truncated(items, collection_truncated)
    return items


def _batch_job_items(
    db,
    *,
    status_filter,
    severity_filter,
    time_range,
    project_query=None,
    project_ids=None,
    group_query=None,
    group_ids=None,
):
    if severity_filter:
        return []

    user = current_user(db)
    if not user or not _owner_domain_access(db, "projects"):
        return []

    query = db.query(BatchJob)
    if not is_admin_user(user):
        query = query.filter(BatchJob.created_by == user.id)
    if status_filter:
        query = query.filter(func.lower(BatchJob.status).in_(status_filter))
    query = apply_time_filter(query, BatchJob.created_at, time_range)
    rows, collection_truncated = _capped_rows(
        query.order_by(BatchJob.created_at.desc(), BatchJob.id.desc())
    )

    accessible_ids = set(
        _project_ids_for_filters(
            db,
            "projects",
            project_query=project_query,
            project_ids=project_ids,
            group_query=group_query,
            group_ids=group_ids,
        )
    )
    has_project_filter = bool(
        project_query or project_ids is not None or group_query or group_ids
    )
    if has_project_filter and not accessible_ids:
        return []

    items = []
    for row in rows:
        raw_items = parse_json(row.items, []) or []
        raw_items = raw_items if isinstance(raw_items, list) else []
        if has_project_filter:
            matched = False
            for item in raw_items:
                try:
                    item_project_id = int(item.get("project_id"))
                except (AttributeError, TypeError, ValueError):
                    item_project_id = None
                if item_project_id in accessible_ids:
                    matched = True
                    break
            if not matched:
                continue
        status_counts = _batch_item_counts(
            [item for item in raw_items if isinstance(item, dict)]
        )
        items.append(
            {
                "task_ref": {"kind": "batch_job", "id": row.id},
                "kind": "batch_job",
                "id": row.id,
                "project_id": None,
                "project_name": None,
                "group_names": [],
                "title": f"{row.job_type} batch #{row.id}",
                "status": row.status,
                "type": row.job_type,
                "mode": None,
                "branch": None,
                "severity_counts": severity_counts([]),
                "finding_count": 0,
                "started_at": None,
                "completed_at": iso(row.completed_at),
                "created_at": iso(row.created_at),
                "duration_ms": None,
                "summary": {
                    "total_count": row.total_count,
                    "success_count": row.success_count,
                    "failed_count": row.failed_count,
                    "concurrency": row.concurrency,
                    "item_status_counts": status_counts,
                    "failures": _redacted_batch_failures(raw_items, accessible_ids),
                },
            }
        )
    _mark_collection_truncated(items, collection_truncated)
    return items


@mcp.tool()
def list_security_tasks(
    kinds: list[str] | None = None,
    project_query: str | None = None,
    project_ids: list[int] | None = None,
    group_query: str | None = None,
    group_ids: list[int] | None = None,
    status: list[str] | str | None = None,
    severity: list[str] | str | None = None,
    source: list[str] | str | None = None,
    branch: str | None = None,
    time_range: dict | None = None,
    latest_only: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """List compact security tasks across scan, validation, SRC, and batch domains."""
    requested_limit = limit
    limit = safe_limit(limit, maximum=DOMAIN_COLLECTION_LIMIT)
    offset = safe_offset(offset)
    selected_kinds = [kind for kind in (kinds or DEFAULT_KINDS) if kind in KIND_MODULES]
    status_values = _status_filter(status)
    severity_values = normalize_severity_filter(severity)
    source_values = _source_filter(source)
    try:
        with db_session() as db:
            items: list[dict[str, Any]] = []
            if "scan" in selected_kinds:
                items.extend(
                    _scan_items(
                        db,
                        status_filter=status_values,
                        severity_filter=severity_values,
                        source_filter=source_values,
                        branch=branch,
                        time_range=time_range,
                        project_query=project_query,
                        project_ids=project_ids,
                        group_query=group_query,
                        group_ids=group_ids,
                    )
                )
            if "agent_scan" in selected_kinds:
                items.extend(
                    _agent_scan_items(
                        db,
                        status_filter=status_values,
                        severity_filter=severity_values,
                        source_filter=source_values,
                        time_range=time_range,
                    )
                )
            if "vuln_test" in selected_kinds:
                items.extend(
                    _vuln_test_items(
                        db,
                        status_filter=status_values,
                        severity_filter=severity_values,
                        source_filter=source_values,
                        deploy_ref=branch,
                        time_range=time_range,
                        project_query=project_query,
                        project_ids=project_ids,
                        group_query=group_query,
                        group_ids=group_ids,
                    )
                )
            if "src_report" in selected_kinds:
                items.extend(
                    _src_report_items(
                        db,
                        status_filter=status_values,
                        severity_filter=severity_values,
                        source_filter=source_values,
                        time_range=time_range,
                        project_query=project_query,
                        project_ids=project_ids,
                        group_query=group_query,
                        group_ids=group_ids,
                    )
                )
            if "src_periodic_task" in selected_kinds:
                items.extend(
                    _src_periodic_task_items(
                        db,
                        status_filter=status_values,
                        severity_filter=severity_values,
                        time_range=time_range,
                        project_query=project_query,
                        project_ids=project_ids,
                        group_query=group_query,
                        group_ids=group_ids,
                    )
                )
            if "src_periodic_execution" in selected_kinds:
                items.extend(
                    _src_periodic_execution_items(
                        db,
                        status_filter=status_values,
                        severity_filter=severity_values,
                        time_range=time_range,
                        project_query=project_query,
                        project_ids=project_ids,
                        group_query=group_query,
                        group_ids=group_ids,
                    )
                )
            if "batch_job" in selected_kinds:
                items.extend(
                    _batch_job_items(
                        db,
                        status_filter=status_values,
                        severity_filter=severity_values,
                        time_range=time_range,
                        project_query=project_query,
                        project_ids=project_ids,
                        group_query=group_query,
                        group_ids=group_ids,
                    )
                )

            items.sort(key=_created_sort_value, reverse=True)
            if latest_only:
                seen = set()
                latest = []
                for item in items:
                    key = (
                        item.get("kind"),
                        item.get("project_id"),
                        item.get("branch"),
                        item.get("type"),
                    )
                    if key in seen:
                        continue
                    seen.add(key)
                    latest.append(item)
                items = latest

            return _result_from_items(
                items,
                limit=limit,
                offset=offset,
                requested_limit=requested_limit,
            )
    except Exception as exc:
        return error_response(str(exc))


def _collect_security_task_items_for_summary(
    kinds=None,
    project_query=None,
    group_query=None,
    time_range=None,
) -> list[dict]:
    items: list[dict] = []
    offset = 0
    while True:
        result = list_security_tasks(
            kinds=kinds,
            project_query=project_query,
            group_query=group_query,
            time_range=time_range,
            limit=100,
            offset=offset,
        )
        if result.get("error"):
            return items
        page = list(result.get("items") or [])
        items.extend(page)
        if not result.get("truncated") or not page:
            return items
        offset += len(page)


@mcp.tool()
def get_security_task(
    kind: str,
    id: int,
    include_findings: bool = True,
    include_diagnostics: bool = False,
    finding_limit: int = 50,
) -> dict:
    """Get one security task/report by typed task reference."""
    if kind not in KIND_MODULES:
        return error_response(
            f"Unknown security task kind: {kind}", code="invalid_kind"
        )
    try:
        finding_limit = safe_limit(finding_limit, default=50, maximum=200)
        if kind == "agent_scan":
            return get_agent_scan_task(
                id,
                include_findings=include_findings,
                include_diagnostics=include_diagnostics,
                finding_limit=finding_limit,
            )
        if kind == "src_report":
            return get_src_report(
                id,
                include_findings=include_findings,
                finding_limit=finding_limit,
            )
        if kind == "vuln_test":
            return _get_vuln_test_task(
                id, include_findings=include_findings, finding_limit=finding_limit
            )
        if kind == "scan":
            return _get_scan_task(
                id, include_findings=include_findings, finding_limit=finding_limit
            )
        if kind == "src_periodic_task":
            return _get_src_periodic_task(id)
        if kind == "src_periodic_execution":
            return _get_src_periodic_execution(
                id, include_diagnostics=include_diagnostics
            )
        if kind == "batch_job":
            return _get_batch_job(id, include_diagnostics=include_diagnostics)
        return error_response(
            f"Unsupported security task kind: {kind}", code="invalid_kind"
        )
    except Exception as exc:
        return error_response(str(exc))


def _get_scan_task(id: int, include_findings: bool, finding_limit: int) -> dict:
    with db_session() as db:
        task = db.query(ScanTask).filter_by(id=id).first()
        if not task:
            return error_response("Scan task not found", code="not_found")
        if not _can_read_project_row(db, task.project_id, "scans"):
            return error_response("No access to this scan task", code="forbidden")
        project = db.query(Project).filter_by(id=task.project_id).first()
        rows = []
        if include_findings:
            rows = (
                db.query(ScanFinding)
                .filter_by(scan_task_id=task.id)
                .order_by(ScanFinding.id.asc())
                .limit(safe_limit(finding_limit, 50, 200))
                .all()
            )
        return {
            "task": {
                "kind": "scan",
                "id": task.id,
                "status": task.status,
                "type": task.scan_type,
                "mode": task.scan_mode,
                "branch": task.branch,
                "created_at": iso(task.created_at),
                "completed_at": iso(task.completed_at),
            },
            "project": _project_dict(project),
            "summary": _safe_json(parse_json(task.summary, {}) or {}),
            "findings": [
                {
                    "id": row.id,
                    "title": _safe_text(row.title),
                    "severity": (row.severity or "").lower(),
                    "source": row.source,
                    "status": row.status,
                    "file_path": _safe_path(row.file_path, 240),
                    "cwe_id": row.cwe_id,
                    "cve_id": row.cve_id,
                    "package_name": _safe_text(row.package_name, 160),
                    "package_version": row.package_version,
                }
                for row in rows
            ],
            "diagnostics": None,
            "links": {"ui_path": f"/scans/{task.id}"},
        }


def _get_vuln_test_task(id: int, include_findings: bool, finding_limit: int) -> dict:
    with db_session() as db:
        task = db.query(VulnTest).filter_by(id=id).first()
        if not task:
            return error_response("Vuln Test not found", code="not_found")
        if not _can_read_project_row(
            db, task.project_id, "vuln_tests", task.created_by
        ):
            return error_response("No access to this vuln test", code="forbidden")
        project = (
            db.query(Project).filter_by(id=task.project_id).first()
            if task.project_id
            else None
        )
        rows = []
        if include_findings:
            rows = (
                db.query(VulnTestFinding)
                .filter_by(vuln_test_id=task.id)
                .order_by(VulnTestFinding.id.asc())
                .limit(safe_limit(finding_limit, 50, 200))
                .all()
            )
        return {
            "task": {
                "kind": "vuln_test",
                "id": task.id,
                "status": task.status,
                "type": task.test_type,
                "mode": task.test_mode,
                "deploy_ref": task.deploy_ref,
                "created_at": iso(task.created_at),
                "completed_at": iso(task.completed_at),
            },
            "project": _project_dict(project),
            "summary": _safe_json(parse_json(task.summary, {}) or {}),
            "findings": [
                {
                    "id": row.id,
                    "title": _safe_text(row.title, 500),
                    "severity": (row.severity or "").lower(),
                    "category": row.category,
                    "description": _safe_text(row.description, 1000),
                    "verification_status": row.verification_status,
                    "verified": row.verified,
                    "cwe_id": row.cwe_id,
                    "cvss_score": row.cvss_score,
                }
                for row in rows
            ],
            "diagnostics": None,
            "links": {"ui_path": f"/vuln-tests/{task.id}"},
        }


def _get_src_periodic_task(id: int) -> dict:
    with db_session() as db:
        task = db.query(SRCPeriodicTask).filter_by(id=id).first()
        if not task:
            return error_response("SRC periodic task not found", code="not_found")
        if not _can_read_project_row(
            db, task.project_id, "src_reports", task.created_by
        ):
            return error_response(
                "No access to this SRC periodic task", code="forbidden"
            )
        project = (
            db.query(Project).filter_by(id=task.project_id).first()
            if task.project_id
            else None
        )
        latest_execution = (
            db.query(SRCPeriodicExecution)
            .filter_by(task_id=task.id)
            .order_by(
                SRCPeriodicExecution.created_at.desc(), SRCPeriodicExecution.id.desc()
            )
            .first()
        )
        return {
            "task": {
                "kind": "src_periodic_task",
                "id": task.id,
                "status": task.status,
                "type": task.source_kind,
                "mode": task.schedule_type,
                "created_at": iso(task.created_at),
                "updated_at": iso(task.updated_at),
            },
            "project": _project_dict(project),
            "summary": {
                "description": _safe_text(task.description, 1000),
                "schedule_type": task.schedule_type,
                "last_fetched_at": iso(task.last_fetched_at),
                "total_reports_processed": task.total_reports_processed,
                "approval_mode": task.approval_mode,
                "sync_mode": task.sync_mode,
                "mcp_profile": (
                    {
                        "id": task.mcp_credential_profile_id,
                        "server_name": task.mcp_server_name,
                    }
                    if task.source_kind == "mcp"
                    else None
                ),
                "recent_execution": (
                    {
                        "id": latest_execution.id,
                        "status": latest_execution.status,
                        "reports_fetched": latest_execution.reports_fetched,
                        "findings_parsed": latest_execution.findings_parsed,
                        "completed_at": iso(latest_execution.completed_at),
                    }
                    if latest_execution
                    else None
                ),
            },
            "findings": [],
            "diagnostics": None,
            "links": {"ui_path": f"/src-periodic-tasks/{task.id}"},
        }


def _get_src_periodic_execution(
    id: int,
    include_diagnostics: bool = False,
) -> dict:
    with db_session() as db:
        execution = db.query(SRCPeriodicExecution).filter_by(id=id).first()
        if not execution:
            return error_response("SRC periodic execution not found", code="not_found")
        task = execution.task
        if not task or not _can_read_project_row(
            db, task.project_id, "src_reports", task.created_by
        ):
            return error_response(
                "No access to this SRC periodic execution", code="forbidden"
            )
        project = (
            db.query(Project).filter_by(id=task.project_id).first()
            if task.project_id
            else None
        )
        return {
            "task": {
                "kind": "src_periodic_execution",
                "id": execution.id,
                "status": execution.status,
                "phase": execution.phase,
                "created_at": iso(execution.created_at),
                "completed_at": iso(execution.completed_at),
            },
            "project": _project_dict(project),
            "summary": {
                "task_id": task.id,
                "reports_fetched": execution.reports_fetched,
                "findings_parsed": execution.findings_parsed,
                "findings_verified": execution.findings_verified,
                "error_message": _safe_text(execution.error_message, 500),
            },
            "findings": [],
            "diagnostics": (
                _safe_json(execution.fetch_diagnostics) if include_diagnostics else None
            ),
            "links": {
                "ui_path": f"/src-periodic-tasks/{task.id}/executions/{execution.id}"
            },
        }


def _get_batch_job(id: int, include_diagnostics: bool = False) -> dict:
    with db_session() as db:
        job = db.query(BatchJob).filter_by(id=id).first()
        if not job:
            return error_response("Batch job not found", code="not_found")
        if not _owner_domain_access(db, "projects") or not can_read_owner_row(
            db, job.created_by, "projects"
        ):
            return error_response("No access to this batch job", code="forbidden")
        accessible_ids = set(_project_ids_for_module(db, "projects"))
        raw_items = parse_json(job.items, []) or []
        raw_items = raw_items if isinstance(raw_items, list) else []
        validation_errors = parse_json(job.validation_errors, []) or []
        return {
            "task": {
                "kind": "batch_job",
                "id": job.id,
                "status": job.status,
                "type": job.job_type,
                "created_at": iso(job.created_at),
                "completed_at": iso(job.completed_at),
            },
            "project": None,
            "summary": {
                "total_count": job.total_count,
                "success_count": job.success_count,
                "failed_count": job.failed_count,
                "concurrency": job.concurrency,
                "validation_errors": _safe_json(validation_errors),
                "item_status_counts": _batch_item_counts(
                    [item for item in raw_items if isinstance(item, dict)]
                ),
                "failures": _redacted_batch_failures(raw_items, accessible_ids),
            },
            "findings": [],
            "diagnostics": (
                {"items": _redacted_batch_failures(raw_items, accessible_ids)}
                if include_diagnostics
                else None
            ),
            "links": {"ui_path": f"/batch-jobs/{job.id}"},
        }


@mcp.tool()
def list_agent_scan_tasks(
    target_query: str | None = None,
    target_type: str | None = None,
    status: str | None = None,
    scan_mode: str | None = None,
    severity: str | None = None,
    time_range: dict | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    result = list_security_tasks(
        kinds=["agent_scan"],
        status=[status] if status else None,
        severity=[severity] if severity else None,
        time_range=time_range,
        limit=DOMAIN_COLLECTION_LIMIT,
        offset=0,
    )
    if result.get("error"):
        return result
    items = result["items"]
    if target_query:
        needle = target_query.lower()
        items = [item for item in items if needle in (item.get("title") or "").lower()]
    if target_type:
        items = [item for item in items if item.get("type") == target_type]
    if scan_mode:
        items = [item for item in items if item.get("mode") == scan_mode]
    return _paginate_wrapper_items(
        result,
        items,
        requested_limit=limit,
        offset=offset,
    )


@mcp.tool()
def get_agent_scan_task(
    task_id: int,
    include_findings: bool = True,
    include_diagnostics: bool = False,
    finding_limit: int = 50,
) -> dict:
    with db_session() as db:
        task = db.query(AgentScanTask).filter_by(id=task_id).first()
        if not task:
            return error_response("Agent Scan task not found", code="not_found")
        if not _owner_domain_access(db, "agent_scan") or not can_read_agent_task(
            db, task
        ):
            return error_response("No access to this Agent Scan task", code="forbidden")
        findings = []
        if include_findings:
            finding_query = db.query(AgentScanFinding).filter(
                AgentScanFinding.scan_task_id == task.id,
                AgentScanFinding.suppression_type.is_(None),
            )
            if task.current_run_id is not None:
                finding_query = finding_query.filter(
                    AgentScanFinding.scan_run_id == task.current_run_id
                )
            rows = (
                finding_query.order_by(AgentScanFinding.id.asc())
                .limit(safe_limit(finding_limit, 50, 200))
                .all()
            )
            findings = [
                {
                    "id": row.id,
                    "scan_run_id": row.scan_run_id,
                    "baseline_finding_id": row.baseline_finding_id,
                    "lifecycle_status": row.lifecycle_status,
                    "title": _safe_text(row.title),
                    "severity": (
                        (row.effective_severity or row.severity or "").lower()
                    ),
                    "original_severity": (
                        (row.original_severity or row.severity or "").lower()
                    ),
                    "effective_severity": (
                        (row.effective_severity or row.severity or "").lower()
                    ),
                    "source": row.source,
                    "category": row.category,
                    "rule_id": row.rule_id,
                    "status": row.status,
                    "file_path": _safe_path(row.file_path, 240),
                    "description": _safe_text(row.description, 1000),
                    "recommendation": _safe_text(row.recommendation, 1000),
                    "sandbox_verified": row.sandbox_verified,
                    "ai_verdict": row.ai_verdict,
                    "active_risk": is_active_agent_scan_finding(row),
                }
                for row in rows
            ]
        summary = task.summary if isinstance(task.summary, dict) else {}
        sandbox_result = (
            task.sandbox_result if isinstance(task.sandbox_result, dict) else {}
        )
        return {
            "task": {
                "kind": "agent_scan",
                "id": task.id,
                "status": task.status,
                "target_type": task.target_type,
                "scan_mode": task.scan_mode,
                "target_name": _safe_text(task.target.name) if task.target else None,
                "trust_score": task.trust_score,
                "sandbox_status": task.sandbox_status,
                "created_at": iso(task.created_at),
                "completed_at": iso(task.completed_at),
            },
            "project": None,
            "summary": {
                "summary": _safe_json(summary),
                "coverage_summary": _safe_json(summary.get("coverage_summary")),
                "checklist": _safe_json(task.checklist or {}),
                "sandbox": {
                    "enabled": task.sandbox_enabled,
                    "status": task.sandbox_status,
                    "risk_score": sandbox_result.get("risk_score"),
                    "behavior_counts": _safe_json(
                        sandbox_result.get("behavior_counts")
                    ),
                },
            },
            "findings": findings,
            "diagnostics": (
                _safe_json(task.sandbox_result) if include_diagnostics else None
            ),
            "links": {"ui_path": f"/agent-scan/{task.id}"},
        }


@mcp.tool()
def list_vuln_tests(
    project_query: str | None = None,
    group_query: str | None = None,
    test_type: str | None = None,
    test_mode: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    verification_status: str | None = None,
    time_range: dict | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    result = list_security_tasks(
        kinds=["vuln_test"],
        project_query=project_query,
        group_query=group_query,
        status=[status] if status else None,
        severity=[severity] if severity else None,
        time_range=time_range,
        limit=DOMAIN_COLLECTION_LIMIT,
        offset=0,
    )
    if result.get("error"):
        return result
    items = result["items"]
    if test_type:
        items = [item for item in items if item.get("type") == test_type]
    if test_mode:
        items = [item for item in items if item.get("mode") == test_mode]
    if verification_status:
        candidate_ids = [item["id"] for item in items]
        if not candidate_ids:
            return _paginate_wrapper_items(
                result,
                [],
                requested_limit=limit,
                offset=offset,
            )
        with db_session() as db:
            matching_ids = {
                row.vuln_test_id
                for row in db.query(VulnTestFinding.vuln_test_id)
                .filter(
                    VulnTestFinding.vuln_test_id.in_(candidate_ids),
                    VulnTestFinding.verification_status == verification_status,
                )
                .all()
            }
        items = [item for item in items if item.get("id") in matching_ids]
    return _paginate_wrapper_items(
        result,
        items,
        requested_limit=limit,
        offset=offset,
    )


@mcp.tool()
def list_src_reports(
    project_query: str | None = None,
    group_query: str | None = None,
    external_id: str | None = None,
    external_state: str | None = None,
    external_state_group: str | None = None,
    liansec_status: str | None = None,
    display_severity: str | None = None,
    dedup_status: str | None = None,
    source_type: str | None = None,
    query: str | None = None,
    time_range: dict | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    result = list_security_tasks(
        kinds=["src_report"],
        project_query=project_query,
        group_query=group_query,
        severity=[display_severity] if display_severity else None,
        time_range=time_range,
        limit=DOMAIN_COLLECTION_LIMIT,
        offset=0,
    )
    if result.get("error"):
        return result
    items = result["items"]
    if external_id:
        items = [item for item in items if item.get("external_id") == external_id]
    if external_state:
        items = [item for item in items if item.get("external_state") == external_state]
    if external_state_group:
        items = [
            item
            for item in items
            if item.get("external_state_group") == external_state_group
        ]
    if liansec_status:
        items = [item for item in items if item.get("status") == liansec_status]
    if source_type:
        items = [item for item in items if item.get("type") == source_type]
    if query:
        needle = query.lower()
        items = [
            item
            for item in items
            if needle
            in " ".join(
                [
                    str(item.get("title") or ""),
                    str(item.get("external_id") or ""),
                    str(item.get("summary") or ""),
                ]
            ).lower()
        ]
    if dedup_status:
        candidate_ids = [item["id"] for item in items]
        if not candidate_ids:
            return _paginate_wrapper_items(
                result,
                [],
                requested_limit=limit,
                offset=offset,
            )
        with db_session() as db:
            matching_ids = {
                row.report_id
                for row in db.query(SRCReportFinding.report_id)
                .filter(
                    SRCReportFinding.report_id.in_(candidate_ids),
                    SRCReportFinding.dedup_status == dedup_status,
                )
                .all()
            }
        items = [item for item in items if item.get("id") in matching_ids]
    return _paginate_wrapper_items(
        result,
        items,
        requested_limit=limit,
        offset=offset,
    )


@mcp.tool()
def get_src_report(
    report_id: int,
    include_findings: bool = True,
    finding_limit: int = 50,
) -> dict:
    with db_session() as db:
        report = db.query(SRCReport).filter_by(id=report_id).first()
        if not report:
            return error_response("SRC report not found", code="not_found")
        if not _can_read_project_row(
            db, report.project_id, "src_reports", report.created_by
        ):
            return error_response("No access to this SRC report", code="forbidden")
        project = (
            db.query(Project).filter_by(id=report.project_id).first()
            if report.project_id
            else None
        )
        rows = []
        if include_findings:
            rows = (
                db.query(SRCReportFinding)
                .filter_by(report_id=report.id)
                .order_by(SRCReportFinding.id.asc())
                .limit(safe_limit(finding_limit, 50, 200))
                .all()
            )
        return {
            "task": {
                "kind": "src_report",
                "id": report.id,
                "status": report.liansec_status or report.parse_status,
                "external_id": report.external_id,
                "external_title": _safe_text(report.external_title, 500),
                "external_state": report.external_state,
                "external_state_group": report.external_state_group,
                "external_severity": report.external_severity,
                "liansec_status": report.liansec_status,
                "display_severity": report.display_severity,
                "display_severity_source": report.display_severity_source,
                "source_type": report.source_type,
                "is_new": report.is_new,
                "created_at": iso(report.created_at),
                "submitted_at": iso(report.submitted_at),
                "last_seen_at": iso(report.last_seen_at),
            },
            "project": _project_dict(project),
            "summary": {
                "finding_count": report.findings_count,
                "parse_status": report.parse_status,
                "raw_text_excerpt": _safe_text(report.raw_text, 2000),
                "external_metadata": _safe_json(report.external_raw_metadata),
                "duplicate_summary": {
                    "duplicate_findings": sum(
                        1 for row in rows if row.dedup_status in ("重复", "duplicate")
                    ),
                    "unique_findings": sum(
                        1 for row in rows if row.dedup_status not in ("重复", "duplicate")
                    ),
                },
            },
            "findings": [
                {
                    "id": row.id,
                    "title": _safe_text(row.title, 500),
                    "severity": (row.severity or "").lower(),
                    "vuln_type": row.vuln_type,
                    "target_url": _safe_path(row.target_url, 500),
                    "review_status": row.review_status,
                    "verify_result": row.verify_result,
                    "liansec_finding_status": row.liansec_finding_status,
                    "dedup_status": row.dedup_status,
                    "dedup_of_external_id": row.dedup_of_external_id,
                    "periodic_status": row.periodic_status,
                    "vuln_test_id": row.vuln_test_id,
                    "bounty_amount": (
                        float(row.bounty_amount)
                        if row.bounty_amount is not None
                        else None
                    ),
                    "latest_bounty_evaluation_id": row.latest_bounty_evaluation_id,
                    "description": _safe_text(row.description, 1000),
                }
                for row in rows
            ],
            "diagnostics": None,
            "links": {"ui_path": f"/src-reports/{report.id}"},
        }


@mcp.tool()
def list_src_periodic_tasks(
    project_query: str | None = None,
    group_query: str | None = None,
    status: str | None = None,
    source_kind: str | None = None,
    severity: str | None = None,
    time_range: dict | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    result = list_security_tasks(
        kinds=["src_periodic_task"],
        project_query=project_query,
        group_query=group_query,
        status=[status] if status else None,
        severity=[severity] if severity else None,
        time_range=time_range,
        limit=DOMAIN_COLLECTION_LIMIT,
        offset=0,
    )
    if result.get("error"):
        return result
    items = result["items"]
    if source_kind:
        items = [item for item in items if item.get("type") == source_kind]
    return _paginate_wrapper_items(
        result,
        items,
        requested_limit=limit,
        offset=offset,
    )


@mcp.tool()
def list_batch_jobs(
    status: str | None = None,
    job_type: str | None = None,
    project_query: str | None = None,
    group_query: str | None = None,
    time_range: dict | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    result = list_security_tasks(
        kinds=["batch_job"],
        project_query=project_query,
        group_query=group_query,
        status=[status] if status else None,
        time_range=time_range,
        limit=DOMAIN_COLLECTION_LIMIT,
        offset=0,
    )
    if result.get("error"):
        return result
    items = result["items"]
    if job_type:
        items = [item for item in items if item.get("type") == job_type]
    return _paginate_wrapper_items(
        result,
        items,
        requested_limit=limit,
        offset=offset,
    )


@mcp.tool()
def security_task_health_summary(
    kinds: list[str] | None = None,
    project_query: str | None = None,
    group_query: str | None = None,
    time_range: dict | None = None,
    group_by: str = "kind",
) -> dict:
    """Summarize cross-domain security task health for accessible records."""
    items = _collect_security_task_items_for_summary(
        kinds=kinds,
        project_query=project_query,
        group_query=group_query,
        time_range=time_range,
    )
    buckets: dict[str, dict[str, Any]] = {}
    for item in items:
        if group_by == "project":
            key = item.get("project_name") or "unbound"
        elif group_by == "day":
            key = (item.get("completed_at") or item.get("created_at") or "unknown")[:10]
        elif group_by == "status":
            key = item.get("status") or "unknown"
        elif group_by == "group":
            names = item.get("group_names") or ["ungrouped"]
            key = names[0] if names else "ungrouped"
        else:
            key = item.get("kind") or "unknown"
        bucket = buckets.setdefault(
            key,
            {
                "key": key,
                "total": 0,
                "pending": 0,
                "running": 0,
                "completed": 0,
                "failed": 0,
                "cancelled": 0,
                "warning": 0,
                "status_counts": {},
                "severity_counts": severity_counts([]),
                "durations_ms": [],
                "recent_failures": [],
            },
        )
        bucket["total"] += 1
        status_value = str(item.get("status") or "unknown").lower()
        bucket["status_counts"][status_value] = (
            bucket["status_counts"].get(status_value, 0) + 1
        )
        if status_value in ("pending", "running", "completed", "failed", "cancelled"):
            bucket[status_value] += 1
        if status_value in (
            "completed_partial",
            "partial_failure",
            "completed_with_warn",
        ):
            bucket["warning"] += 1
        for severity, count in (item.get("severity_counts") or {}).items():
            if severity in bucket["severity_counts"]:
                bucket["severity_counts"][severity] += int(count or 0)
        if item.get("duration_ms") is not None:
            bucket["durations_ms"].append(int(item["duration_ms"]))
        if status_value == "failed" and len(bucket["recent_failures"]) < 5:
            bucket["recent_failures"].append(
                {
                    "task_ref": item.get("task_ref"),
                    "title": item.get("title"),
                    "summary": item.get("summary"),
                }
            )

    groups = []
    for bucket in buckets.values():
        durations = sorted(bucket.pop("durations_ms"))
        if durations:
            bucket["avg_duration_ms"] = int(sum(durations) / len(durations))
            p95_index = min(len(durations) - 1, int(round((len(durations) - 1) * 0.95)))
            bucket["p95_duration_ms"] = durations[p95_index]
        else:
            bucket["avg_duration_ms"] = None
            bucket["p95_duration_ms"] = None
        groups.append(bucket)
    return {
        "group_by": group_by,
        "total": len(items),
        "groups": sorted(groups, key=lambda row: row["total"], reverse=True),
        "source": "list_security_tasks",
        "status_counts": _item_status_counts(items),
    }
