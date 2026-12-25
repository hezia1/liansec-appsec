"""Generic HTML report sharing service."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import secrets
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from sqlalchemy.orm import Session

from backend.agent_scan.models import AgentScanTask
from backend.db.models import (
    Project,
    ProjectVulnerability,
    ProjectSBOM,
    ReportShare,
    SBOMComponent,
    SCAVulnerability,
    ScanFinding,
    ScanTask,
    User,
    VulnTest,
    VulnTestFinding,
)
from backend.services.agent_scan_vault import AgentScanVaultError, _vault_fernet
from backend.core.redact import redact_text
from backend.services.mcd_license_policy import classify_mcd_license_entries
from backend.services.sca_license_semantics import (
    bounded_license_projection,
    get_license_budgets,
)
from backend.services.sbom_service import _component_display_version, get_latest_sbom, sbom_status

FINISHED_STATUSES = {"completed", "completed_partial", "failed", "cancelled", "timeout"}
REPORTABLE_STATUSES = {"completed", "completed_partial"}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")
SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}


@dataclass(frozen=True)
class ReportTarget:
    report_type: str
    resource_id: int
    project_id: int | None
    project_name: str
    branch: str | None
    status: str
    completed_at: datetime | None
    title: str


@dataclass(frozen=True)
class ReportFilters:
    severities: tuple[str, ...] = ()

    @property
    def active(self) -> bool:
        return bool(self.severities)

    def as_payload(self) -> dict[str, list[str]]:
        return {"severities": list(self.severities)}


def _split_severity_values(values: Any) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        return [part.strip() for part in values.split(",") if part.strip()]
    if isinstance(values, (list, tuple, set)):
        parts: list[str] = []
        for value in values:
            parts.extend(_split_severity_values(value))
        return parts
    return [str(values).strip()] if str(values).strip() else []


def _normalize_severity(value: Any) -> str:
    severity = str(value).strip().lower()
    if severity not in SEVERITY_RANK:
        raise HTTPException(status_code=400, detail=f"Invalid severity: {value}")
    return severity


def normalize_report_filters(severities: Any = None) -> ReportFilters:
    seen: set[str] = set()
    normalized: list[str] = []
    for value in _split_severity_values(severities):
        severity = _normalize_severity(value)
        if severity in seen:
            continue
        seen.add(severity)
        normalized.append(severity)
    normalized.sort(key=lambda severity: SEVERITY_RANK[severity])
    return ReportFilters(severities=tuple(normalized))


def canonicalize_report_filters(filters: ReportFilters) -> str | None:
    if not filters.active:
        return None
    return json.dumps(filters.as_payload(), ensure_ascii=False, separators=(",", ":"))


def parse_report_filters(raw_filters: Any = None) -> ReportFilters:
    if isinstance(raw_filters, ReportFilters):
        return raw_filters
    if raw_filters is None:
        return ReportFilters()
    if isinstance(raw_filters, str):
        stripped = raw_filters.strip()
        if not stripped:
            return ReportFilters()
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return normalize_report_filters(stripped)
        return parse_report_filters(parsed)
    if isinstance(raw_filters, dict):
        return normalize_report_filters(raw_filters.get("severities"))
    return normalize_report_filters(raw_filters)


def _item_severity(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    value = item.get("effective_severity") or item.get("severity")
    if value is None:
        value = item.get("highest_severity")
    # SBOM component rows use a contextual "highest" column; it is not a
    # vulnerability severity signal and must not drive report filtering.
    if value is None:
        return None
    try:
        return _normalize_severity(value)
    except HTTPException:
        return "unknown"


def _has_filterable_severity(item: Any) -> bool:
    return isinstance(item, dict) and (
        item.get("severity") is not None
        or item.get("highest_severity") is not None
    )


def _severity_sort_key(item: Any) -> tuple[int, str]:
    severity = _item_severity(item) or "unknown"
    title = ""
    if isinstance(item, dict):
        title = str(item.get("title") or item.get("name") or "")
    return SEVERITY_RANK.get(severity, SEVERITY_RANK["unknown"]), title


def _filter_rows_by_severity(rows: Any, filters: ReportFilters) -> Any:
    if not filters.active or not isinstance(rows, list):
        return rows
    if not any(_has_filterable_severity(row) for row in rows):
        return rows
    allowed = set(filters.severities)
    filtered = [
        row
        for row in rows
        if _item_severity(row) in allowed
    ]
    return sorted(filtered, key=_severity_sort_key)


def _filter_section_items_by_severity(items: Any, filters: ReportFilters) -> Any:
    if not filters.active or not isinstance(items, dict) or not items:
        return items

    normalized_keys: dict[Any, str] = {}
    for key in items:
        try:
            normalized_keys[key] = _normalize_severity(key)
        except HTTPException:
            return items

    allowed = set(filters.severities)
    return {
        key: value
        for key, value in items.items()
        if normalized_keys[key] in allowed
    }


SUMMARY_FILTERED_COUNT_KEYS = {
    "finding 数",
    "未标误报记录",
    "已标误报",
    "未标误报的 critical/high",
    "finding count",
    "findings",
    "漏洞数",
    "漏洞总数",
    "critical/high",
    "open",
    "fixed",
    "suppressed",
    "accepted risk",
    "accepted_risk",
    "false positive",
    "false_positive",
    "信任分",
    "trust score",
    "trust_score",
}


def _is_filtered_summary_count_key(key: Any) -> bool:
    return str(key).strip().lower() in SUMMARY_FILTERED_COUNT_KEYS


def _is_derived_count_section(section: dict[str, Any]) -> bool:
    title = str(section.get("title") or "").strip().lower()
    return any(
        marker in title
        for marker in ("分布", "summary", "摘要", "status distribution")
    )


def _is_status_count_section(section: dict[str, Any]) -> bool:
    title = str(section.get("title") or "").strip().lower()
    return "状态分布" in title or "status distribution" in title


def _sanitize_filtered_summary(
    summary: Any,
    filtered_count: int,
) -> dict[str, Any]:
    if not isinstance(summary, dict):
        summary = {}
    sanitized = {
        key: value
        for key, value in summary.items()
        if not _is_filtered_summary_count_key(key) and not str(key).startswith("分类 · ")
    }
    sanitized["Filtered Findings"] = filtered_count
    return sanitized


def _filter_summary(filters: ReportFilters) -> str:
    labels = ", ".join(severity.title() for severity in filters.severities)
    return f"Showing {labels} findings" if labels else ""


def filter_and_sort_report_payload(
    payload: dict[str, Any],
    filters: ReportFilters,
) -> dict[str, Any]:
    payload = deepcopy(payload)
    payload["filters"] = filters.as_payload()
    if not filters.active:
        return payload

    findings = payload.get("findings")
    filtered_findings = _filter_rows_by_severity(findings, filters)
    if isinstance(filtered_findings, list):
        payload["findings"] = filtered_findings

    tables = payload.get("tables")
    if isinstance(tables, list):
        for table in tables:
            if isinstance(table, dict):
                table["rows"] = _filter_rows_by_severity(table.get("rows"), filters)

    sections = payload.get("sections")
    if isinstance(sections, list):
        filtered_sections = []
        for section in sections:
            if isinstance(section, dict):
                if _is_status_count_section(section) or (payload.get("report_type")=="project_vuln" and section.get("title")=="风险分布"):
                    continue
                section["items"] = _filter_section_items_by_severity(
                    section.get("items"),
                    filters,
                )
                if isinstance(section["items"], dict) and _is_derived_count_section(section):
                    section["items"] = {
                        key: value
                        for key, value in section["items"].items()
                        if not _is_filtered_summary_count_key(key)
                    }
                    if not section["items"]:
                        continue
                filtered_sections.append(section)
            else:
                filtered_sections.append(section)
        payload["sections"] = filtered_sections

    payload["summary"] = _sanitize_filtered_summary(
        payload.get("summary"),
        len(payload.get("findings") or []),
    )
    payload["filter_summary"] = _filter_summary(filters)
    return payload


def hash_report_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _encrypt_token(token: str) -> str:
    return _vault_fernet().encrypt(token.encode("utf-8")).decode("utf-8")


def _decrypt_token(ciphertext: str) -> str:
    return _vault_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def _project(db: Session, project_id: int | None) -> Project | None:
    if project_id is None:
        return None
    return db.query(Project).filter(Project.id == project_id).first()


def _require_sbom_access(db: Session, user: User, sbom: ProjectSBOM) -> None:
    from backend.api.scans import _require_active_project, _require_scan_read_access, _scan_project_ids

    if sbom.project_id is None:
        task = db.get(ScanTask, sbom.scan_task_id) if sbom.scan_task_id else None
        if not task or task.project_id is not None:
            raise HTTPException(404, "Standalone scan not found")
        _require_scan_read_access(db, user, task)
        return

    _require_active_project(db, sbom.project_id)
    if sbom.project_id not in _scan_project_ids(db, user):
        raise HTTPException(status_code=403, detail="No access to this project")


def _scan_label(task):
    return {"container_iac": "容器与 IaC", "both": "SAST / SCA"}.get(task.scan_type, "SAST")


def resolve_report_target(
    db: Session,
    user: User | None,
    report_type: str,
    resource_id: int | None,
    project_id: int | None,
    branch: str | None,
) -> ReportTarget:
    """Resolve user-facing report inputs to a canonical share target."""
    from backend.agent_scan.router import _check_task_owner
    from backend.api.scans import _public_scan_type, _require_scan_read_access
    from backend.services.historical_pentest_access import _check_vuln_test_access

    if report_type == "scan":
        if resource_id is None:
            raise HTTPException(status_code=400, detail="resource_id is required for scan reports")
        task = db.query(ScanTask).filter(ScanTask.id == resource_id).first()
        if not task:
            raise HTTPException(status_code=404, detail="Scan task not found")
        if user is not None:
            _require_scan_read_access(db, user, task)
        if _public_scan_type(task) == "sca":
            candidates = db.query(ProjectSBOM).filter_by(project_id=task.project_id)
            sbom = candidates.filter_by(scan_task_id=task.id).order_by(ProjectSBOM.id.desc()).first()
            if sbom is None and task.scan_mode == "sca_denoise" and task.project_id is not None:
                input_id = _json_dict(task.summary).get("sbom_id")
                if type(input_id) is int:
                    sbom = candidates.filter_by(id=input_id).first()
            if not sbom:
                raise HTTPException(status_code=404, detail="SBOM report not found for SCA scan")
            project = _project(db, sbom.project_id)
            return ReportTarget(
                "sbom",
                sbom.id,
                sbom.project_id,
                project.name if project else "",
                sbom.branch,
                sbom_status(db, sbom)[0],
                sbom.generated_at,
                "SCA/SBOM Report",
            )
        project = _project(db, task.project_id)
        return ReportTarget(
            "scan",
            task.id,
            task.project_id,
            project.name if project else "",
            task.branch,
            task.status,
            task.completed_at,
            f"{_scan_label(task)} Scan Report",
        )

    if report_type == "sbom":
        if resource_id is None and project_id is None:
            raise HTTPException(400, "An SBOM ID or project ID is required")
        sbom = (
            db.query(ProjectSBOM).filter(ProjectSBOM.id == resource_id).first()
            if resource_id
            else get_latest_sbom(db, project_id, branch=branch)
        )
        if not sbom:
            raise HTTPException(status_code=404, detail="SBOM report not found")
        if user is not None:
            _require_sbom_access(db, user, sbom)
        project = _project(db, sbom.project_id)
        return ReportTarget(
            "sbom",
            sbom.id,
            sbom.project_id,
            project.name if project else "",
            sbom.branch,
            sbom_status(db, sbom)[0],
            sbom.generated_at,
            "SCA/SBOM Report",
        )

    if report_type == "vuln_test":
        if resource_id is None:
            raise HTTPException(status_code=400, detail="resource_id is required for vuln_test reports")
        test = db.query(VulnTest).filter(VulnTest.id == resource_id).first()
        if not test:
            raise HTTPException(status_code=404, detail="VulnTest report not found")
        if user is not None:
            _check_vuln_test_access(db, user, test)
        project = _project(db, test.project_id)
        return ReportTarget(
            "vuln_test",
            test.id,
            test.project_id,
            project.name if project else "",
            None,
            test.status,
            test.completed_at,
            "VulnTest Report",
        )

    if report_type == "project_vuln":
        if project_id is None and resource_id is None:
            raise HTTPException(status_code=400, detail="project_id is required for project_vuln reports")
        resolved_project_id = project_id if project_id is not None else resource_id
        project = _project(db, resolved_project_id)
        if not project:
            raise HTTPException(status_code=404, detail="Project not found")
        if user is not None:
            from backend.api.scans import _require_active_project, _scan_project_ids

            _require_active_project(db, project.id)
            if project.id not in _scan_project_ids(db, user):
                raise HTTPException(status_code=403, detail="No access to this project")
        report_branch = branch or "main"
        latest = (
            db.query(ProjectVulnerability)
            .filter_by(project_id=project.id, branch=report_branch)
            .order_by(ProjectVulnerability.last_seen_at.desc().nullslast(), ProjectVulnerability.id.desc())
            .first()
        )
        return ReportTarget(
            "project_vuln",
            project.id,
            project.id,
            project.name,
            report_branch,
            "completed",
            latest.last_seen_at if latest else None,
            "Project Vulnerability Management Report",
        )

    if report_type == "agent_scan":
        if resource_id is None:
            raise HTTPException(status_code=400, detail="resource_id is required for agent_scan reports")
        task = db.query(AgentScanTask).filter(AgentScanTask.id == resource_id).first()
        if not task:
            raise HTTPException(status_code=404, detail="Agent Scan task not found")
        if user is not None:
            _check_task_owner(task, user, db)
        return ReportTarget(
            "agent_scan",
            task.id,
            None,
            "",
            None,
            task.status,
            task.completed_at,
            "Agent Scan Report",
        )

    raise HTTPException(status_code=400, detail=f"Unsupported report_type: {report_type}")


def get_or_create_report_share(
    db: Session,
    target: ReportTarget,
    user_id: int | None,
    base_url: str,
    filters: ReportFilters | None = None,
) -> tuple[ReportShare, str, bool]:
    if target.status not in FINISHED_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="Report sharing is available after the task finishes",
        )
    filters = filters or ReportFilters()
    filters_json = canonicalize_report_filters(filters)
    existing_shares = (
        db.query(ReportShare)
        .filter(
            ReportShare.report_type == target.report_type,
            ReportShare.resource_id == target.resource_id,
            ReportShare.branch == target.branch,
            ReportShare.filters_json == filters_json,
            ReportShare.revoked_at.is_(None),
        )
        .order_by(ReportShare.created_at.desc(), ReportShare.id.desc())
        .all()
    )
    for existing in existing_shares:
        try:
            token = _decrypt_token(existing.token_ciphertext)
        except AgentScanVaultError:
            raise
        except (InvalidToken, ValueError):
            # Public lookup uses token_hash, so do not revoke old permanent
            # links just because the reusable ciphertext is unreadable.
            continue
        return existing, _public_report_url(base_url, token), True

    token = secrets.token_urlsafe(32)
    share = ReportShare(
        report_type=target.report_type,
        resource_id=target.resource_id,
        project_id=target.project_id,
        branch=target.branch,
        token_hash=hash_report_token(token),
        token_ciphertext=_encrypt_token(token),
        created_by=user_id,
        filters_json=filters_json,
    )
    db.add(share)
    db.commit()
    db.refresh(share)
    return share, _public_report_url(base_url, token), False


def _public_report_url(base_url: str, token: str) -> str:
    return f"{base_url.rstrip('/')}/api/report-shares/public/{token}"


def find_valid_report_share(db: Session, token: str) -> ReportShare | None:
    return (
        db.query(ReportShare)
        .filter(
            ReportShare.token_hash == hash_report_token(token),
            ReportShare.revoked_at.is_(None),
        )
        .first()
    )


def mark_share_accessed(db: Session, share: ReportShare) -> None:
    share.access_count = (share.access_count or 0) + 1
    share.last_accessed_at = datetime.utcnow()
    db.add(share)


def build_batch_share_rows(
    db: Session,
    user: User,
    items: list[dict[str, Any]],
    base_url: str,
) -> list[dict[str, str]]:
    target_filters = [
        (
            resolve_report_target(
                db,
                user,
                item.get("report_type"),
                item.get("resource_id"),
                item.get("project_id"),
                item.get("branch"),
            ),
            normalize_report_filters(item.get("severities")),
        )
        for item in items
    ]
    latest: dict[
        tuple[int | str | None, str | None, str | None],
        tuple[ReportTarget, ReportFilters],
    ] = {}
    for target, filters in target_filters:
        if target.status not in REPORTABLE_STATUSES:
            continue
        if target.report_type in {"scan", "sbom"}:
            scope: int | str | None = (
                target.project_id
                if target.project_id is not None
                else f"resource:{target.resource_id}"
            )
            key = (
                scope,
                target.branch,
                canonicalize_report_filters(filters),
            )
        else:
            key = (
                f"{target.report_type}:{target.resource_id}",
                target.branch,
                canonicalize_report_filters(filters),
            )
        current = latest.get(key)
        if current is None or (
            (target.completed_at or datetime.min)
            > (current[0].completed_at or datetime.min)
        ):
            latest[key] = (target, filters)

    rows: list[dict[str, str]] = []
    for target, filters in latest.values():
        _, url, _ = get_or_create_report_share(
            db,
            target,
            getattr(user, "id", None),
            base_url,
            filters,
        )
        rows.append({
            "report_type": target.report_type,
            "resource_id": str(target.resource_id),
            "project_id": (
                ""
                if target.project_id is None
                else str(target.project_id)
            ),
            "project_name": target.project_name,
            "branch": target.branch or "",
            "status": target.status,
            "completed_at": (
                target.completed_at.isoformat()
                if target.completed_at
                else ""
            ),
            "severities": (
                ",".join(filters.severities)
                if filters.severities
                else "all"
            ),
            "share_url": url,
        })
    return rows


def rows_to_csv(rows: list[dict[str, str]]) -> str:
    output = io.StringIO()
    fieldnames = [
        "report_type",
        "resource_id",
        "project_id",
        "project_name",
        "branch",
        "status",
        "completed_at",
        "severities",
        "share_url",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(
        {
            key: _csv_safe_cell(value)
            for key, value in row.items()
        }
        for row in rows
    )
    return output.getvalue()


def _csv_safe_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return f"'{text}"
    return text


def _location(finding: Any) -> str:
    file_path = getattr(finding, "file_path", None) or getattr(finding, "location", None) or ""
    line = getattr(finding, "line_number", None)
    return f"{file_path}:{line}" if file_path and line else file_path


def _json_dict(raw: str | dict | None) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _json_list(raw: str | list | None) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return []
    return parsed if isinstance(parsed, list) else []


def _safe(value: Any) -> str:
    return redact_text("" if value is None else str(value))


def _safe_json(value: Any) -> str:
    if isinstance(value, str):
        return _safe(value)
    return _safe(json.dumps(value, ensure_ascii=False, indent=2))


def _safe_dt(value: datetime | None) -> str:
    return _safe(value.isoformat() if value else "-")


def _component_display(component: SBOMComponent | None) -> tuple[str, str, str]:
    if not component:
        return "?", "?", ""
    version = _component_display_version(component.version, component.purl)
    return component.name or "?", version or "", component.purl or ""


def _add_detail(details: list[dict[str, Any]], title: str, value: Any, *, kind: str = "text") -> None:
    if value is None or value == "" or value == [] or value == {}:
        return
    details.append({"title": title, "content": _safe_json(value), "kind": kind})


def _fix_code_blocks(raw: dict[str, Any]) -> list[dict[str, Any]]:
    from backend.services.sast_finding_contract import canonicalize_finding
    example = canonicalize_finding(raw).get("fix_code_example")
    if not isinstance(example, dict):
        return []
    language = _safe(example.get("language") or "")
    blocks: list[dict[str, Any]] = []
    if example.get("before"):
        blocks.append({
            "title": "修复前代码",
            "language": language,
            "content": _safe(example.get("before")),
        })
    if example.get("after"):
        blocks.append({
            "title": "修复后代码",
            "language": language,
            "content": _safe(example.get("after")),
        })
    if example.get("notes"):
        blocks.append({
            "title": "修复说明",
            "language": "",
            "content": _safe(example.get("notes")),
        })
    return blocks


def _finding_detail_blocks(raw: dict[str, Any]) -> list[dict[str, Any]]:
    details: list[dict[str, Any]] = []
    for key, title in (
        ("data_flow", "Data Flow / 数据流"),
        ("attack_scenario", "Attack Scenario / 攻击场景"),
        ("reachability", "Reachability / 可达性"),
        ("defense_analysis", "Defense Analysis / 防护分析"),
        ("fix_strategy", "Fix Strategy / 修复策略"),
        ("validation_steps", "Validation Steps / 验证步骤"),
        ("verification_steps", "Verification Steps / 验证步骤"),
        ("acceptance_criteria", "Acceptance Criteria / 验收标准"),
        ("evidence", "Evidence / 证据"),
        ("references", "References / 参考资料"),
    ):
        _add_detail(details, title, raw.get(key), kind="json" if isinstance(raw.get(key), (dict, list)) else "text")
    return details


def _marked_fp(finding):
    return bool(finding.is_fp or str(finding.status or "").strip().lower() == "false_positive")


def _is_fixed_scan_finding(finding: ScanFinding) -> bool:
    if str(finding.status or "").strip().lower() == "fixed":
        return True
    if str(finding.source or "").strip().lower() != "retest":
        return False
    raw = _json_dict(finding.raw_json)
    return str(raw.get("lifecycle_status") or "").strip().lower() == "fixed"


def _scan_payload(db: Session, target: ReportTarget) -> dict[str, Any]:
    from backend.services.audit_report_scope import audit_scope_sections, scan_skill_sections
    task = db.query(ScanTask).filter(ScanTask.id == target.resource_id).one()
    scan_summary = _json_dict(task.summary)
    completion = scan_summary.get("audit_completion") or {}
    from backend.services.result_quality import review_map, review_counts, dimensions
    from backend.services.completion_display import completion_kind
    rules = (scan_summary.get("source_languages") or {}).get("rules") or {}
    missing = rules.get("missing_language_rules") or []
    inventory = (scan_summary.get("source_languages") or {}).get("workspace_inventory")
    inventory_summary = {}
    if isinstance(inventory, dict) and all(type(inventory.get(k)) is int for k in
                                           ("read", "listed", "failed", "directory_errors")):
        inventory_summary["工作区源码清点"] = (
            f"完整读取 {inventory['read']} / {inventory['listed']} 个已列出文件，读取失败 {inventory['failed']} 个。"
            + (f"有 {inventory['directory_errors']} 个目录无法遍历，总数未知。" if inventory["directory_errors"] else "")
            + "此项不代表模型审查覆盖率。"
        )
    findings = (
        db.query(ScanFinding)
        .filter(ScanFinding.scan_task_id == task.id)
        .order_by(ScanFinding.id.asc())
        .all()
    )
    findings = [
        finding
        for finding in findings
        if not _is_fixed_scan_finding(finding)
    ]
    attribution = review_map(findings, completion.get("finding_reviews"))
    # Old scans may contain a real Java package directory and its model-written
    # dotted/slashed alias. Collapse only source-verified, content-identical rows
    # in exports; retain the original audit rows and user lifecycle decisions.
    project = db.query(Project).filter(Project.id == task.project_id).first()
    if project and project.local_path:
        from backend.services.source_locations import resolve_finding_locations
        rows = [{'file_path': f.file_path, 'line_number': f.line_number} for f in findings]
        resolved = resolve_finding_locations(rows, project.local_path)
        unique = {}
        for finding, location in zip(findings, resolved):
            key = (location.get('file_path'), finding.line_number, finding.source,
                   finding.cwe_id, finding.cve_id, finding.package_name, finding.package_version,
                   finding.title, finding.description,
                   finding.recommendation, finding.severity, finding.status, finding.is_fp)
            # Prefer the row already using the source's actual path.
            if key not in unique or finding.file_path == location.get('file_path'):
                unique[key] = finding
        findings = list(unique.values())
    from backend.services.result_scope import classify
    from backend.services.risk_rollup import distinct_findings
    findings = distinct_findings(findings)
    labels, scopes = classify(db, task, findings, attribution)
    counts = review_counts({f.id:attribution[f.id] for f in findings if f.id in attribution})
    severity_counts: dict[str, int] = {}
    fp_count = 0
    for finding in findings:
        if _marked_fp(finding):
            fp_count += 1
            continue
        key = (finding.severity or "unknown").strip().lower()
        severity_counts[key] = severity_counts.get(key, 0) + 1
    return {
        "title": f"{_scan_label(task)} 扫描报告",
        "report_type": "scan",
        "report_type_label": f"{_scan_label(task)} Report",
        "subtitle": _safe(f"{target.project_name} / {target.branch or '-'} / task #{task.id}"),
        "summary": {
            "状态": _safe(task.status),
            "扫描类型": _safe(task.scan_type),
            "扫描模式": _safe(task.scan_mode),
            **inventory_summary,
            **({"仅日志隐私专项": _safe("、".join(rules["limited_language_rules"]))}
               if rules.get("limited_language_rules") else {}),
            **({"缺少专用规则": _safe("、".join(missing))} if missing else {}),
            "未完成事项": _safe("; ".join(str(x) for x in completion.get("pending", [])) or "无已记录事项（不代表保证无漏检）"),
            "审计结束原因": _safe(completion.get("reason") or task.error_message or "正常结束"),
            "Finding 数": len(findings),
            **{f"分类 · {k}": n for k,n in scopes.items()},
            **(dimensions(task,completion_kind(task,scan_summary),counts) if task.scan_type in ('sast','both') and task.scan_mode != 'retest' else {}),
            **({"独立复核分布": "、".join(f"{k} {n}" for k,n in counts.items())} if counts else {}),
            "已标误报": fp_count,
            "未标误报记录": len(findings) - fp_count,
            "未标误报的 Critical/High": f"{severity_counts.get('critical', 0)}/{severity_counts.get('high', 0)}",
            "完成时间": _safe_dt(task.completed_at),
        },
        "findings": [
            _scan_finding_payload(f, review=review, review_state=state, scope=labels.get(f.id))
            for f in findings
            for state, review in [attribution.get(f.id, (None, None))]
        ],
        "tables": [],
        "sections": audit_scope_sections(task.scan_type, completion) + scan_skill_sections(scan_summary),
    }


def _scan_finding_payload(f: ScanFinding, review=None, review_state=None, scope=None) -> dict[str, Any]:
    raw = _json_dict(f.raw_json)
    details = []
    if scope:
        _add_detail(details, "依赖用途" if f.source == "grype" else "证据结论", scope)
    if scope in ("待复核","未完成检查"):
        from backend.services.risk_rollup import explanation
        for key,value in explanation(review_state,review).items():
            _add_detail(details,key,value)
    if review:
        _add_detail(details, "独立复核", review.get("status"))
        if review_state == "支持":
            _add_detail(details, "引用核对", "独立复核已完成，全部引用已匹配，复核意见为支持")
        elif review_state == "部分引用未匹配":
            _add_detail(details, "引用核对", "原复核意见为支持，部分引用未匹配，需人工核对")
        arguments = [item for item in review.get("blue_arguments") or [] if isinstance(item, dict)]
        if len({str(item.get("outcome")) for item in arguments}) > 1:
            for label, outcome in (("被反驳的判断", "反证成立"), ("有证据支持的判断", "支持"), ("仍缺证据的判断", "证据不足")):
                lines = [f"{item.get('claim', '')}（{item.get('reason', '')}）"
                         for item in arguments if item.get("outcome") == outcome]
                if lines:
                    _add_detail(details, label, "\n".join(lines))
        _add_detail(details, "证据与局限", review.get("counterevidence") or review.get("reason"))
    if f.source == "ai" and not review:
        _add_detail(details, "独立复核", review_state or "缺少复核记录")
    provisional = f.source == "ai" and (not review or review.get("status") != "支持")
    _add_detail(details, "原始判断（影响尚未完全证实）" if provisional else "漏洞描述", f.description)
    _add_detail(details, "原始评级有分歧，暂按较高级别展示，请复核", raw.get("liansec_severities"))
    if isinstance(raw.get('related_locations'), list):
        _add_detail(details, "其他受影响位置", '\n'.join(str(x) for x in raw['related_locations']))
    details.extend(_finding_detail_blocks(raw))
    _add_detail(details, "修复建议", f.recommendation)
    code_blocks = []
    if f.vulnerable_code:
        code_blocks.append({
            "title": "Vulnerable Code / 脆弱代码",
            "language": "",
            "content": _safe(f.vulnerable_code),
        })
    code_blocks.extend(_fix_code_blocks(raw))
    meta = {
        "来源": _safe(f.source),
        "CWE": _safe(f.cwe_id),
        "CVE": _safe(f.cve_id),
        "包名": _safe(f.package_name),
        "版本": _safe(f.package_version),
        "优先级": _safe(f.priority),
        "状态": _safe(f.status or "open"),
        "误报": "是" if _marked_fp(f) else ("尚未标记，请结合复核意见判断" if provisional else "未标记为误报"),
        "指纹": _safe(f.fingerprint),
    }
    return {
        "title": _safe(f.title),
        "severity": _safe(f.severity),
        "location": _safe(_location(f)),
        "meta": meta,
        "details": details,
        "code_blocks": code_blocks,
    }


def _sbom_payload(db: Session, target: ReportTarget) -> dict[str, Any]:
    sbom = db.query(ProjectSBOM).filter(ProjectSBOM.id == target.resource_id).one()
    status, matching, count = sbom_status(db, sbom)
    from backend.services.result_scope import SCA, usage
    diagnostics = _json_dict(sbom.sca_diagnostics)
    ingest = diagnostics.get("grype_ingest") or {}
    scopes = diagnostics.get("npm_usage") or {}
    totals = dict.fromkeys(SCA, 0)
    pending = ingest.get("pending_restore") or {}
    components = (
        db.query(SBOMComponent)
        .filter(SBOMComponent.sbom_id == sbom.id)
        .order_by(SBOMComponent.is_direct.desc(), SBOMComponent.vuln_count.desc(), SBOMComponent.name.asc())
        .all()
    )
    vulns = (
        db.query(SCAVulnerability)
        .filter(SCAVulnerability.sbom_id == sbom.id)
        .order_by(SCAVulnerability.id.asc())
        .all()
    )
    findings = []
    for vuln in vulns:
        name, version, purl = _component_display(vuln.component)
        package = f"{name}@{version}" if version else name
        fix_versions = _json_list(vuln.fix_versions)
        details = []
        label = usage(vuln.raw_match, scopes)
        totals[label.split("、")[0]] += 1
        _add_detail(details, "依赖用途", label)
        _add_detail(details, "漏洞描述", vuln.description)
        _add_detail(details, "原始评级有分歧，暂按较高级别展示，请复核",
                    _json_dict(vuln.raw_match).get("liansec_severities"))
        _add_detail(details, "AI 降噪理由", vuln.ai_reason)
        _add_detail(details, "修复版本", ", ".join(str(v) for v in fix_versions) if fix_versions else "")
        findings.append({
            "title": _safe(f"{vuln.cve_id} - {package}"),
            "severity": _safe(vuln.severity or "unknown"),
            "location": _safe(purl),
            "meta": {
                "组件": _safe(package),
                "Advisory": _safe(vuln.advisory_id),
                "修复状态": _safe(vuln.fix_state or "unknown"),
                "AI 优先级": _safe(vuln.ai_priority),
                "数据源": _safe(vuln.data_source),
            },
            "details": details,
            "code_blocks": [],
        })
    from backend.services.sbom_service import direct_gap
    component_rows = []
    license_budgets = get_license_budgets()
    for component in components:
        name, version, purl = _component_display(component)
        license_projection = bounded_license_projection(
            component.licenses_json,
            component.license,
            budgets=license_budgets,
        )
        entries = license_projection.entries
        license_display = license_projection.display
        mcd_license = classify_mcd_license_entries(
            entries,
            license_display,
            budgets=license_budgets,
        )
        uncertain = component.is_direct and direct_gap(component.version, component.purl, component.version_is_dynamic, component.type)
        component_rows.append({
            "version_check": "实际版本待确认" if uncertain else "—",
            "name": _safe(name),
            "version": _safe(version),
            "license": _safe(license_display),
            "mcd_license": mcd_license.label,
            "mcd_license_reason": _safe(mcd_license.reason),
            "mcd_license_recommendation": _safe(mcd_license.recommendation),
            "scope": "Direct" if component.is_direct else "Transitive/Unknown",
            "vulns": "未确认" if uncertain and not component.vuln_count else (
                (component.vuln_count or 0) if isinstance(count, int) else count),
            "highest": _safe(component.highest_severity),
        })
    pending_tables = []
    if pending:
        pending_tables.append({
            "title": "待确认的 NuGet 声明",
            "note": "声明版本是下限。以下候选未计入漏洞数，需用还原后的 packages.lock.json 核实。",
            "columns": [{"key": "package", "label": "组件及声明下限"},
                        {"key": "id", "label": "候选公告"}],
            "rows": [{"package": _safe(purl), "id": _safe(identifier)}
                     for purl, candidates in pending.items() for identifier in candidates],
        })
    return {
        "title": "SCA/SBOM 报告",
        "report_type": "sbom",
        "report_type_label": "SCA / SBOM Report",
        "subtitle": _safe(f"{target.project_name} / {target.branch or '-'} / SBOM #{sbom.id}"),
        "summary": {
            "组件数": sbom.total_components,
            "任务状态": _safe(status),
            "依赖覆盖": "未知" if matching.startswith("覆盖未知") else ("受限" if "需复核" in matching else ("已执行匹配" if matching == "已完成" else "未确认")),
            "漏洞匹配": "组件漏洞匹配已完成，未发现直接依赖版本或导入关联缺口" if matching == "已完成" else matching,
            "漏洞数": count,
            **{f"分类 · {label}": n for label, n in totals.items() if vulns},
            "格式": _safe(f"{sbom.format} {sbom.spec_version}"),
            "生成时间": _safe_dt(sbom.generated_at),
        },
        "findings": findings,
        "tables": [
            {
                "title": "SBOM 组件清单",
                "note": (
                    "按直接依赖、漏洞数量和组件名排序；"
                    "PURL、License 和依赖类型与平台 SBOM 页面保持一致。"
                ),
                "columns": [
                    {"key": "name", "label": "组件"},
                    {"key": "version", "label": "版本"},
                    {"key": "version_check", "label": "版本核对"},
                    {"key": "license", "label": "License"},
                    {"key": "mcd_license", "label": "MCD License"},
                    {"key": "scope", "label": "依赖类型"},
                    {"key": "vulns", "label": "漏洞数"},
                    {"key": "highest", "label": "最高风险"},
                ],
                "rows": component_rows,
            },
            *pending_tables,
        ],
        "sections": [],
    }


def _vuln_test_payload(db: Session, target: ReportTarget) -> dict[str, Any]:
    test = db.query(VulnTest).filter(VulnTest.id == target.resource_id).one()
    findings = (
        db.query(VulnTestFinding)
        .filter(VulnTestFinding.vuln_test_id == test.id)
        .order_by(VulnTestFinding.id.asc())
        .all()
    )
    return {
        "title": "漏洞验证报告",
        "report_type": "vuln_test",
        "report_type_label": "VulnTest Report",
        "subtitle": _safe(f"{target.project_name or test.display_name or '-'} / test #{test.id}"),
        "summary": {
            "状态": _safe(test.status),
            "测试类型": _safe(test.test_type),
            "测试模式": _safe(test.test_mode),
            "Finding 数": len(findings),
            "完成时间": _safe_dt(test.completed_at),
        },
        "findings": [
            _vuln_test_finding_payload(f)
            for f in findings
        ],
        "tables": [],
        "sections": [],
    }


def _vuln_test_finding_payload(f: VulnTestFinding) -> dict[str, Any]:
    raw = _json_dict(f.raw_json)
    details = []
    _add_detail(details, "漏洞描述", f.description)
    _add_detail(details, "验证证据", f.evidence)
    _add_detail(details, "证据文件", _json_list(f.evidence_files) or f.evidence_files, kind="json")
    details.extend(_finding_detail_blocks(raw))
    _add_detail(details, "修复建议", f.recommendation)
    return {
        "title": _safe(f.title),
        "severity": _safe(f.severity),
        "location": _safe(getattr(f, "target_url", None) or f.category),
        "meta": {
            "分类": _safe(f.category),
            "CWE": _safe(f.cwe_id),
            "CVSS": _safe(f.cvss_score),
            "已验证": "是" if f.verified else "否",
            "验证状态": _safe(f.verification_status),
            "关联漏洞": _safe(f.linked_vuln_id),
        },
        "details": details,
        "code_blocks": _fix_code_blocks(raw),
    }


def _agent_scan_payload(db: Session, target: ReportTarget) -> dict[str, Any]:
    task = db.query(AgentScanTask).filter(AgentScanTask.id == target.resource_id).one()
    from backend.agent_scan.public_report import build_public_agent_scan_report

    public_report = build_public_agent_scan_report(db, task, None)
    public_task = public_report.get("task") or {}
    public_findings = public_report.get("findings") or []
    return {
        "title": "Agent Scan 报告",
        "report_type": "agent_scan",
        "report_type_label": "Agent Scan Report",
        "subtitle": f"{public_task.get('target_name') or f'task-{task.id}'} / task #{task.id}",
        "summary": {
            "状态": public_task.get("status_label") or public_task.get("status") or "-",
            "扫描模式": public_task.get("scan_mode_label") or public_task.get("scan_mode") or "-",
            "目标类型": public_task.get("target_type_label") or public_task.get("target_type") or "-",
            "信任分": public_task.get("trust_score", "-"),
            "完成时间": public_task.get("completed_at") or "-",
        },
        "findings": [
            _agent_scan_finding_payload(finding)
            for finding in public_findings
        ],
        "tables": [],
        "sections": [
            {
                "title": "扫描摘要",
                "items": public_task.get("summary") or {},
            }
        ],
    }


def _agent_scan_finding_payload(finding: dict[str, Any]) -> dict[str, Any]:
    raw = finding.get("raw_json") if isinstance(finding.get("raw_json"), dict) else {}
    original = finding.get("original_severity") or finding.get("severity")
    effective = finding.get("effective_severity") or finding.get("severity")
    adjustment = (
        finding.get("severity_adjustment")
        if isinstance(finding.get("severity_adjustment"), dict)
        else {}
    )
    rule_list = adjustment.get("rules")
    adjustment_reason = None
    if isinstance(rule_list, list) and rule_list:
        adjustment_reason = rule_list[0].get("reason")
    details = []
    _add_detail(details, "问题描述", finding.get("description"))
    _add_detail(details, "风险理由", finding.get("risk_reason") or raw.get("risk_reason"))
    _add_detail(details, "AI 分析", finding.get("ai_reason"))
    _add_detail(details, "运行时证据", finding.get("sandbox_evidence") or raw.get("sandbox_evidence"), kind="json")
    _add_detail(details, "修复建议", finding.get("recommendation"))
    details.extend(_finding_detail_blocks(raw))
    lifecycle_status = finding.get("lifecycle_status")
    ai_confidence = finding.get("ai_confidence")
    lifecycle_label = {
        "new": "新增",
        "still_open": "仍未修复",
        "fixed": "已修复",
        "needs_review": "需人工复核",
        "not_reachable": "当前不可达",
    }.get(str(lifecycle_status or ""), lifecycle_status)
    return {
        "title": _safe(finding.get("title")),
        "severity": _safe(effective),
        "original_severity": _safe(original),
        "effective_severity": _safe(effective),
        "status": _safe(finding.get("status")),
        "lifecycle_status": _safe(lifecycle_status),
        "location": _safe(finding.get("file_path") or finding.get("location")),
        "meta": {
            "状态": _safe(finding.get("status_label") or finding.get("status")),
            "生命周期": _safe(lifecycle_label),
            "规则": _safe(finding.get("rule_id") or raw.get("rule_id")),
            "目标组件": _safe(finding.get("component") or raw.get("component")),
            "置信度": _safe(finding.get("confidence") or raw.get("confidence")),
            "AI 置信度": f"{ai_confidence}%" if ai_confidence is not None else "",
            "CWE": _safe(finding.get("cwe_id") or raw.get("cwe_id")),
            "原始风险": _safe(original),
            "生效风险": _safe(effective),
            "调级原因": _safe(adjustment_reason),
        },
        "details": details,
        "code_blocks": _fix_code_blocks(raw),
    }


def _project_vuln_status(vuln: ProjectVulnerability) -> str:
    return str(vuln.status or "unknown").strip().lower() or "unknown"


def _project_vuln_projected_status(vuln: ProjectVulnerability) -> str:
    return "false_positive" if vuln.is_fp else _project_vuln_status(vuln)


def _project_vuln_severity(vuln: ProjectVulnerability) -> str:
    value = vuln.adjusted_severity or vuln.severity or "unknown"
    return str(value).strip().upper() or "UNKNOWN"


def _project_vuln_payload(db: Session, target: ReportTarget) -> dict[str, Any]:
    vulns = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=target.project_id, branch=target.branch)
        .order_by(
            ProjectVulnerability.status.asc(),
            ProjectVulnerability.severity.asc(),
            ProjectVulnerability.first_seen_at.desc(),
        )
        .all()
    )
    from backend.services.risk_rollup import canonical, describe, repeat_counts, summary
    vulns = canonical(vulns)
    records = describe(db,vulns)
    rollup = summary(vulns,records,repeat_counts(db,vulns))
    status_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    for vuln in vulns:
        status = _project_vuln_projected_status(vuln)
        severity = _project_vuln_severity(vuln)
        status_counts[status] = status_counts.get(status, 0) + 1
        if status == "open" and records[vuln.id]["risk_category"]!="已排除":
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

    rows = [dict(_project_vuln_row(vuln), category=records[vuln.id]["risk_category"]) for vuln in vulns]
    findings = [_project_vuln_finding_payload(db, vuln, records[vuln.id]) for vuln in vulns]
    return {
        "title": "项目漏洞管理报告",
        "report_type": "project_vuln",
        "report_type_label": "Project Vulnerability Management",
        "subtitle": _safe(f"{target.project_name} / {target.branch or '-'}"),
        "summary": {
            "分类 · 去重台账":len(vulns),
            "分类 · 待处理":rollup["total_open"],
            **{f"分类 · {key}":n for key,n in rollup["risk_counts"].items()},
            "分类 · 待处理严重/高危": f"{severity_counts.get('CRITICAL', 0)}/{severity_counts.get('HIGH', 0)}",
            "分支": _safe(target.branch),
        },
        "findings": findings,
        "tables": [
            {
                "title": "漏洞管理清单",
                "note": "对应平台 Project > Vulnerabilities 页，包含生命周期状态、DAST 验证状态、包版本和首次/最近发现信息。",
                "columns": [
                    {"key": "id", "label": "ID"},
                    {"key": "category", "label": "统计分类"},
                    {"key": "severity", "label": "风险"},
                    {"key": "status", "label": "状态"},
                    {"key": "title", "label": "标题"},
                    {"key": "source", "label": "来源"},
                    {"key": "location", "label": "位置"},
                    {"key": "cve_cwe", "label": "CVE/CWE"},
                    {"key": "package", "label": "组件"},
                    {"key": "dast_verdict", "label": "DAST"},
                    {"key": "first_seen", "label": "首次发现"},
                    {"key": "last_seen", "label": "最近发现"},
                    {"key": "fingerprint", "label": "指纹"},
                ],
                "rows": rows,
            }
        ],
        "sections": [
            {
                "title": "状态分布",
                "items": {key: value for key, value in sorted(status_counts.items())},
            },
            {
                "title": "风险分布",
                "items": {key: value for key, value in sorted(severity_counts.items())},
            },
        ],
    }


def _project_vuln_row(vuln: ProjectVulnerability) -> dict[str, Any]:
    package = vuln.package_name or ""
    if vuln.package_version:
        package = f"{package}@{vuln.package_version}" if package else vuln.package_version
    ids = " / ".join(item for item in [vuln.cve_id, vuln.cwe_id] if item)
    return {
        "id": vuln.id,
        "severity": _safe(_project_vuln_severity(vuln)),
        "status": _safe(_project_vuln_projected_status(vuln)),
        "title": _safe(vuln.title),
        "source": _safe(vuln.source),
        "location": _safe(_location(vuln)),
        "cve_cwe": _safe(ids),
        "package": _safe(package),
        "dast_verdict": _safe(vuln.dast_verdict or "untested"),
        "first_seen": _safe_dt(vuln.first_seen_at),
        "last_seen": _safe_dt(vuln.last_seen_at),
        "fingerprint": _safe(vuln.fingerprint),
    }


def _project_vuln_finding_payload(db: Session, vuln: ProjectVulnerability, record=None) -> dict[str, Any]:
    finding = (
        db.query(ScanFinding)
        .filter(ScanFinding.id == vuln.latest_finding_id)
        .first()
        if vuln.latest_finding_id
        else None
    )
    raw = _json_dict(finding.raw_json if finding else None)
    details = []
    if record:
        _add_detail(details,"统计分类",record["risk_category"])
        _add_detail(details,"证据结论或用途",record["result_scope"])
        for key,value in record.get("review_note",{}).items():
            _add_detail(details,key,value)
    _add_detail(details, "漏洞描述", finding.description if finding else None)
    details.extend(_finding_detail_blocks(raw))
    _add_detail(details, "修复建议", finding.recommendation if finding else None)
    _add_detail(details, "白名单/接受风险原因", vuln.suppressed_reason)
    _add_detail(details, "误报原因", vuln.fp_reason)
    _add_detail(details, "严重级别调整原因", vuln.adjust_reason)
    code_blocks = []
    if finding and finding.vulnerable_code:
        code_blocks.append({
            "title": "Vulnerable Code / 脆弱代码",
            "language": "",
            "content": _safe(finding.vulnerable_code),
        })
    code_blocks.extend(_fix_code_blocks(raw))
    return {
        "title": _safe(vuln.title),
        "severity": _safe(_project_vuln_severity(vuln)),
        "location": _safe(_location(vuln)),
        "meta": {
            "状态": _safe(_project_vuln_projected_status(vuln)),
            "来源": _safe(vuln.source),
            "Source Class": _safe(vuln.source_class),
            "Skill": _safe(vuln.skill_used),
            "CWE": _safe(vuln.cwe_id),
            "CVE": _safe(vuln.cve_id),
            "Advisory": _safe(vuln.advisory_id),
            "包名": _safe(vuln.package_name),
            "版本": _safe(vuln.package_version),
            "首次发现": _safe_dt(vuln.first_seen_at),
            "最近发现": _safe_dt(vuln.last_seen_at),
            "修复时间": _safe_dt(vuln.fixed_at),
            "DAST Verdict": _safe(vuln.dast_verdict or "untested"),
            "DAST Test": _safe(vuln.dast_tested_by_test_id or vuln.dast_verified_by_test_id),
        },
        "details": details,
        "code_blocks": code_blocks,
    }


def build_report_payload(
    db: Session,
    target: ReportTarget,
    filters: ReportFilters | None = None,
) -> dict[str, Any]:
    if target.report_type == "scan":
        payload = _scan_payload(db, target)
    elif target.report_type == "sbom":
        payload = _sbom_payload(db, target)
    elif target.report_type == "vuln_test":
        payload = _vuln_test_payload(db, target)
    elif target.report_type == "agent_scan":
        payload = _agent_scan_payload(db, target)
    elif target.report_type == "project_vuln":
        payload = _project_vuln_payload(db, target)
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported report_type: {target.report_type}")

    if filters and filters.active:
        return filter_and_sort_report_payload(payload, filters)
    return payload
