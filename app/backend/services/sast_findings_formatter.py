"""Format project SAST findings as structured context for VulnTest prompts."""

import json
import logging
from collections.abc import Sequence
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.orm import Query, Session

from backend.db.models import Project, ProjectVulnerability

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SAST_VERIFY_EXCLUDED_SOURCES = ("sca", "grype", "sbom", "syft", "snyk", "xray")


def is_sca_vulnerability(finding) -> bool:
    return str(finding.source_class or "").lower() == "sca" or str(finding.source or "").lower() in SAST_VERIFY_EXCLUDED_SOURCES


def is_sast_verification_candidate(finding) -> bool:
    return (finding.status == "open" and not finding.is_fp
            and str(finding.source_class or "").lower() in {"", "sast"}
            and not is_sca_vulnerability(finding))


def apply_sast_verification_scope(query: Query) -> Query:
    """Limit a ProjectVulnerability query to rows suitable for SAST-driven DAST.

    DAST verification consumes application/code findings. SCA rows can share
    the same ProjectVulnerability table, but dependency/advisory findings are
    not executable Web/API verification targets and must not be injected into
    prompts or retest task ids.
    """
    source = func.lower(ProjectVulnerability.source)
    source_class = func.lower(ProjectVulnerability.source_class)
    return query.filter(
        or_(ProjectVulnerability.source_class.is_(None), source_class == "sast"),
        or_(
            ProjectVulnerability.source.is_(None),
            ~source.in_(SAST_VERIFY_EXCLUDED_SOURCES),
        ),
    )


def resolve_sast_verification_pv_ids(
    db: Session,
    project_id: int,
    branch: str,
    vuln_ids: Sequence[int] | str,
) -> list[int]:
    """Resolve SAST-only PV ids for SAST-driven DAST verification."""
    query = db.query(ProjectVulnerability.id).filter(
        ProjectVulnerability.project_id == project_id,
        ProjectVulnerability.branch == branch,
        ProjectVulnerability.status == "open",
        ProjectVulnerability.is_fp.isnot(True),
    )
    if vuln_ids != "all_open":
        selected_ids = list(vuln_ids) if not isinstance(vuln_ids, str) else []
        if not selected_ids:
            return []
        query = query.filter(ProjectVulnerability.id.in_(selected_ids))
    query = apply_sast_verification_scope(query)
    return [row.id for row in query.order_by(ProjectVulnerability.id).all()]


def _raw_json_dict(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def format_project_findings(
    db: Session,
    project_id: int,
    branch: str = "main",
    max_findings: int = 30,
) -> tuple[str, int, int, list[int]]:
    """Query ProjectVulnerability open findings and format as markdown report.

    Returns:
        (formatted_report, injected_count, total_count, injected_pv_ids)

    - ``injected_count``: number of findings passing the MEDIUM+ filter AND
      surviving the ``max_findings`` truncation (i.e. actually included in
      the prompt).
    - ``total_count``: number of findings BEFORE the MEDIUM+ filter (used
      by the UI to distinguish "total open" vs "injected into Claude").
    - ``injected_pv_ids``: ``ProjectVulnerability.id`` list for the rows
      that made it into the prompt — used by PR-D1 write-site 1 in
      ``vuln_test_task`` to stamp ``dast_tested_at`` / verdict.
    """
    query = db.query(ProjectVulnerability).filter(
        ProjectVulnerability.project_id == project_id,
        ProjectVulnerability.status == "open",
    )
    query = apply_sast_verification_scope(query)
    if branch:
        query = query.filter(ProjectVulnerability.branch == branch)
    findings = query.all()

    # Total open count — BEFORE the severity filter (Bug #3 coordination).
    total_count = len(findings)

    # Sort by severity
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity or "", 99))

    # Filter: MEDIUM and above
    findings = [f for f in findings if SEVERITY_ORDER.get(f.severity or "", 99) <= 2]

    if not findings:
        return "", 0, total_count, []

    filtered_total = len(findings)
    findings = findings[:max_findings]
    injected_pv_ids = [f.id for f in findings]

    lines = [
        f"## 已知静态扫描漏洞（需要动态验证）\n",
        f"共 {filtered_total} 个 open findings（MEDIUM 及以上），按严重程度排序：\n",
    ]

    for i, f in enumerate(findings, 1):
        sev = f.severity or "UNKNOWN"
        title = f.title or "Untitled"
        file_path = f.file_path or "N/A"
        cwe = f"(CWE-{f.cwe_id.replace('CWE-', '')})" if f.cwe_id else ""
        source = f.source or "unknown"

        lines.append(f"### {i}. [{sev}] {title} — {file_path} {cwe}")
        lines.append(f"- PV_ID: {f.id}")
        lines.append(f"- 扫描来源: {source}")
        lines.append(f"- 文件: {file_path}")

        if f.cve_id:
            lines.append(f"- CVE: {f.cve_id}")
        if f.package_name:
            lines.append(f"- 依赖包: {f.package_name}")

        lines.append("")

    if filtered_total > max_findings:
        lines.append(f"（仅展示前 {max_findings} 个，共 {filtered_total} 个）\n")

    return "\n".join(lines), len(injected_pv_ids), total_count, injected_pv_ids


def format_project_info(db: Session, project: Project) -> str:
    """Format project metadata as context."""
    lines = ["## 项目信息"]
    lines.append(f"- 名称: {project.name}")
    if project.language:
        lines.append(f"- 语言: {project.language}")
    if project.framework:
        lines.append(f"- 框架: {project.framework}")
    if project.repo_url:
        lines.append(f"- 仓库: {project.repo_url}")
    if project.local_path:
        lines.append(f"- 本地路径: {project.local_path}")
    lines.append("")
    return "\n".join(lines)


def enrich_project_findings(
    db: Session,
    project_id: int,
    branch: str | None = "main",
    max_findings: int = 30,
) -> list[dict]:
    """Return structured SAST findings for staged Web/API verification."""
    query = db.query(ProjectVulnerability).filter(
        ProjectVulnerability.project_id == project_id,
        ProjectVulnerability.status == "open",
    )
    query = apply_sast_verification_scope(query)
    if branch:
        query = query.filter(ProjectVulnerability.branch == branch)
    findings = query.all()

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity or "", 99))
    findings = [f for f in findings if SEVERITY_ORDER.get(f.severity or "", 99) <= 2]

    enriched: list[dict] = []
    for finding in findings[:max_findings]:
        latest = finding.latest_finding
        raw = _raw_json_dict(getattr(latest, "raw_json", None) if latest else None)
        enriched.append(
            {
                "pv_id": finding.id,
                "title": finding.title or "Untitled",
                "severity": finding.severity or "UNKNOWN",
                "cwe_id": finding.cwe_id,
                "file_path": finding.file_path,
                "line_number": latest.line_number if latest else None,
                "description": latest.description if latest else None,
                "source": finding.source,
                "data_flow": raw.get("data_flow") or raw.get("trace") or "",
                "endpoint": raw.get("endpoint") or raw.get("route"),
                "method": raw.get("method"),
                "params": raw.get("params") or raw.get("parameters") or [],
                "auth_context": raw.get("auth_context"),
                "fix_strategy": raw.get("fix_strategy"),
                "fix_code_example": raw.get("fix_code_example"),
                "raw_json": raw,
            }
        )
    return enriched
