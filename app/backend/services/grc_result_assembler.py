"""Deterministic GRC projections over persisted scan and SBOM evidence."""

from __future__ import annotations

from collections import deque
from hashlib import sha256
from heapq import heappop, heappush, nsmallest
from itertools import count
import json

from fastapi import HTTPException
from sqlalchemy import func

from backend.core.config import get_setting
from backend.db.models import (
    DependencyEdge,
    GRCCallbackDelivery,
    Project,
    ProjectSBOM,
    SBOMComponent,
    SCAVulnerability,
    ScanFinding,
    ScanTask,
    VulnTest,
    VulnTestFinding,
)
from backend.services.branch_policy import resolve_default_branch_from_policy
from backend.services.license_classifier import (
    classify_license,
    normalize_license,
)
from backend.services.mcd_license_policy import classify_mcd_license
from backend.services.sca_license_semantics import (
    LicenseBudgets,
    coerce_license_entries,
    get_license_budgets,
    project_cyclonedx_licenses,
)
from backend.services.scan_lane_fanout import unified_scan_type_label


TERMINAL = {"completed", "completed_partial", "failed", "timeout", "cancelled"}
LANE_STATUS = {
    "completed": "completed",
    "completed_partial": "partial",
    "failed": "failed",
    "timeout": "timeout",
    "cancelled": "cancelled",
}
PUBLIC_RISK_LEVEL = {
    "low_risk": "low",
    "medium_risk": "medium",
    "high_risk": "high",
    "unknown": "unknown",
}

GRC_GROUP_NOT_FOUND = {
    "code": "GRC_GROUP_NOT_FOUND",
    "message": "Scan group not found",
}
GRC_GROUP_PROJECT_MISMATCH = {
    "code": "GRC_GROUP_PROJECT_MISMATCH",
    "message": "Scan group lanes do not belong to one project",
}
GRC_PROJECT_NOT_FOUND = {
    "code": "GRC_PROJECT_NOT_FOUND",
    "message": "Project not found",
}
GRC_FINDING_NOT_FOUND = {
    "code": "GRC_FINDING_NOT_FOUND",
    "message": "Finding not found in this scan",
}
GRC_SBOM_NOT_FOUND = {
    "code": "GRC_SBOM_NOT_FOUND",
    "message": "SBOM not found for this project",
}
GRC_LICENSE_NOT_FOUND = {
    "code": "GRC_LICENSE_NOT_FOUND",
    "message": "License not found in this project SBOM",
}
GRC_COMPONENT_NOT_FOUND = {
    "code": "GRC_COMPONENT_NOT_FOUND",
    "message": "Component not found in this project",
}

_EXTENSION_LANGUAGES = {
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cs": "csharp",
    ".cxx": "cpp",
    ".go": "go",
    ".h": "c",
    ".hpp": "cpp",
    ".html": "html",
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".php": "php",
    ".py": "python",
    ".rb": "ruby",
    ".rs": "rust",
    ".scala": "scala",
    ".sh": "shell",
    ".sql": "sql",
    ".swift": "swift",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".vue": "vue",
    ".xml": "xml",
}


_SPDX_ROWS = (
    (
        "0BSD",
        "BSD Zero Clause License",
        "Permissive",
        "A permissive BSD-family license with no attribution clause.",
    ),
    (
        "AGPL-3.0",
        "GNU Affero General Public License v3.0",
        "Strong Copyleft",
        "A strong network copyleft license.",
    ),
    (
        "AGPL-3.0-only",
        "GNU Affero General Public License v3.0 only",
        "Strong Copyleft",
        "A strong network copyleft license, version 3.0 only.",
    ),
    (
        "AGPL-3.0-or-later",
        "GNU Affero General Public License v3.0 or later",
        "Strong Copyleft",
        "A strong network copyleft license, version 3.0 or later.",
    ),
    (
        "Apache-2.0",
        "Apache License 2.0",
        "Permissive",
        "A permissive license with patent and notice provisions.",
    ),
    (
        "BSD-2-Clause",
        "BSD 2-Clause Simplified License",
        "Permissive",
        "A permissive two-clause BSD license.",
    ),
    (
        "BSD-3-Clause",
        "BSD 3-Clause New or Revised License",
        "Permissive",
        "A permissive three-clause BSD license.",
    ),
    (
        "EPL-1.0",
        "Eclipse Public License 1.0",
        "Weak Copyleft",
        "A weak copyleft license from the Eclipse Foundation.",
    ),
    (
        "EPL-2.0",
        "Eclipse Public License 2.0",
        "Weak Copyleft",
        "A weak copyleft license from the Eclipse Foundation.",
    ),
    (
        "GPL-2.0",
        "GNU General Public License v2.0",
        "Strong Copyleft",
        "A strong copyleft license, version 2.0.",
    ),
    (
        "GPL-2.0-only",
        "GNU General Public License v2.0 only",
        "Strong Copyleft",
        "A strong copyleft license, version 2.0 only.",
    ),
    (
        "GPL-2.0-or-later",
        "GNU General Public License v2.0 or later",
        "Strong Copyleft",
        "A strong copyleft license, version 2.0 or later.",
    ),
    (
        "GPL-3.0",
        "GNU General Public License v3.0",
        "Strong Copyleft",
        "A strong copyleft license, version 3.0.",
    ),
    (
        "GPL-3.0-only",
        "GNU General Public License v3.0 only",
        "Strong Copyleft",
        "A strong copyleft license, version 3.0 only.",
    ),
    (
        "GPL-3.0-or-later",
        "GNU General Public License v3.0 or later",
        "Strong Copyleft",
        "A strong copyleft license, version 3.0 or later.",
    ),
    (
        "ISC",
        "ISC License",
        "Permissive",
        "A concise permissive license.",
    ),
    (
        "LGPL-2.1",
        "GNU Lesser General Public License v2.1",
        "Weak Copyleft",
        "A weak copyleft library license, version 2.1.",
    ),
    (
        "LGPL-2.1-only",
        "GNU Lesser General Public License v2.1 only",
        "Weak Copyleft",
        "A weak copyleft library license, version 2.1 only.",
    ),
    (
        "LGPL-2.1-or-later",
        "GNU Lesser General Public License v2.1 or later",
        "Weak Copyleft",
        "A weak copyleft library license, version 2.1 or later.",
    ),
    (
        "LGPL-3.0",
        "GNU Lesser General Public License v3.0",
        "Weak Copyleft",
        "A weak copyleft library license, version 3.0.",
    ),
    (
        "LGPL-3.0-only",
        "GNU Lesser General Public License v3.0 only",
        "Weak Copyleft",
        "A weak copyleft library license, version 3.0 only.",
    ),
    (
        "LGPL-3.0-or-later",
        "GNU Lesser General Public License v3.0 or later",
        "Weak Copyleft",
        "A weak copyleft library license, version 3.0 or later.",
    ),
    (
        "MIT",
        "MIT License",
        "Permissive",
        "A short permissive license requiring preservation of notices.",
    ),
    (
        "MPL-2.0",
        "Mozilla Public License 2.0",
        "Weak Copyleft",
        "A file-level weak copyleft license.",
    ),
    (
        "Unlicense",
        "The Unlicense",
        "Permissive",
        "A public-domain-equivalent permissive license.",
    ),
)
SPDX_METADATA = {
    identifier: {
        "name": name,
        "family": family,
        "url": f"https://spdx.org/licenses/{identifier}.html",
        "description": description,
    }
    for identifier, name, family, description in _SPDX_ROWS
}


def _grc_error(status_code: int, detail: dict[str, str]) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail=dict(detail),
    )


def canonical_payload_bytes(payload: dict) -> bytes:
    """Serialize one payload to the exact stable bytes used for signing."""
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def payload_hash(body_bytes: bytes) -> str:
    """Return the lowercase SHA-256 digest of canonical payload bytes."""
    return sha256(body_bytes).hexdigest()


def _group_status(lanes: list[dict]) -> str:
    produced = sum(
        lane["status"] in {"completed", "partial"} for lane in lanes
    )
    if produced == len(lanes) and all(
        lane["status"] == "completed" for lane in lanes
    ):
        return "completed"
    return "failed" if produced == 0 else "partial"


def _scan_lane(db, task: ScanTask) -> dict:
    scan_type = unified_scan_type_label(task)
    if scan_type == "sca":
        findings_count = (
            db.query(func.count(SCAVulnerability.id))
            .join(
                ProjectSBOM,
                ProjectSBOM.id == SCAVulnerability.sbom_id,
            )
            .filter(
                ProjectSBOM.scan_task_id == task.id,
                ProjectSBOM.project_id == task.project_id,
            )
            .scalar()
            or 0
        )
    elif scan_type == "sbom":
        findings_count = 0
    else:
        findings_count = (
            db.query(func.count(ScanFinding.id))
            .filter(ScanFinding.scan_task_id == task.id)
            .scalar()
            or 0
        )
    result_endpoint = {
        "sbom": f"/api/scans/{task.id}/sbom/components",
        "sca": f"/api/scans/{task.id}/sca/vulnerabilities",
    }.get(scan_type, f"/api/scans/{task.id}/findings")
    return {
        "findings_count": findings_count,
        "result_endpoint": result_endpoint,
        "scan_id": task.id,
        "scan_type": scan_type,
        "status": LANE_STATUS[task.status],
        "task_type": "scan",
    }


def _vuln_test_lane(db, task: VulnTest) -> dict:
    findings_count = (
        db.query(func.count(VulnTestFinding.id))
        .filter(VulnTestFinding.vuln_test_id == task.id)
        .scalar()
        or 0
    )
    return {
        "findings_count": findings_count,
        "result_endpoint": f"/api/vuln-tests/{task.id}",
        "scan_id": task.id,
        "scan_type": "dast",
        "status": LANE_STATUS[task.status],
        "task_type": "vuln_test",
    }


def assemble_terminal_group_payload(db, group_id) -> dict | None:
    """Assemble a frozen payload after every persisted lane is terminal."""
    scans = db.query(ScanTask).filter(ScanTask.group_id == group_id).all()
    vuln_tests = db.query(VulnTest).filter(VulnTest.group_id == group_id).all()
    tasks = [*scans, *vuln_tests]
    if not tasks:
        raise _grc_error(404, GRC_GROUP_NOT_FOUND)
    if any(task.status not in TERMINAL for task in tasks):
        return None

    delivery = (
        db.query(GRCCallbackDelivery)
        .filter(GRCCallbackDelivery.group_id == group_id)
        .first()
    )
    project_ids = {task.project_id for task in tasks}
    if (
        None in project_ids
        or len(project_ids) != 1
        or (delivery is not None and delivery.project_id not in project_ids)
    ):
        raise _grc_error(
            409,
            GRC_GROUP_PROJECT_MISMATCH,
        )
    project_id = next(iter(project_ids))
    project = db.query(Project).filter(Project.id == project_id).first()
    if project is None:
        raise _grc_error(404, GRC_PROJECT_NOT_FOUND)

    lanes = [_scan_lane(db, task) for task in scans]
    lanes.extend(_vuln_test_lane(db, task) for task in vuln_tests)
    lanes.sort(
        key=lambda lane: (
            lane["scan_type"],
            lane["task_type"],
            lane["scan_id"],
        )
    )
    return {
        "callback_context": delivery.callback_context if delivery else None,
        "group_id": group_id,
        "lane_results": lanes,
        "project_id": project.id,
        "project_name": project.name,
        "status": _group_status(lanes),
    }


def _safe_json_dict(raw_value) -> dict:
    if isinstance(raw_value, dict):
        return raw_value
    if not isinstance(raw_value, (str, bytes, bytearray)) or not raw_value:
        return {}
    try:
        parsed = json.loads(raw_value)
    except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _nested_semgrep_end(raw: dict):
    end = raw.get("end")
    return _line_value(end.get("line")) if isinstance(end, dict) else None


def _line_value(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _text_value(value) -> str:
    return value if isinstance(value, str) and value else ""


def _language_from_path(file_path: str) -> str:
    normalized = str(file_path or "").lower()
    for extension in sorted(_EXTENSION_LANGUAGES, key=len, reverse=True):
        if normalized.endswith(extension):
            return _EXTENSION_LANGUAGES[extension]
    return ""


def assemble_code_evidence(scan, finding) -> dict:
    """Project stored code evidence without consulting source files."""
    if finding is None or finding.scan_task_id != scan.id:
        raise _grc_error(
            404,
            GRC_FINDING_NOT_FOUND,
        )
    raw = _safe_json_dict(finding.raw_json)
    code = (
        _text_value(finding.vulnerable_code)
        or _text_value(raw.get("code_snippet"))
        or _text_value(raw.get("vulnerable_code"))
        or _text_value(raw.get("matched_text"))
        or ""
    )
    start = (
        _line_value(finding.line_number)
        or _line_value(raw.get("line_start"))
        or _line_value(raw.get("start_line"))
    )
    end = (
        _line_value(raw.get("end_line"))
        or _line_value(raw.get("line_end"))
        or _nested_semgrep_end(raw)
        or start
    )
    language = (
        _text_value(getattr(finding, "language", None))
        or _text_value(raw.get("language"))
        or _language_from_path(finding.file_path or "")
    )
    return {
        "finding_id": finding.id,
        "file_path": finding.file_path or "",
        "start_line": start,
        "end_line": end,
        "code_snippet": code,
        "language": language or "",
    }


def _license_identities(
    raw_entries,
    *,
    budgets: LicenseBudgets | None = None,
) -> list[str]:
    """Expand CycloneDX license objects into stable, unique identities."""
    budgets = budgets or get_license_budgets()
    compatible_entries = raw_entries
    if isinstance(raw_entries, list) and len(raw_entries) <= budgets.max_entries:
        compatible_entries = []
        for raw_entry in raw_entries:
            nested = (
                raw_entry.get("license")
                if isinstance(raw_entry, dict)
                else None
            )
            license_id = nested.get("id") if isinstance(nested, dict) else None
            name = nested.get("name") if isinstance(nested, dict) else None
            for value in (license_id, name):
                if isinstance(value, str) and len(value) > budgets.max_value_chars:
                    compatible_entries = raw_entries
                    break
            else:
                if (
                    isinstance(license_id, str)
                    and license_id.strip()
                    and isinstance(name, str)
                    and name.strip()
                ):
                    compatible_entries.append({"license": {"id": license_id}})
                else:
                    compatible_entries.append(raw_entry)
                continue
            break
    entries = project_cyclonedx_licenses(
        compatible_entries,
        budgets=budgets,
    ).entries
    return _normalized_license_identities(entries)


def _normalized_license_identities(entries) -> list[str]:
    identities = []
    seen = set()
    for entry in entries:
        identity = (
            entry.get("expression") or entry.get("id") or entry.get("name")
        )
        if not isinstance(identity, str):
            continue
        identity = normalize_license(identity.strip())
        if not identity or identity in seen:
            continue
        seen.add(identity)
        identities.append(identity)
    return identities


def _metadata_for(identity: str) -> dict[str, str] | None:
    normalized = normalize_license(identity)
    exact = SPDX_METADATA.get(normalized)
    if exact is not None:
        return exact
    identity_key = normalized.casefold()
    for spdx_id, metadata in SPDX_METADATA.items():
        if spdx_id.casefold() == identity_key:
            return metadata
    return None


def _license_mapping(
    component,
    identity,
    metadata,
    *,
    budgets: LicenseBudgets | None = None,
) -> dict:
    """Map one stored component-license identity to the public GRC contract."""
    identity = str(identity).strip()
    metadata = metadata if isinstance(metadata, dict) else None
    public_risk = PUBLIC_RISK_LEVEL.get(classify_license(identity), "unknown")
    mcd = classify_mcd_license(identity, budgets=budgets)
    name = metadata.get("name", identity) if metadata else identity
    return {
        "license_id": identity,
        "license_name": name,
        "license_full_name": name,
        "license_family": (
            metadata.get("family", "Unknown") if metadata else "Unknown"
        ),
        "risk_level": public_risk,
        "license_url": metadata.get("url", "") if metadata else "",
        "component_name": component.name,
        "component_version": component.version or "",
        "component_id": component.id,
        "file_path": "",
        "mcd_license_category": mcd.category,
        "mcd_license_label": mcd.label,
        "mcd_license_reason": mcd.reason,
        "mcd_license_recommendation": mcd.recommendation,
    }


def _raw_components(sbom_data: dict) -> list[dict]:
    raw = sbom_data.get("components")
    if not isinstance(raw, list):
        return []
    return [component for component in raw if isinstance(component, dict)]


def _raw_component_indexes(
    raw_components: list[dict],
) -> tuple[dict[str, dict], dict[tuple[str, str], dict | None]]:
    """Index exact purls and only unambiguous no-purl name/version rows."""
    by_purl: dict[str, dict] = {}
    by_name_version: dict[tuple[str, str], dict | None] = {}
    for raw in raw_components:
        raw_purl = raw.get("purl")
        if raw_purl:
            by_purl.setdefault(str(raw_purl), raw)
            continue
        key = (
            str(raw.get("name") or ""),
            str(raw.get("version") or ""),
        )
        if key in by_name_version:
            by_name_version[key] = None
        else:
            by_name_version[key] = raw
    return by_purl, by_name_version


def _raw_component_for(
    component,
    indexes: tuple[dict[str, dict], dict[tuple[str, str], dict | None]],
) -> dict | None:
    by_purl, by_name_version = indexes
    if component.purl:
        return by_purl.get(str(component.purl))
    return by_name_version.get(
        (str(component.name or ""), str(component.version or ""))
    )


def _string_path(value) -> str:
    return value if isinstance(value, str) and value else ""


def _component_file_path(raw_component: dict | None) -> str:
    if not isinstance(raw_component, dict):
        return ""
    for key in ("file_path", "path", "location"):
        direct = _string_path(raw_component.get(key))
        if direct:
            return direct

    evidence = raw_component.get("evidence")
    if isinstance(evidence, dict):
        occurrences = evidence.get("occurrences")
        if isinstance(occurrences, list):
            for occurrence in occurrences:
                if isinstance(occurrence, dict):
                    location = _string_path(occurrence.get("location"))
                    if location:
                        return location

    properties = raw_component.get("properties")
    if isinstance(properties, list):
        for prop in properties:
            if not isinstance(prop, dict):
                continue
            name = str(prop.get("name") or "").casefold()
            path_markers = ("file_path", "filepath", "location", ":path")
            if any(marker in name for marker in path_markers):
                value = _string_path(prop.get("value"))
                if value:
                    return value
    return ""


def _expand_component_licenses(
    component,
    raw_component,
    *,
    budgets: LicenseBudgets,
) -> list[dict]:
    raw_entries = (
        raw_component.get("licenses")
        if isinstance(raw_component, dict)
        else []
    ) or []
    identities = _license_identities(raw_entries, budgets=budgets)
    if not identities and component.licenses_json is not None:
        identities = _normalized_license_identities(
            coerce_license_entries(
                component.licenses_json,
                budgets=budgets,
            )
        )
    elif not identities and component.license:
        fallback = project_cyclonedx_licenses(
            [{"license": {"name": component.license}}],
            budgets=budgets,
        )
        identities = [
            entry.get("expression") or entry.get("id") or entry.get("name")
            for entry in fallback.entries
        ]
    file_path = _component_file_path(raw_component)
    mappings = []
    for identity in identities:
        mapping = _license_mapping(
            component,
            identity,
            _metadata_for(identity),
            budgets=budgets,
        )
        mapping["file_path"] = file_path
        mappings.append(mapping)
    return mappings


def _select_project_sbom(db, project_id, branch, scan_id):
    project = db.query(Project).filter(Project.id == project_id).first()
    if project is None:
        raise _grc_error(404, GRC_PROJECT_NOT_FOUND)
    query = db.query(ProjectSBOM).filter(ProjectSBOM.project_id == project_id)
    if scan_id is not None:
        sbom = (
            query.join(ScanTask, ScanTask.id == ProjectSBOM.scan_task_id)
            .filter(
                ProjectSBOM.scan_task_id == scan_id,
                ScanTask.project_id == project_id,
            )
            .order_by(ProjectSBOM.created_at.desc(), ProjectSBOM.id.desc())
            .first()
        )
    else:
        selected_branch = (
            branch
            if branch
            else resolve_default_branch_from_policy(db, project_id) or "main"
        )
        sbom = (
            query.filter(ProjectSBOM.branch == selected_branch)
            .order_by(ProjectSBOM.created_at.desc(), ProjectSBOM.id.desc())
            .first()
        )
    if sbom is None:
        raise _grc_error(
            404,
            GRC_SBOM_NOT_FOUND,
        )
    return project, sbom


def _license_sort_key(row):
    return (
        row["license_id"].casefold(),
        row["component_name"].casefold(),
        row["component_version"],
        row["component_id"],
    )


def _license_inputs(db, project_id, branch, scan_id):
    project, sbom = _select_project_sbom(db, project_id, branch, scan_id)
    sbom_data = _safe_json_dict(sbom.raw_sbom)
    indexes = _raw_component_indexes(_raw_components(sbom_data))
    components = (
        db.query(SBOMComponent)
        .filter(SBOMComponent.sbom_id == sbom.id)
        .order_by(SBOMComponent.id)
        .all()
    )
    return project, sbom, components, indexes


def _iter_license_rows(components, indexes, *, budgets: LicenseBudgets):
    for component in components:
        raw_component = _raw_component_for(component, indexes)
        yield from _expand_component_licenses(
            component,
            raw_component,
            budgets=budgets,
        )


def _license_rows(db, project_id, branch, scan_id):
    project, sbom, components, indexes = _license_inputs(
        db, project_id, branch, scan_id
    )
    budgets = get_license_budgets()
    rows = list(_iter_license_rows(components, indexes, budgets=budgets))
    rows.sort(key=_license_sort_key)
    return project, sbom, rows


def list_project_licenses(
    db,
    project_id,
    branch=None,
    scan_id=None,
    page=1,
    page_size=20,
) -> dict:
    """Return a stable page of component-license mappings for one SBOM."""
    _, sbom, components, indexes = _license_inputs(
        db, project_id, branch, scan_id
    )
    offset = (page - 1) * page_size
    prefix_size = offset + page_size
    total = 0
    budgets = get_license_budgets()

    def counted_rows():
        nonlocal total
        for row in _iter_license_rows(
            components,
            indexes,
            budgets=budgets,
        ):
            total += 1
            yield row

    prefix = nsmallest(
        prefix_size,
        counted_rows(),
        key=_license_sort_key,
    )
    return {
        "project_id": project_id,
        "branch": sbom.branch,
        "scan_id": sbom.scan_task_id,
        "items": prefix[offset:prefix_size],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def get_project_license_detail(
    db,
    project_id,
    license_id,
    branch=None,
    scan_id=None,
) -> dict:
    """Return exact license metadata and affected components."""
    requested_license_id = str(license_id)
    _, _, rows = _license_rows(db, project_id, branch, scan_id)
    matches = [
        row for row in rows if row["license_id"] == requested_license_id
    ]
    if not matches:
        raise _grc_error(
            404,
            GRC_LICENSE_NOT_FOUND,
        )
    first = matches[0]
    metadata = _metadata_for(first["license_id"])
    detail_keys = (
        "license_id",
        "license_name",
        "license_full_name",
        "license_family",
        "risk_level",
        "license_url",
        "mcd_license_category",
        "mcd_license_label",
        "mcd_license_reason",
        "mcd_license_recommendation",
    )
    return {
        **{key: first[key] for key in detail_keys},
        "description": metadata.get("description", "") if metadata else "",
        "components": [
            {
                "component_id": row["component_id"],
                "component_name": row["component_name"],
                "component_version": row["component_version"],
                "file_path": row["file_path"],
            }
            for row in matches
        ],
    }


def _setting_cap(key: str, default: int) -> int:
    try:
        return max(1, int(get_setting(key, str(default))))
    except (TypeError, ValueError):
        return default


def _component_label(component) -> str:
    version = str(component.version or "")
    return f"{component.name}@{version}" if version else component.name


def _path_resource_budget(
    max_paths: int,
    max_depth: int,
    node_count: int,
    edge_count: int,
) -> int:
    """Bound Yen/Dijkstra work using configured and loaded graph dimensions."""
    effective_depth = min(max_depth, node_count)
    return (
        (max_paths + 1)
        * (effective_depth + 1)
        * (node_count + edge_count + 1)
    )


def _path_discovery_budget(max_paths: int, max_depth: int) -> int:
    """Bound reverse-frontier rows/states before graph materialization."""
    return (max_paths + 1) * (max_depth + 1) ** 2


def _root_label(sbom: ProjectSBOM, project: Project) -> str:
    sbom_data = _safe_json_dict(sbom.raw_sbom)
    metadata = sbom_data.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    if isinstance(root, dict) and isinstance(root.get("name"), str):
        name = root["name"].strip()
        if name:
            return name
    return project.name


def assemble_component_paths(db, project_id, component_id) -> dict:
    """Walk one persisted SBOM graph backwards with deterministic hard caps."""
    project = db.query(Project).filter(Project.id == project_id).first()
    component = (
        db.query(SBOMComponent)
        .join(ProjectSBOM, ProjectSBOM.id == SBOMComponent.sbom_id)
        .filter(
            SBOMComponent.id == component_id,
            ProjectSBOM.project_id == project_id,
        )
        .first()
    )
    if project is None or component is None:
        raise _grc_error(
            404,
            GRC_COMPONENT_NOT_FOUND,
        )
    sbom = (
        db.query(ProjectSBOM)
        .filter(ProjectSBOM.id == component.sbom_id)
        .first()
    )
    base = {
        "component_id": component.id,
        "component_name": component.name,
        "component_version": component.version or "",
    }
    max_paths = _setting_cap("grc_dependency_path_max_paths", 100)
    max_depth = _setting_cap("grc_dependency_path_max_depth", 64)
    discovery_budget = _path_discovery_budget(max_paths, max_depth)
    discovery_batch_size = max_depth + 1

    parents_by_child: dict[int, set[int | None]] = {}
    ancestor_ids = {component.id}
    frontier = {component.id}
    discovered_edge_rows = 0
    while frontier:
        current_frontier = sorted(frontier)
        frontier = set()
        for offset in range(0, len(current_frontier), discovery_batch_size):
            remaining_rows = discovery_budget - discovered_edge_rows
            if remaining_rows <= 0:
                return {**base, "paths": [], "truncated": True}
            child_batch = current_frontier[
                offset:offset + discovery_batch_size
            ]
            edge_rows = (
                db.query(DependencyEdge)
                .filter(
                    DependencyEdge.sbom_id == component.sbom_id,
                    DependencyEdge.child_id.in_(child_batch),
                )
                .order_by(
                    DependencyEdge.parent_id,
                    DependencyEdge.child_id,
                    DependencyEdge.id,
                )
                .limit(remaining_rows + 1)
                .all()
            )
            if len(edge_rows) > remaining_rows:
                return {**base, "paths": [], "truncated": True}
            discovered_edge_rows += len(edge_rows)
            for edge in edge_rows:
                parents_by_child.setdefault(edge.child_id, set()).add(
                    edge.parent_id
                )
                if edge.parent_id is None or edge.parent_id in ancestor_ids:
                    continue
                if len(ancestor_ids) >= discovery_budget:
                    return {**base, "paths": [], "truncated": True}
                ancestor_ids.add(edge.parent_id)
                frontier.add(edge.parent_id)
    if component.id not in parents_by_child:
        return {**base, "paths": [], "truncated": False}

    by_id = {component.id: component}
    component_ids = sorted(ancestor_ids - {component.id})
    for offset in range(0, len(component_ids), discovery_batch_size):
        component_batch = component_ids[
            offset:offset + discovery_batch_size
        ]
        rows = (
            db.query(SBOMComponent)
            .filter(
                SBOMComponent.sbom_id == component.sbom_id,
                SBOMComponent.id.in_(component_batch),
            )
            .order_by(SBOMComponent.id)
            .all()
        )
        by_id.update((row.id, row) for row in rows)
    parents_by_child = {
        child_id: {
            parent_id
            for parent_id in parent_ids
            if parent_id is None or parent_id in by_id
        }
        for child_id, parent_ids in parents_by_child.items()
        if child_id in by_id
    }
    parents_by_child = {
        child_id: parent_ids
        for child_id, parent_ids in parents_by_child.items()
        if parent_ids
    }
    ancestor_ids = set(by_id)
    root_label = _root_label(sbom, project)

    shortest_to_target = {component.id: 0}
    ancestor_queue = deque([component.id])
    while ancestor_queue:
        child_id = ancestor_queue.popleft()
        for parent_id in parents_by_child.get(child_id, ()):
            if parent_id in shortest_to_target:
                continue
            shortest_to_target[parent_id] = shortest_to_target[child_id] + 1
            if parent_id is not None:
                ancestor_queue.append(parent_id)

    ancestor_ids = {
        node_id for node_id in shortest_to_target if node_id is not None
    }
    children_by_parent: dict[int | None, set[int]] = {}
    edge_count = 0
    for child_id in ancestor_ids:
        for parent_id in parents_by_child.get(child_id, ()):
            if parent_id is not None and parent_id not in ancestor_ids:
                continue
            children_by_parent.setdefault(parent_id, set()).add(child_id)
            edge_count += 1

    roots = [
        node_id
        for node_id in ancestor_ids
        if not parents_by_child.get(node_id)
    ]
    if None in shortest_to_target:
        roots.append(None)
    if not roots:
        return {**base, "paths": [], "truncated": True}

    def node_label(node_id):
        return (
            root_label
            if node_id is None
            else _component_label(by_id[node_id])
        )

    def node_sort_key(node_id):
        return (
            node_label(node_id).casefold(),
            -1 if node_id is None else node_id,
        )

    sorted_children = {
        parent_id: tuple(sorted(child_ids, key=node_sort_key))
        for parent_id, child_ids in children_by_parent.items()
    }
    roots.sort(key=node_sort_key)

    graph_nodes = set(ancestor_ids)
    if None in shortest_to_target:
        graph_nodes.add(None)
    indegree = {node_id: 0 for node_id in graph_nodes}
    for child_ids in sorted_children.values():
        for child_id in child_ids:
            indegree[child_id] += 1
    topology_queue = deque(
        sorted(
            (node_id for node_id, degree in indegree.items() if degree == 0),
            key=node_sort_key,
        )
    )
    longest_depth = {node_id: 0 for node_id in roots}
    processed_nodes = 0
    while topology_queue:
        node_id = topology_queue.popleft()
        processed_nodes += 1
        for child_id in sorted_children.get(node_id, ()):
            if node_id in longest_depth:
                longest_depth[child_id] = max(
                    longest_depth.get(child_id, 0),
                    longest_depth[node_id] + 1,
                )
            indegree[child_id] -= 1
            if indegree[child_id] == 0:
                topology_queue.append(child_id)
    cycle_seen = processed_nodes != len(graph_nodes)
    depth_truncated = (
        not cycle_seen
        and longest_depth.get(component.id, 0) > max_depth
    )

    effective_depth = min(max_depth, len(ancestor_ids))
    resource_budget = _path_resource_budget(
        max_paths,
        max_depth,
        len(ancestor_ids),
        edge_count,
    )
    source = object()
    accepted_paths = []
    accepted_set = set()
    alternative_paths = []
    alternative_set = set()
    operations = 0
    resource_exhausted = False
    sequence = count()

    def public_path(path):
        return path[1:] if path and path[0] is source else path

    def path_rank(path):
        visible_path = public_path(path)
        return (
            len(visible_path) - 1,
            tuple(node_label(node_id).casefold() for node_id in visible_path),
            tuple(
                -1 if node_id is None else node_id
                for node_id in visible_path
            ),
        )

    def shortest_path(start, banned_nodes, banned_edges, allowed_depth):
        nonlocal operations, resource_exhausted
        candidates = []

        def enqueue(path, depth, labels, ids):
            nonlocal resource_exhausted
            if len(candidates) >= resource_budget:
                resource_exhausted = True
                return False
            heappush(
                candidates,
                (
                    depth + shortest_to_target[path[-1]],
                    labels,
                    ids,
                    depth,
                    next(sequence),
                    path,
                ),
            )
            return True

        if start is source:
            for root in roots:
                if (source, root) in banned_edges or root in banned_nodes:
                    continue
                if not enqueue(
                    (source, root),
                    0,
                    (node_label(root).casefold(),),
                    (-1 if root is None else root,),
                ):
                    return None
        else:
            if start in banned_nodes:
                return None
            enqueue(
                (start,),
                0,
                (node_label(start).casefold(),),
                (-1 if start is None else start,),
            )

        settled = set()
        while candidates:
            if operations >= resource_budget:
                resource_exhausted = True
                return None
            _, labels, ids, depth, _, path = heappop(candidates)
            operations += 1
            node_id = path[-1]
            if node_id in settled:
                continue
            settled.add(node_id)
            if node_id == component.id:
                return path
            if depth >= allowed_depth:
                continue
            for child_id in sorted_children.get(node_id, ()):
                if (
                    child_id in banned_nodes
                    or (node_id, child_id) in banned_edges
                    or child_id in path
                ):
                    continue
                next_depth = depth + 1
                if (
                    next_depth
                    + shortest_to_target.get(child_id, effective_depth + 1)
                    > allowed_depth
                ):
                    continue
                next_path = (*path, child_id)
                if not enqueue(
                    next_path,
                    next_depth,
                    (*labels, node_label(child_id).casefold()),
                    (*ids, -1 if child_id is None else child_id),
                ):
                    return None
        return None

    first_path = shortest_path(source, set(), set(), effective_depth)
    if first_path is not None:
        accepted_paths.append(first_path)
        accepted_set.add(first_path)

    while (
        accepted_paths
        and len(accepted_paths) < max_paths + 1
        and not resource_exhausted
    ):
        previous_path = accepted_paths[-1]
        for spur_index in range(len(previous_path) - 1):
            root_path = previous_path[:spur_index + 1]
            spur_node = root_path[-1]
            banned_edges = {
                (path[spur_index], path[spur_index + 1])
                for path in accepted_paths
                if (
                    len(path) > spur_index + 1
                    and path[:spur_index + 1] == root_path
                )
            }
            banned_nodes = set(root_path[1:-1])
            prefix_depth = max(0, len(root_path) - 2)
            spur_path = shortest_path(
                spur_node,
                banned_nodes,
                banned_edges,
                effective_depth - prefix_depth,
            )
            if resource_exhausted:
                break
            if spur_path is None:
                continue
            candidate = (*root_path[:-1], *spur_path)
            if candidate in accepted_set or candidate in alternative_set:
                continue
            if len(alternative_paths) >= resource_budget:
                resource_exhausted = True
                break
            heappush(
                alternative_paths,
                (path_rank(candidate), next(sequence), candidate),
            )
            alternative_set.add(candidate)
        if resource_exhausted or not alternative_paths:
            break
        if operations >= resource_budget:
            resource_exhausted = True
            break
        _, _, next_path = heappop(alternative_paths)
        operations += 1
        alternative_set.remove(next_path)
        accepted_paths.append(next_path)
        accepted_set.add(next_path)

    visible_paths = [public_path(path) for path in accepted_paths[:max_paths]]
    projected = [
        {
            "path": [node_label(node_id) for node_id in path],
            "component_ids": list(path),
            "depth": len(path) - 1,
        }
        for path in visible_paths
    ]
    truncated = (
        resource_exhausted
        or cycle_seen
        or depth_truncated
        or len(accepted_paths) > max_paths
    )
    return {**base, "paths": projected, "truncated": truncated}
