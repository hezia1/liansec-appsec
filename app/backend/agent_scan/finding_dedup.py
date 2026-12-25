"""Agent Scan finding deduplication helpers."""

from __future__ import annotations

import copy
import re
from typing import Any

from backend.agent_scan.coverage import finding_coverage_item_ids

SEVERITY_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


def dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate findings only within the same source.

    Rule, AI, and sandbox findings are intentionally kept separate even when
    they point at the same risk and location, because independent sources are
    stronger evidence for the user.
    """

    deduped: dict[tuple[str, ...], dict[str, Any]] = {}
    order: list[tuple[str, ...]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        key = _dedupe_key(finding)
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = copy.deepcopy(finding)
            order.append(key)
            continue
        deduped[key] = _merge_findings(existing, finding)
    return [deduped[key] for key in order]


def _dedupe_key(finding: dict[str, Any]) -> tuple[str, ...]:
    source = str(finding.get("source") or "rule")
    primary_tag = _primary_tag(finding)
    file_path = str(finding.get("file_path") or "")
    line_number = finding.get("line_number")
    if file_path and line_number is not None:
        return (source, primary_tag, file_path, str(line_number))
    if file_path:
        return (source, primary_tag, file_path, _normalize_text(finding.get("title")))
    return (source, primary_tag, _runtime_marker(finding))


def _primary_tag(finding: dict[str, Any]) -> str:
    coverage_ids = finding_coverage_item_ids(finding)
    if coverage_ids:
        return coverage_ids[0]
    for field in ("risk_tag", "rule_id", "category"):
        value = finding.get(field)
        if value:
            return str(value)
    return "unknown"


def _runtime_marker(finding: dict[str, Any]) -> str:
    raw = finding.get("raw_json")
    if not isinstance(raw, dict):
        raw = finding
    sandbox_evidence = finding.get("sandbox_evidence")
    if not isinstance(sandbox_evidence, dict):
        sandbox_evidence = raw.get("sandbox_evidence")
    if isinstance(sandbox_evidence, dict):
        checklist_item = sandbox_evidence.get("checklist_item")
        if isinstance(checklist_item, dict) and checklist_item.get("id"):
            return f"checklist:{checklist_item['id']}"
        for field in ("behavior", "category", "id"):
            if sandbox_evidence.get(field):
                return f"{field}:{sandbox_evidence[field]}"
    for field in ("id", "category", "title"):
        if raw.get(field):
            return f"{field}:{_normalize_text(raw[field])}"
    return _normalize_text(finding.get("title"))


def _merge_findings(
    existing: dict[str, Any],
    candidate: dict[str, Any],
) -> dict[str, Any]:
    existing_count = int(existing.get("dedupe_count") or 1)
    candidate_count = int(candidate.get("dedupe_count") or 1)
    existing_rank = SEVERITY_RANK.get(str(existing.get("severity")).upper(), 99)
    candidate_rank = SEVERITY_RANK.get(str(candidate.get("severity")).upper(), 99)
    base = copy.deepcopy(candidate if candidate_rank < existing_rank else existing)
    # A shared primary tag does not imply identical secondary coverage.
    ids = sorted(set(finding_coverage_item_ids(existing)) | set(finding_coverage_item_ids(candidate)))
    if ids:
        raw = base.get("raw_json")
        if isinstance(raw, dict):
            raw["coverage_item_ids"] = ids
        else:
            base["coverage_item_ids"] = ids
    base["dedupe_count"] = existing_count + candidate_count
    return base


def _normalize_text(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip().lower())
