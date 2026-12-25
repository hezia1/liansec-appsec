"""Lifecycle helpers for Agent Scan retest runs."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Mapping

from sqlalchemy.orm import Session

from backend.agent_scan.models import AgentScanFinding

RETEST_LIFECYCLE_STATUSES = {
    "still_open",
    "fixed",
    "needs_review",
    "not_reachable",
}
_RETEST_VERDICT_TO_LIFECYCLE = {
    "fixed": "fixed",
    "resolved": "fixed",
    "still_open": "still_open",
    "still_present": "still_open",
    "not_fixed": "still_open",
    "needs_review": "needs_review",
    "unable_to_verify": "needs_review",
    "inconclusive": "needs_review",
    "not_reachable": "not_reachable",
}
_PASTED_SOURCE_ENTRY_NAMES = (
    "SKILL.md",
    "source.py",
    "source.js",
    "source.txt",
)


def is_active_agent_scan_finding(
    finding: Mapping[str, Any] | AgentScanFinding,
) -> bool:
    """Return whether a finding contributes to the current risk posture."""
    lifecycle_status = str(
        _value_from_finding(finding, "lifecycle_status") or ""
    ).lower()
    workflow_status = str(_value_from_finding(finding, "status") or "").lower()
    ai_verdict = str(_value_from_finding(finding, "ai_verdict") or "").upper()
    suppression_type = _value_from_finding(finding, "suppression_type")
    return (
        lifecycle_status != "fixed"
        and workflow_status != "fixed"
        and ai_verdict != "FP"
        and not suppression_type
    )


def _value_from_finding(
    finding: Mapping[str, Any] | AgentScanFinding,
    key: str,
) -> Any:
    if isinstance(finding, Mapping):
        return finding.get(key)
    return getattr(finding, key, None)


def exact_evidence_anchor(
    finding: Mapping[str, Any] | AgentScanFinding,
) -> tuple[str | None, str | None]:
    """Return a source-exact evidence string and its storage provenance."""
    raw = _value_from_finding(finding, "raw_json")
    raw = raw if isinstance(raw, Mapping) else {}
    candidates = (
        ("matched_text", _value_from_finding(finding, "matched_text")),
        ("raw_json.matched_text", raw.get("matched_text")),
        ("raw_json.vulnerable_code", raw.get("vulnerable_code")),
        ("raw_json.evidence", raw.get("evidence")),
    )
    for provenance, value in candidates:
        if isinstance(value, str) and value.strip():
            return value, provenance
    return None, None


def agent_scan_finding_fingerprint(
    finding: Mapping[str, Any] | AgentScanFinding,
) -> str:
    title = _value_from_finding(finding, "title") or _value_from_finding(
        finding,
        "description",
    )
    identity = {
        "source": str(_value_from_finding(finding, "source") or ""),
        "rule_id": str(_value_from_finding(finding, "rule_id") or ""),
        "file_path": str(_value_from_finding(finding, "file_path") or ""),
        "line_number": str(_value_from_finding(finding, "line_number") or ""),
        "title": str(title or ""),
    }
    encoded = json.dumps(identity, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def baseline_finding_snapshot(finding: AgentScanFinding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "fingerprint": finding.fingerprint or agent_scan_finding_fingerprint(finding),
        "source": finding.source,
        "category": finding.category,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity,
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "matched_text": finding.matched_text,
        "description": finding.description,
        "recommendation": finding.recommendation,
    }


def _normalized_current_findings(
    current_findings: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for finding in current_findings:
        if finding.get("baseline_finding_id") not in (None, ""):
            continue
        fingerprint = finding.get("fingerprint") or agent_scan_finding_fingerprint(finding)
        result[str(fingerprint)] = finding
    return result


def _current_findings_by_baseline_id(
    current_findings: list[dict[str, Any]],
) -> dict[int, list[dict[str, Any]]]:
    result: dict[int, list[dict[str, Any]]] = {}
    for finding in current_findings:
        try:
            baseline_id = int(str(finding.get("baseline_finding_id") or ""))
        except (TypeError, ValueError):
            continue
        lifecycle_status = str(finding.get("lifecycle_status") or "").lower()
        if lifecycle_status not in RETEST_LIFECYCLE_STATUSES:
            for key in ("verdict", "fix_state"):
                alias = str(finding.get(key) or "").strip().lower()
                lifecycle_status = _RETEST_VERDICT_TO_LIFECYCLE.get(alias, "")
                if lifecycle_status:
                    break
        if lifecycle_status not in RETEST_LIFECYCLE_STATUSES:
            continue
        normalized = dict(finding)
        normalized["lifecycle_status"] = lifecycle_status
        result.setdefault(baseline_id, []).append(normalized)
    return result


def _verifier_identity_conflicts(
    baseline: AgentScanFinding,
    verifier_result: Mapping[str, Any],
) -> bool:
    baseline_fingerprint = baseline.fingerprint or agent_scan_finding_fingerprint(
        baseline
    )
    baseline_raw = baseline.raw_json if isinstance(baseline.raw_json, Mapping) else {}
    baseline_location = baseline_raw.get("location")
    if not baseline_location and baseline.file_path:
        baseline_location = baseline.file_path
        if baseline.line_number is not None:
            baseline_location = f"{baseline_location}:{baseline.line_number}"
    expected = {
        "fingerprint": baseline_fingerprint,
        "source": baseline.source,
        "category": baseline.category,
        "rule_id": baseline.rule_id,
        "title": baseline.title,
        "severity": baseline.severity,
        "original_severity": baseline.original_severity or baseline.severity,
        "effective_severity": baseline.effective_severity or baseline.severity,
        "risk_tag": baseline.risk_tag,
        "file_path": baseline.file_path,
        "line_number": baseline.line_number,
        "matched_text": baseline.matched_text,
        "cwe_id": baseline.cwe_id,
        # Agent Scan's production finding contract uses these aliases before
        # storage normalization. They must participate in the risk-decreasing
        # lifecycle check as well as the canonical database field names.
        "location": baseline_location,
        "line_start": baseline_raw.get("line_start", baseline.line_number),
        "line_end": baseline_raw.get("line_end", baseline.line_number),
        "cwe_ids": baseline_raw.get("cwe_ids")
        or ([baseline.cwe_id] if baseline.cwe_id else None),
        "vulnerable_code": baseline_raw.get("vulnerable_code")
        or baseline.matched_text,
    }
    for key, baseline_value in expected.items():
        verifier_value = verifier_result.get(key)
        if verifier_value in (None, ""):
            continue
        if baseline_value in (None, ""):
            return True
        if key == "cwe_ids":
            expected_values = (
                baseline_value
                if isinstance(baseline_value, (list, tuple, set))
                else [baseline_value]
            )
            actual_values = (
                verifier_value
                if isinstance(verifier_value, (list, tuple, set))
                else [verifier_value]
            )
            expected_value = tuple(
                sorted(str(value).strip().upper() for value in expected_values)
            )
            actual_value = tuple(
                sorted(str(value).strip().upper() for value in actual_values)
            )
        else:
            expected_value = str(baseline_value).strip()
            actual_value = str(verifier_value).strip()
        if key in {"source", "category", "severity", "original_severity", "effective_severity"}:
            expected_value = expected_value.casefold()
            actual_value = actual_value.casefold()
        if actual_value != expected_value:
            return True
    return False


def _select_verifier_result(
    baseline: AgentScanFinding,
    candidates: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if not candidates:
        return None
    normalized: list[dict[str, Any]] = []
    for candidate in candidates:
        item = dict(candidate)
        if (
            item.get("lifecycle_status") == "fixed"
            and _verifier_identity_conflicts(baseline, item)
        ):
            item["lifecycle_status"] = "needs_review"
            item["retest_identity_conflict"] = True
        normalized.append(item)

    # Conflicting or duplicate model claims fail toward the risk-preserving
    # outcome. A FIXED verdict is accepted only when no stronger uncertainty
    # or still-open evidence exists.
    rank = {
        "fixed": 0,
        "not_reachable": 1,
        "needs_review": 2,
        "still_open": 3,
    }
    selected = max(
        normalized,
        key=lambda item: rank.get(str(item.get("lifecycle_status") or ""), 2),
    )
    selected = dict(selected)
    if len(normalized) > 1:
        selected["retest_verifier_candidates"] = normalized
    return selected


def _safe_workspace_file(
    workspace_root: str | None,
    file_path: str | None,
    *,
    pasted_source: bool = False,
    pasted_source_entry_file: str | None = None,
) -> Path | None:
    if not workspace_root or not file_path:
        return None
    try:
        root = Path(workspace_root).resolve()
    except (OSError, RuntimeError):
        return None

    if pasted_source and file_path == "source":
        if not pasted_source_entry_file:
            return None
        entry_path = Path(pasted_source_entry_file)
        if entry_path.name not in _PASTED_SOURCE_ENTRY_NAMES:
            return None
        if not entry_path.is_absolute():
            entry_path = root / entry_path
        if entry_path.is_symlink():
            return None
        try:
            candidate = entry_path.resolve()
        except (OSError, RuntimeError):
            return None
        if candidate.parent != root or not candidate.is_file():
            return None
        extractor_entries = []
        for entry_name in _PASTED_SOURCE_ENTRY_NAMES:
            possible_entry = root / entry_name
            if possible_entry.is_symlink():
                return None
            try:
                resolved_entry = possible_entry.resolve()
            except (OSError, RuntimeError):
                return None
            if resolved_entry.is_file():
                if resolved_entry.parent != root:
                    return None
                extractor_entries.append(resolved_entry)
        if extractor_entries != [candidate]:
            return None
        return candidate

    try:
        candidate = (root / file_path).resolve()
    except (OSError, RuntimeError):
        return None
    try:
        common = os.path.commonpath([str(root), str(candidate)])
    except ValueError:
        return None
    if common != str(root):
        return None
    return candidate


def _missing_baseline_status(
    finding: AgentScanFinding,
    workspace_root: str | None,
    *,
    source_type: str | None = None,
    source_entry_file: str | None = None,
) -> str | None:
    candidate = _safe_workspace_file(
        workspace_root,
        finding.file_path,
        pasted_source=source_type == "source_code",
        pasted_source_entry_file=source_entry_file,
    )
    if candidate is None:
        return "not_reachable"
    try:
        if not candidate.is_file():
            return "not_reachable"
    except OSError:
        return "not_reachable"
    evidence, _provenance = exact_evidence_anchor(finding)
    if not evidence:
        return None
    try:
        content = candidate.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return "not_reachable"
    return "still_open" if evidence in content else "fixed"


def _copy_baseline_as_lifecycle_result(
    finding: AgentScanFinding,
    *,
    run_id: int,
    task_id: int,
    lifecycle_status: str,
) -> dict[str, Any]:
    evidence, _provenance = exact_evidence_anchor(finding)
    return {
        "scan_task_id": task_id,
        "scan_run_id": run_id,
        "baseline_finding_id": finding.id,
        "source": finding.source,
        "category": finding.category,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity,
        "original_severity": finding.original_severity,
        "effective_severity": finding.effective_severity,
        "risk_tag": finding.risk_tag,
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "matched_text": evidence,
        "context": finding.context,
        "description": finding.description,
        "recommendation": finding.recommendation,
        "cwe_id": finding.cwe_id,
        "target_types": finding.target_types,
        "ai_verdict": finding.ai_verdict,
        "ai_confidence": finding.ai_confidence,
        "ai_reason": finding.ai_reason,
        "lifecycle_status": lifecycle_status,
        "status": "fixed" if lifecycle_status == "fixed" else "open",
        "fingerprint": finding.fingerprint or agent_scan_finding_fingerprint(finding),
        "raw_json": {
            "retest": {
                "baseline_finding_id": finding.id,
                "lifecycle_status": lifecycle_status,
            }
        },
    }


def _copy_baseline_with_verifier_result(
    finding: AgentScanFinding,
    verifier_result: Mapping[str, Any],
    *,
    run_id: int,
    task_id: int,
    lifecycle_status: str | None = None,
) -> dict[str, Any]:
    """Keep baseline identity authoritative for an AI lifecycle verdict.

    A model can attach a valid ``baseline_finding_id`` to an unrelated finding.
    Retest output must therefore never inherit customer-facing vulnerability
    identity (including severity) from the verifier result.  The raw verifier
    payload remains available as lifecycle evidence without becoming a new
    finding.
    """
    resolved_lifecycle_status = lifecycle_status or str(
        verifier_result.get("lifecycle_status") or ""
    )
    result = _copy_baseline_as_lifecycle_result(
        finding,
        run_id=run_id,
        task_id=task_id,
        lifecycle_status=resolved_lifecycle_status,
    )
    result["raw_json"]["retest"]["verifier_finding"] = dict(verifier_result)
    return result


def retest_findings_from_scan_result(
    db: Session,
    *,
    baseline_findings: list[AgentScanFinding],
    current_findings: list[dict[str, Any]],
    run_id: int,
    task_id: int,
    workspace_root: str | None,
    source_type: str | None = None,
    source_entry_file: str | None = None,
) -> list[dict[str, Any]]:
    # The session argument is reserved for future DB-backed verifier metadata.
    _ = db
    current_by_baseline_id = _current_findings_by_baseline_id(current_findings)
    current_by_fp = _normalized_current_findings(current_findings)
    retest_results: list[dict[str, Any]] = []
    for baseline in baseline_findings:
        computed_fingerprint = agent_scan_finding_fingerprint(baseline)
        fingerprint = baseline.fingerprint or computed_fingerprint
        current = current_by_fp.get(fingerprint) or current_by_fp.get(
            computed_fingerprint
        )
        if current:
            retest_results.append(
                _copy_baseline_with_verifier_result(
                    baseline,
                    current,
                    run_id=run_id,
                    task_id=task_id,
                    lifecycle_status="still_open",
                )
            )
            continue
        deterministic_status = _missing_baseline_status(
            baseline,
            workspace_root,
            source_type=source_type,
            source_entry_file=source_entry_file,
        )
        if deterministic_status is not None:
            retest_results.append(
                _copy_baseline_as_lifecycle_result(
                    baseline,
                    run_id=run_id,
                    task_id=task_id,
                    lifecycle_status=deterministic_status,
                )
            )
            continue
        current_by_id = _select_verifier_result(
            baseline,
            current_by_baseline_id.get(baseline.id, []),
        )
        if current_by_id:
            retest_results.append(
                _copy_baseline_with_verifier_result(
                    baseline,
                    current_by_id,
                    run_id=run_id,
                    task_id=task_id,
                )
            )
            continue
        retest_results.append(
            _copy_baseline_as_lifecycle_result(
                baseline,
                run_id=run_id,
                task_id=task_id,
                lifecycle_status="needs_review",
            )
        )
    return retest_results
