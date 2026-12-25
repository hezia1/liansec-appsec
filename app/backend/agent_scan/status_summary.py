"""Derived Agent Scan status summaries for API and UI wording."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from backend.agent_scan.coverage import RUNTIME_GROUP, coverage_item_status, coverage_summary
from backend.agent_scan.timezone import format_beijing_datetime


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _event_data(event: Any) -> dict[str, Any]:
    raw = _get(event, "data", None)
    if raw is None:
        raw = _get(event, "data_json", None)
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def _parse_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = f"{raw[:-1]}+00:00"
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


def _same_timezone_shape(value: datetime, reference: datetime) -> datetime:
    if value.tzinfo is not None and reference.tzinfo is None:
        return value.replace(tzinfo=None)
    if value.tzinfo is None and reference.tzinfo is not None:
        return value.replace(tzinfo=reference.tzinfo)
    return value


def current_attempt_events(task: Any, events: list[Any] | None) -> list[Any]:
    if not events:
        return []
    started_at = _get(task, "started_at", None)
    if not isinstance(started_at, datetime):
        if _get(task, "status", None) in {"pending", "running"}:
            return []
        return events
    result = []
    for event in events:
        created_at = _parse_datetime(_get(event, "created_at", None))
        if created_at is None:
            result.append(event)
            continue
        if _same_timezone_shape(created_at, started_at) >= started_at:
            result.append(event)
    return result


def _log_markers(task: Any) -> list[str]:
    text = str(_get(task, "log_text", "") or "")
    markers = []
    for marker in (
        "Sandbox manually triggered",
        "Sandbox verification started",
        "Sandbox verification finished",
        "Sandbox verification timed out",
        "Sandbox complete",
    ):
        if marker in text:
            markers.append(marker)
    return markers


def _derived_from_historical(task: Any) -> bool:
    return not isinstance(_get(task, "started_at", None), datetime) and _get(
        task, "status", None
    ) not in {"pending", "running"}


def _runtime_items(checklist: dict[str, Any] | None) -> list[dict[str, Any]]:
    matrix = checklist.get("coverage_matrix") if isinstance(checklist, dict) else None
    items = matrix.get("items") if isinstance(matrix, dict) else None
    if not isinstance(items, list):
        return []
    return [
        item
        for item in items
        if isinstance(item, dict) and item.get("group") == RUNTIME_GROUP
    ]


def _runtime_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"total": len(items), "covered": 0, "not_run": 0, "skipped": 0}
    for item in items:
        status = coverage_item_status(item)
        if status == "not_run":
            counts["not_run"] += 1
        elif status == "skipped":
            counts["skipped"] += 1
        elif status in {"found", "clean"}:
            counts["covered"] += 1
    return counts


def _sandbox_requested(task: Any, events: list[Any]) -> bool:
    raw_scan_config = _get(task, "scan_config", {})
    scan_config = raw_scan_config if isinstance(raw_scan_config, dict) else {}
    if bool(_get(task, "sandbox_enabled", False)) or bool(
        scan_config.get("sandbox_enabled")
    ):
        return True
    if _get(task, "sandbox_status", None) or isinstance(
        _get(task, "sandbox_result", None), dict
    ):
        return True
    if any(_get(event, "stage", "") == "agent_sandbox" for event in events):
        return True
    return any(marker.startswith("Sandbox") for marker in _log_markers(task))


def _event_ids(events: list[Any]) -> list[int]:
    return [_get(event, "id") for event in events if isinstance(_get(event, "id"), int)]


def _sandbox_events(events: list[Any]) -> list[Any]:
    return [event for event in events if _get(event, "stage", None) == "agent_sandbox"]


def _filter_events_since(events: list[Any], boundary: datetime) -> list[Any]:
    result = []
    for event in events:
        created_at = _parse_datetime(_get(event, "created_at", None))
        if created_at is None:
            result.append(event)
            continue
        if _same_timezone_shape(created_at, boundary) >= boundary:
            result.append(event)
    return result


def _current_sandbox_attempt_events(task: Any, events: list[Any]) -> list[Any]:
    sandbox_events = _sandbox_events(events)
    if not sandbox_events:
        return []

    sandbox_started_at = _get(task, "sandbox_started_at", None)
    if isinstance(sandbox_started_at, datetime):
        return _filter_events_since(sandbox_events, sandbox_started_at)

    explicit = _get(task, "sandbox_status", None)
    has_previous_terminal_snapshot = bool(_get(task, "sandbox_completed_at", None)) or isinstance(
        _get(task, "sandbox_result", None), dict
    )
    if explicit in {"pending", "running"} and not has_previous_terminal_snapshot:
        latest_manual_trigger: datetime | None = None
        for event in sandbox_events:
            message = str(_get(event, "message", "") or "").lower()
            if (
                "sandbox manually triggered" not in message
                and "sandbox auto-triggered" not in message
            ):
                continue
            created_at = _parse_datetime(_get(event, "created_at", None))
            if created_at is None:
                continue
            if latest_manual_trigger is None or _same_timezone_shape(
                created_at, latest_manual_trigger
            ) >= latest_manual_trigger:
                latest_manual_trigger = created_at
        if latest_manual_trigger is not None:
            return _filter_events_since(sandbox_events, latest_manual_trigger)
        return []

    return sandbox_events


def _has_timeout_marker(task: Any, events: list[Any]) -> bool:
    explicit = _get(task, "sandbox_status", None)
    if explicit == "timeout":
        return True
    if explicit:
        return False
    result = _get(task, "sandbox_result", None)
    if isinstance(result, dict) and (
        result.get("timed_out") is True or result.get("classification") == "timeout"
    ):
        return True
    for event in _sandbox_events(events):
        data = _event_data(event)
        message = str(_get(event, "message", "") or "").lower()
        if (
            data.get("timed_out") is True
            or "timeout" in message
            or "timed out" in message
        ):
            return True
    return "Sandbox verification timed out" in _log_markers(task)


def _event_messages(events: list[Any]) -> str:
    return "\n".join(str(_get(event, "message", "") or "") for event in events).lower()


def _effective_sandbox_status(task: Any, events: list[Any]) -> str:
    explicit = _get(task, "sandbox_status", None)
    if explicit:
        return explicit
    messages = _event_messages(_sandbox_events(events))
    markers = "\n".join(_log_markers(task)).lower()
    combined = f"{messages}\n{markers}"
    if "timed out" in combined or "timeout" in combined:
        return "timeout"
    if "failed" in combined or "failure" in combined:
        return "failed"
    if "sandbox verification finished" in combined or "sandbox complete" in combined:
        return "completed"
    if "sandbox verification started" in combined:
        return "running"
    if "sandbox manually triggered" in combined or "queued" in combined:
        return "pending"
    return "not_enabled"


def _runtime_explanation(status: str, counts: dict[str, int]) -> str:
    if status == "not_applicable":
        return "No runtime coverage checks apply to this task."
    if status == "not_enabled":
        return (
            "Runtime checks exist, but sandbox verification was not enabled for this "
            "task."
        )
    if status == "pending":
        return "Sandbox verification was requested and is waiting to run."
    if status == "running":
        return "Sandbox verification is currently running."
    if status == "failed":
        return "Sandbox verification failed before runtime coverage could be completed."
    if status == "timeout":
        return (
            "Sandbox verification timed out before runtime coverage could be "
            "completed."
        )
    if status == "covered":
        return "Runtime checks are covered by sandbox/runtime evidence."
    if status in {"partial", "not_covered"}:
        return (
            f"Sandbox finished, but {counts['not_run']}/{counts['total']} runtime "
            "coverage items still have no matching evidence."
        )
    return "Stored historical task data is insufficient to determine runtime state."


def derive_runtime_coverage_summary(
    task: Any,
    checklist: dict[str, Any] | None,
    *,
    diagnostic_events: list[Any] | None = None,
) -> dict[str, Any]:
    current_events = _current_sandbox_attempt_events(
        task, current_attempt_events(task, diagnostic_events)
    )
    items = _runtime_items(checklist)
    counts = _runtime_counts(items)
    sandbox_status = _effective_sandbox_status(task, current_events)
    lifecycle_status = sandbox_status
    requested = _sandbox_requested(task, current_events)

    if not isinstance(checklist, dict):
        status, reason = "unknown", "insufficient_historical_data"
    elif counts["total"] == 0:
        status, reason = "not_applicable", "no_runtime_items"
    elif not requested:
        status, reason = "not_enabled", "sandbox_not_enabled"
    elif _has_timeout_marker(task, current_events):
        status, reason = "timeout", "sandbox_timeout"
        lifecycle_status = "timeout"
    elif sandbox_status == "pending":
        status, reason = "pending", "sandbox_pending"
    elif sandbox_status == "running":
        status, reason = "running", "sandbox_running"
    elif sandbox_status == "failed":
        status, reason = "failed", "sandbox_failed"
    elif sandbox_status == "completed" and counts["not_run"] == 0:
        status, reason = "covered", "runtime_covered"
    elif sandbox_status == "completed" and counts["covered"] > 0:
        status, reason = "partial", "partial_runtime_evidence"
    elif sandbox_status == "completed":
        status, reason = "not_covered", "runtime_evidence_missing"
    else:
        status, reason = "unknown", "insufficient_historical_data"
        lifecycle_status = "unknown" if not requested else lifecycle_status

    legacy = (
        coverage_summary(checklist.get("coverage_matrix"))
        if isinstance(checklist, dict)
        else None
    )
    if legacy is None:
        legacy = {
            "found": 0,
            "clean": 0,
            "not_run": counts["not_run"],
            "skipped": counts["skipped"],
            "runtime_pending": counts["not_run"] > 0,
        }

    return {
        "coverage_summary": legacy,
        "sandbox_lifecycle_status": lifecycle_status,
        "runtime_coverage_status": status,
        "runtime_coverage_reason": reason,
        "runtime_coverage_explanation": _runtime_explanation(status, counts),
        "runtime_coverage_evidence": {
            "sandbox_requested": requested,
            "sandbox_status": sandbox_status,
            "sandbox_started_at": format_beijing_datetime(
                _get(task, "sandbox_started_at", None)
            ),
            "sandbox_completed_at": format_beijing_datetime(
                _get(task, "sandbox_completed_at", None)
            ),
            "runtime_items_total": counts["total"],
            "runtime_items_not_run": counts["not_run"],
            "runtime_items_covered": counts["covered"],
            "diagnostic_event_ids": _event_ids(current_events),
            "log_markers": _log_markers(task),
            "derived_from_historical_data": _derived_from_historical(task),
        },
        "runtime_coverage_summary": counts,
    }


def _ai_events(events: list[Any]) -> list[Any]:
    return [event for event in events if _get(event, "stage", None) == "agent_ai"]


def _ai_finding_count(data: dict[str, Any]) -> int:
    try:
        count = int(data.get("finding_count") or data.get("collected_findings") or 0)
    except (TypeError, ValueError):
        count = 0
    for item in data.get("round_diagnostics", []) or []:
        if not isinstance(item, dict):
            continue
        try:
            count = max(count, int(item.get("collected_findings") or 0))
        except (TypeError, ValueError):
            pass
    return count


def _ai_timeout(data: dict[str, Any]) -> bool:
    if data.get("timeout") is True or data.get("timed_out") is True:
        return True
    return any(
        isinstance(item, dict) and (item.get("timeout") or item.get("timed_out"))
        for item in data.get("round_diagnostics", []) or []
    )


def _ai_malformed(data: dict[str, Any]) -> bool:
    for item in data.get("round_diagnostics", []) or []:
        if not isinstance(item, dict):
            continue
        try:
            if int(item.get("malformed_findings") or 0) > 0:
                return True
        except (TypeError, ValueError):
            continue
    return False


def _ai_max_turns(data: dict[str, Any]) -> bool:
    if data.get("hit_max_turns") or data.get("max_turns_reached"):
        return True
    return any(
        isinstance(item, dict)
        and (item.get("hit_max_turns") or item.get("max_turns_reached"))
        for item in data.get("round_diagnostics", []) or []
    )


def _ai_error(data: dict[str, Any]) -> bool:
    if data.get("error"):
        return True
    return any(
        isinstance(item, dict)
        and (
            item.get("error")
            or item.get("error_type")
            or item.get("parse_error")
            or item.get("returncode") not in (None, 0)
        )
        for item in data.get("round_diagnostics", []) or []
    )


def derive_ai_stage_summary(
    task: Any, diagnostic_events: list[Any] | None
) -> dict[str, Any]:
    if _get(task, "scan_mode", None) == "rules_only":
        return {
            "ai_stage_status": "not_run",
            "ai_stage_reason": "scan_mode_rules_only",
            "ai_stage_warnings": [],
        }
    events = _ai_events(current_attempt_events(task, diagnostic_events))
    if not events:
        return {
            "ai_stage_status": "not_run",
            "ai_stage_reason": "no_current_attempt",
            "ai_stage_warnings": [],
        }
    data = _event_data(events[-1])
    count = _ai_finding_count(data)
    timeout = _ai_timeout(data)
    error = _ai_error(data)
    malformed = _ai_malformed(data)
    max_turns = _ai_max_turns(data)
    warnings = []
    if timeout:
        warnings.append("timeout")
    if error and not timeout:
        warnings.append("error")
    if malformed:
        warnings.append("malformed_output")
    if max_turns:
        warnings.append("max_turns")
    if count > 0 and warnings:
        return {
            "ai_stage_status": "completed_with_warnings",
            "ai_stage_reason": "partial_results",
            "ai_stage_warnings": warnings,
        }
    if count == 0 and timeout:
        return {
            "ai_stage_status": "timeout",
            "ai_stage_reason": "timeout",
            "ai_stage_warnings": [],
        }
    if count == 0 and error:
        return {
            "ai_stage_status": "failed",
            "ai_stage_reason": "returncode",
            "ai_stage_warnings": [],
        }
    if malformed:
        return {
            "ai_stage_status": "completed_with_warnings",
            "ai_stage_reason": "malformed_output",
            "ai_stage_warnings": warnings,
        }
    if max_turns:
        return {
            "ai_stage_status": "completed_with_warnings",
            "ai_stage_reason": "max_turns",
            "ai_stage_warnings": warnings,
        }
    return {
        "ai_stage_status": "completed",
        "ai_stage_reason": "none",
        "ai_stage_warnings": warnings,
    }
