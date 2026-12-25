"""Shared filter helpers for security-admin MCP analytics tools."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
VALID_STATUSES = {"open", "fixed", "suppressed", "accepted_risk"}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def normalize_severities(value: Any) -> list[str]:
    return [
        item
        for item in (str(v).strip().lower() for v in _as_list(value))
        if item in VALID_SEVERITIES
    ]


def normalize_statuses(value: Any) -> list[str]:
    return [
        item
        for item in (str(v).strip().lower() for v in _as_list(value))
        if item in VALID_STATUSES
    ]


def normalize_bool_filter(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().lower()
    if normalized in {"1", "true", "yes", "y"}:
        return True
    if normalized in {"0", "false", "no", "n"}:
        return False
    return None


def _to_naive_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


def _parse_iso_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None

    normalized = value.strip()
    if not normalized:
        return None
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"

    try:
        return _to_naive_utc(datetime.fromisoformat(normalized))
    except ValueError:
        return None


def parse_time_range(
    value: Mapping[str, Any] | None,
    *,
    now: datetime | None = None,
) -> tuple[datetime | None, datetime | None]:
    if not value or not isinstance(value, Mapping):
        return None, None

    preset = str(value.get("preset") or "").strip().lower()
    now = _to_naive_utc(now or datetime.now(UTC))
    if preset == "today":
        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        return start, now
    if preset == "yesterday":
        today = now.replace(hour=0, minute=0, second=0, microsecond=0)
        return today - timedelta(days=1), today
    if preset == "last_7_days":
        return now - timedelta(days=7), now
    if preset == "last_30_days":
        return now - timedelta(days=30), now
    if preset == "last_90_days":
        return now - timedelta(days=90), now

    since_raw = value.get("since")
    until_raw = value.get("until")
    since = _parse_iso_datetime(since_raw)
    until = _parse_iso_datetime(until_raw)
    return since, until
