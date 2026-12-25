"""Agent Scan API timezone serialization helpers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone


BEIJING_TZ = timezone(timedelta(hours=8))


def format_beijing_datetime(value: datetime | None) -> str | None:
    """Return an ISO-8601 Beijing-time string for API responses.

    Agent Scan stores legacy timestamps as UTC-naive datetimes. Treat naive
    values as UTC before converting, while preserving aware timestamps as their
    represented instant.
    """
    if value is None:
        return None
    normalized = value.replace(tzinfo=UTC) if value.tzinfo is None else value
    beijing_time = normalized.astimezone(BEIJING_TZ)
    timespec = "microseconds" if beijing_time.microsecond else "seconds"
    return beijing_time.isoformat(timespec=timespec)
