"""Trivy DB/cache lifecycle helpers."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.core.config import get_setting

logger = logging.getLogger(__name__)

DEFAULT_TRIVY_CACHE_DIR = "/app/data/trivy"


class TrivyDbDiagnosticError(RuntimeError):
    """Typed diagnostic error for Trivy DB lifecycle operations."""

    def __init__(
        self,
        message: str,
        diagnostic_code: str,
        status: dict[str, Any] | None = None,
    ):
        super().__init__(message)
        self.diagnostic_code = diagnostic_code
        self.status = status or {}


def _bounded_int(
    value: Any,
    default: str,
    *,
    minimum: int = 1,
    maximum: int | None = 3600,
) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return int(default)
    if parsed < minimum:
        return int(default)
    if maximum is not None and parsed > maximum:
        return maximum
    return parsed


def _setting_int(
    key: str,
    default: str,
    *,
    minimum: int = 1,
    maximum: int | None = 3600,
) -> int:
    return _bounded_int(
        get_setting(key, default),
        default,
        minimum=minimum,
        maximum=maximum,
    )


def _setting_bool(key: str, default: bool) -> bool:
    raw = get_setting(key, "true" if default else "false")
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def _bounded_text(value: Any, limit: int = 1000) -> str:
    text = "" if value is None else str(value)
    if len(text) <= limit:
        return text
    return text[:limit]


def get_trivy_cache_dir() -> str:
    """Return the configured Trivy cache directory."""
    return os.getenv("TRIVY_CACHE_DIR") or DEFAULT_TRIVY_CACHE_DIR


def trivy_cache_dir() -> str:
    """Public cache directory helper used by Trivy lifecycle callers."""
    return get_trivy_cache_dir()


def build_trivy_scan_env(
    *,
    base_env: dict[str, str] | None = None,
    cache_dir: str | None = None,
    allow_db_update: bool = False,
) -> dict[str, str]:
    """Build a Trivy scan environment with predictable DB update behavior."""
    env = dict(os.environ if base_env is None else base_env)
    resolved_cache_dir = cache_dir or get_trivy_cache_dir()
    env["TRIVY_CACHE_DIR"] = resolved_cache_dir
    if not allow_db_update:
        env["TRIVY_SKIP_DB_UPDATE"] = "true"
    else:
        env.pop("TRIVY_SKIP_DB_UPDATE", None)
    return env


def trivy_scan_env(
    *,
    base_env: dict[str, str] | None = None,
    cache_dir: str | None = None,
    allow_db_update: bool = False,
) -> dict[str, str]:
    """Public scan env helper used by Trivy scan callers."""
    return build_trivy_scan_env(
        base_env=base_env,
        cache_dir=cache_dir,
        allow_db_update=allow_db_update,
    )


def cleanup_stale_trivy_temp_dirs(
    cache_dir: str | None = None,
    retention_days: int | None = None,
    now: datetime | None = None,
) -> int:
    """Remove stale Trivy temp dirs from immediate cache children only."""
    root = Path(cache_dir or get_trivy_cache_dir()).resolve()
    if not root.is_dir():
        return 0

    retention = retention_days
    if retention is None:
        retention = _setting_int(
            "trivy_cache_temp_retention_days", "1", minimum=1, maximum=365
        )
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    cutoff = current.timestamp() - (retention * 24 * 60 * 60)

    removed = 0
    for child in root.iterdir():
        if not child.is_dir():
            continue
        if not re.fullmatch(r"trivy-db-download(?:\d+)?", child.name):
            continue
        try:
            if child.stat().st_mtime <= cutoff:
                shutil.rmtree(child)
                removed += 1
        except OSError as exc:
            logger.warning(
                "Failed to remove stale Trivy temp dir %s: %s",
                child,
                exc,
            )
    return removed


def update_trivy_db(
    cache_dir: str | None = None,
    timeout: int | None = None,
    triggered_by: str | None = None,
) -> dict[str, Any]:
    """Download Trivy vulnerability DBs into the runtime cache."""
    resolved_cache_dir = cache_dir or trivy_cache_dir()
    resolved_trigger = triggered_by or "manual"

    if shutil.which("trivy") is None:
        return _update_result(
            success=False,
            status="error",
            available=False,
            cache_dir=resolved_cache_dir,
            triggered_by=resolved_trigger,
            message="Trivy not installed or not found in PATH",
            diagnostic_code="TRIVY_NOT_INSTALLED",
        )

    Path(resolved_cache_dir).mkdir(parents=True, exist_ok=True)
    cleanup_stale_trivy_temp_dirs(cache_dir=resolved_cache_dir)

    resolved_timeout = timeout or _setting_int(
        "trivy_db_update_timeout_seconds",
        "600",
        minimum=1,
        maximum=7200,
    )
    commands = [[
        "trivy",
        "image",
        "--download-db-only",
        "--cache-dir",
        resolved_cache_dir,
    ]]
    if _setting_bool("trivy_db_update_include_java_db", True):
        commands.append([
            "trivy",
            "image",
            "--download-java-db-only",
            "--cache-dir",
            resolved_cache_dir,
        ])

    env = build_trivy_scan_env(
        cache_dir=resolved_cache_dir,
        allow_db_update=True,
    )
    outputs: list[str] = []
    for command in commands:
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=resolved_timeout,
                env=env,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            return _update_result(
                success=False,
                status="error",
                available=True,
                cache_dir=resolved_cache_dir,
                triggered_by=resolved_trigger,
                message=f"Trivy DB update timed out after {resolved_timeout}s",
                diagnostic_code="TRIVY_DB_UPDATE_TIMEOUT",
                command=command,
                timeout=resolved_timeout,
            )
        except FileNotFoundError:
            return _update_result(
                success=False,
                status="error",
                available=False,
                cache_dir=resolved_cache_dir,
                triggered_by=resolved_trigger,
                message="Trivy not installed or not found in PATH",
                diagnostic_code="TRIVY_NOT_INSTALLED",
                command=command,
            )
        output = _bounded_text(
            ((result.stdout or "") + (result.stderr or "")).strip()
        )
        outputs.append(output)
        if result.returncode != 0:
            return _update_result(
                success=False,
                status="error",
                available=True,
                cache_dir=resolved_cache_dir,
                triggered_by=resolved_trigger,
                message=output or "Trivy DB update failed",
                diagnostic_code="TRIVY_DB_UPDATE_FAILED",
                command=command,
                return_code=result.returncode,
            )

    return _update_result(
        success=True,
        status="ok",
        available=True,
        cache_dir=resolved_cache_dir,
        triggered_by=resolved_trigger,
        message="Trivy DB update completed",
        commands=commands,
        output=_bounded_text("\n".join(part for part in outputs if part)),
    )


def _update_result(
    *,
    success: bool,
    status: str,
    available: bool,
    cache_dir: str,
    triggered_by: str,
    message: str,
    **extra: Any,
) -> dict[str, Any]:
    result = {
        "success": success,
        "status": status,
        "available": available,
        "cache_dir": cache_dir,
        "triggered_by": triggered_by,
        "message": message,
    }
    result.update(extra)
    return result


def get_trivy_db_status(
    cache_dir: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return structured Trivy DB cache status."""
    resolved_cache_dir = cache_dir or get_trivy_cache_dir()
    status: dict[str, Any] = {
        "available": False,
        "version": None,
        "cache_dir": resolved_cache_dir,
        "db_present": False,
        "java_db_present": False,
        "last_updated_at": None,
        "next_scheduled_update_at": None,
        "age_hours": None,
        "stale": True,
        "error": None,
    }

    if shutil.which("trivy") is None:
        status["error"] = "trivy binary not found"
        return status

    status["available"] = True
    status["version"] = _read_trivy_version()
    cache_path = Path(resolved_cache_dir)
    db_path = cache_path / "db"
    java_db_path = cache_path / "java-db"
    status["db_present"] = _db_present(db_path)
    status["java_db_present"] = _db_present(java_db_path)

    metadata = _read_metadata(db_path / "metadata.json")
    updated_at = (
        _parse_datetime(metadata.get("UpdatedAt")) if metadata else None
    )
    next_update = (
        _parse_datetime(metadata.get("NextUpdate")) if metadata else None
    )
    if updated_at is None:
        updated_at = _latest_mtime(db_path)

    if updated_at is not None:
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        age_hours = max(0.0, (current - updated_at).total_seconds() / 3600)
        max_age_hours = _setting_int(
            "trivy_db_max_age_hours",
            "48",
            minimum=1,
            maximum=24 * 365,
        )
        status["last_updated_at"] = updated_at.isoformat()
        status["age_hours"] = age_hours
        status["stale"] = (
            (not status["db_present"]) or age_hours > max_age_hours
        )
    else:
        status["stale"] = True

    if next_update is not None:
        status["next_scheduled_update_at"] = next_update.isoformat()
    return status


def _read_trivy_version() -> str | None:
    try:
        result = subprocess.run(
            ["trivy", "--version"],
            capture_output=True,
            text=True,
            timeout=_setting_int(
                "trivy_version_timeout_seconds",
                "10",
                minimum=1,
                maximum=300,
            ),
            shell=False,
        )
    except Exception:
        return None
    raw = (result.stdout or "").strip()
    return raw.splitlines()[0] if raw else None


def _db_present(path: Path) -> bool:
    return path.is_dir() and any(path.iterdir())


def _read_metadata(path: Path) -> dict[str, Any] | None:
    try:
        with path.open() as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _parse_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _latest_mtime(path: Path) -> datetime | None:
    if not path.is_dir():
        return None
    latest: float | None = None
    for child in path.iterdir():
        try:
            if child.is_file():
                mtime = child.stat().st_mtime
                latest = mtime if latest is None else max(latest, mtime)
        except OSError:
            continue
    if latest is None:
        return None
    return datetime.fromtimestamp(latest, timezone.utc)
