"""Persistence helpers for scan-family diagnostic events."""

from collections.abc import Mapping
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
import json
import logging
import math
from typing import Any

from sqlalchemy.orm import Session

from backend.core.redact import redact_json_leaves, redact_text
from backend.db.models import Project, ScanDiagnosticEvent, User


logger = logging.getLogger(__name__)

VALID_TASK_TYPES = {"scan", "agent_scan", "contract_audit"}
ALLOWED_LEVELS = {"debug", "info", "warn", "error"}
MAX_MESSAGE_LENGTH = 500
MAX_STRING_LENGTH = 4000
MAX_DATA_JSON_LENGTH = 16000
MAX_LIST_LIMIT = 1000
UNSERIALIZABLE_DATA = {"diagnostic_error": "data_unserializable"}


def record_scan_diagnostic(
    db: Session,
    *,
    task_type: str,
    task_id: int,
    stage: str,
    tool: str,
    message: str,
    project_id: int | None = None,
    owner_user_id: int | None = None,
    level: str = "info",
    data: Any | None = None,
    commit: bool = True,
) -> None:
    """Record a redacted diagnostic event without raising on write failure.

    Callers remain responsible for task authorization and project/user scope
    correctness. This helper only normalizes non-existent optional FK scope IDs
    to NULL so best-effort diagnostics cannot poison caller transactions.
    """
    normalized_task_type = _bounded_text(task_type, 30)
    if normalized_task_type not in VALID_TASK_TYPES:
        logger.warning(
            "scan_diagnostic.invalid_task_type task_type=%s task_id=%s",
            _bounded_redacted_text(task_type, 30),
            task_id,
        )
        return

    normalized_level = _bounded_text(level, 20)
    try:
        safe_data = _prepare_data(data)
    except Exception:
        safe_data = dict(UNSERIALIZABLE_DATA)
    safe_data = _attach_agent_scan_run_scope(
        db,
        normalized_task_type,
        task_id,
        safe_data,
    )

    if normalized_level not in ALLOWED_LEVELS:
        if not isinstance(safe_data, Mapping):
            safe_data = {"value": safe_data}
        safe_data["original_level"] = _bounded_redacted_text(
            level,
            MAX_STRING_LENGTH,
        )
        normalized_level = "info"

    data_json = None
    if safe_data is not None:
        data_json = _serialize_data_json(safe_data)

    if not commit:
        event = _build_event(
            normalized_task_type=normalized_task_type,
            task_id=task_id,
            stage=stage,
            tool=tool,
            normalized_level=normalized_level,
            message=message,
            data_json=data_json,
            project_id=_validated_scope_id(db, Project, project_id),
            owner_user_id=_validated_scope_id(db, User, owner_user_id),
        )
        if event is None:
            return
        try:
            db.add(event)
        except Exception as exc:
            logger.warning(
                "scan_diagnostic.db_write_failed "
                "task_type=%s task_id=%s error=%s",
                normalized_task_type,
                task_id,
                type(exc).__name__,
            )
            pass
        return

    try:
        isolated_db = Session(bind=_isolated_session_bind(db))
    except Exception as exc:
        logger.warning(
            "scan_diagnostic.session_creation_failed "
            "task_type=%s task_id=%s error=%s",
            normalized_task_type,
            task_id,
            type(exc).__name__,
        )
        return
    try:
        event = _build_event(
            normalized_task_type=normalized_task_type,
            task_id=task_id,
            stage=stage,
            tool=tool,
            normalized_level=normalized_level,
            message=message,
            data_json=data_json,
            project_id=_validated_scope_id(
                isolated_db,
                Project,
                project_id,
            ),
            owner_user_id=_validated_scope_id(
                isolated_db,
                User,
                owner_user_id,
            ),
        )
        if event is None:
            return
        isolated_db.add(event)
        isolated_db.commit()
    except Exception as exc:
        logger.warning(
            "scan_diagnostic.db_write_failed "
            "task_type=%s task_id=%s error=%s",
            normalized_task_type,
            task_id,
            type(exc).__name__,
        )
        try:
            isolated_db.rollback()
        except Exception as rollback_exc:
            logger.warning(
                "scan_diagnostic.rollback_failed "
                "task_type=%s task_id=%s error=%s",
                normalized_task_type,
                task_id,
                type(rollback_exc).__name__,
            )
            pass
    finally:
        try:
            isolated_db.close()
        except Exception as close_exc:
            logger.warning(
                "scan_diagnostic.close_failed "
                "task_type=%s task_id=%s error=%s",
                normalized_task_type,
                task_id,
                type(close_exc).__name__,
            )
            pass


def list_scan_diagnostics(
    db: Session,
    *,
    task_type: str,
    task_id: int,
    project_id: int | None = None,
    owner_user_id: int | None = None,
    limit: int = 1000,
) -> dict[str, Any]:
    """List diagnostic events chronologically."""
    normalized_task_type = _bounded_text(task_type, 30)
    if normalized_task_type not in VALID_TASK_TYPES:
        return {"events": [], "truncated": False}

    safe_limit = _safe_limit(limit)
    query = db.query(ScanDiagnosticEvent).filter(
        ScanDiagnosticEvent.task_type == normalized_task_type,
        ScanDiagnosticEvent.task_id == task_id,
    )
    if project_id is not None:
        query = query.filter(ScanDiagnosticEvent.project_id == project_id)
    if owner_user_id is not None:
        query = query.filter(
            ScanDiagnosticEvent.owner_user_id == owner_user_id
        )

    rows = (
        query
        .order_by(
            ScanDiagnosticEvent.created_at.asc(),
            ScanDiagnosticEvent.id.asc(),
        )
        .limit(safe_limit + 1)
        .all()
    )
    return {
        "events": [_event_to_dict(event) for event in rows[:safe_limit]],
        "truncated": len(rows) > safe_limit,
    }


def _attach_agent_scan_run_scope(
    db: Session,
    task_type: str,
    task_id: int,
    data: Any | None,
) -> Any | None:
    if task_type != "agent_scan":
        return data
    try:
        from backend.agent_scan.models import AgentScanTask

        task = db.query(AgentScanTask).filter_by(id=task_id).first()
        run_id = getattr(task, "current_run_id", None) if task else None
    except Exception:
        return data
    if not run_id:
        return data
    if isinstance(data, Mapping):
        scoped = dict(data)
        scoped.setdefault("run_id", run_id)
        return scoped
    return {"value": data, "run_id": run_id}


def _event_to_dict(event: ScanDiagnosticEvent) -> dict[str, Any]:
    data = None
    if event.data_json:
        try:
            data = _prepare_data(json.loads(event.data_json))
        except json.JSONDecodeError:
            data = {"_parse_error": "invalid_json"}
    level = event.level
    message = _bounded_redacted_text(event.message, MAX_MESSAGE_LENGTH)
    if _is_partial_agent_ai_success(event, data):
        level = "warn"
        message = "AI scan complete with warnings"
        if isinstance(data, dict) and not data.get("warning"):
            data = dict(data)
            data["warning"] = (
                "AI scan had a round-level error, but collected partial "
                "findings before the error."
            )

    return {
        "id": event.id,
        "project_id": event.project_id,
        "owner_user_id": event.owner_user_id,
        "task_type": event.task_type,
        "task_id": event.task_id,
        "stage": event.stage,
        "tool": event.tool,
        "level": level,
        "message": message,
        "data": data,
        "created_at": (
            event.created_at.isoformat() if event.created_at else None
        ),
    }


def _is_partial_agent_ai_success(
    event: ScanDiagnosticEvent,
    data: Any | None,
) -> bool:
    if (
        event.task_type != "agent_scan"
        or event.stage != "agent_ai"
        or event.level != "error"
        or not isinstance(data, dict)
    ):
        return False
    if not _agent_ai_diagnostic_has_round_error(data):
        return False
    return _agent_ai_diagnostic_has_findings(data)


def _agent_ai_diagnostic_has_round_error(data: dict[str, Any]) -> bool:
    if data.get("error") or data.get("error_type"):
        return True
    for item in data.get("round_diagnostics", []) or []:
        if not isinstance(item, dict):
            continue
        if (
            item.get("timeout")
            or item.get("timed_out")
            or item.get("error")
            or item.get("error_type")
            or item.get("returncode") not in (None, 0)
        ):
            return True
    return False


def _agent_ai_diagnostic_has_findings(data: dict[str, Any]) -> bool:
    try:
        if int(data.get("finding_count") or 0) > 0:
            return True
    except (TypeError, ValueError):
        pass
    for item in data.get("round_diagnostics", []) or []:
        if not isinstance(item, dict):
            continue
        try:
            if int(item.get("collected_findings") or 0) > 0:
                return True
        except (TypeError, ValueError):
            continue
    return False


def _prepare_data(data: Any | None) -> Any | None:
    if data is None:
        return None
    return redact_json_leaves(_redact_json_strings(_json_safe(data)))


def _serialize_data_json(data: Any) -> str:
    try:
        data_json = json.dumps(
            data,
            allow_nan=False,
            ensure_ascii=False,
            sort_keys=True,
        )
    except Exception:
        return json.dumps(UNSERIALIZABLE_DATA, sort_keys=True)

    if len(data_json) <= MAX_DATA_JSON_LENGTH:
        return data_json
    summary = {
        "diagnostic_truncated": True,
        "original_size": len(data_json),
    }
    if (
        isinstance(data, Mapping)
        and isinstance(data.get("original_level"), str)
    ):
        summary["original_level"] = _bounded_text(
            data["original_level"],
            MAX_STRING_LENGTH,
        )
    return json.dumps(summary, sort_keys=True)


def _build_event(
    *,
    normalized_task_type: str,
    task_id: int,
    stage: Any,
    tool: Any,
    normalized_level: str,
    message: Any,
    data_json: str | None,
    project_id: int | None,
    owner_user_id: int | None,
) -> ScanDiagnosticEvent | None:
    try:
        return ScanDiagnosticEvent(
            project_id=project_id,
            owner_user_id=owner_user_id,
            task_type=normalized_task_type,
            task_id=task_id,
            stage=_bounded_redacted_text(stage, 80),
            tool=_bounded_redacted_text(tool, 80),
            level=normalized_level,
            message=_bounded_redacted_text(message, MAX_MESSAGE_LENGTH),
            data_json=data_json,
            created_at=datetime.now(UTC).replace(tzinfo=None),
        )
    except Exception as exc:
        logger.warning(
            "scan_diagnostic.event_construction_failed "
            "task_type=%s task_id=%s error=%s",
            normalized_task_type,
            task_id,
            type(exc).__name__,
        )
        return None


def _validated_scope_id(
    db: Session,
    model: type[Project] | type[User],
    value: Any,
) -> int | None:
    if value is None:
        return None
    try:
        scope_id = int(value)
    except Exception:
        return None
    try:
        with db.no_autoflush:
            exists = db.query(model.id).filter(model.id == scope_id).first()
    except Exception:
        return None
    return scope_id if exists else None


def _safe_limit(limit: Any) -> int:
    try:
        value = int(limit)
    except Exception:
        value = 1000
    return max(1, min(value, MAX_LIST_LIMIT))


def _json_safe(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return _json_safe(asdict(value))
    if isinstance(value, Mapping):
        return {_json_safe_key(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        if isinstance(value, str):
            return _bounded_text(value, MAX_STRING_LENGTH)
        if isinstance(value, float) and not math.isfinite(value):
            return None
        return value
    return _bounded_text(value, MAX_STRING_LENGTH)


def _redact_json_strings(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _redact_json_strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_json_strings(v) for v in value]
    if isinstance(value, str):
        return _bounded_text(redact_text(value), MAX_STRING_LENGTH)
    return value


def _json_safe_key(value: Any) -> str:
    return _bounded_redacted_text(value, MAX_STRING_LENGTH)


def _bounded_redacted_text(value: Any, max_length: int) -> str:
    return _bounded_text(redact_text(_safe_text(value)), max_length)


def _isolated_session_bind(db: Session) -> Any:
    bind = db.get_bind()
    return getattr(bind, "engine", bind)


def _bounded_text(value: Any, max_length: int) -> str:
    text = _safe_text(value)
    if len(text) <= max_length:
        return text
    return text[:max_length]


def _safe_text(value: Any, fallback: str = "<unprintable>") -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return str(value)
    except Exception:
        return fallback
