"""Shared helpers for read-only security task MCP tools."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from backend.core.database import SessionLocal
from backend.core.module_permissions import (
    get_user_project_ids_for_module,
    has_module_access,
    has_module_admin,
    is_module_restricted_user,
)
from backend.core.redact import (
    redact_json_leaves as _redact_json_leaves,
    redact_text as _core_redact_text,
)
from backend.db.models import Project, ProjectGroup, ProjectGroupMapping, User
from backend.mcp.auth import get_mcp_user_id
from backend.mcp.security_admin_filters import parse_time_range

SEVERITIES = ("critical", "high", "medium", "low", "info")
MAX_LIST_LIMIT = 100
MAX_DETAIL_FINDINGS = 200
LIST_TEXT_LIMIT = 500
DETAIL_TEXT_LIMIT = 8000

REDACTED = "[REDACTED]"
SECRET_KEY_RE = re.compile(
    r"(?i)(token|secret|password|authorization|cookie|api[_-]?key|apikey)"
)
SECRET_PATTERNS = (
    re.compile(
        r"(?i)\b((?:[a-z0-9_.-]+[_-])?"
        r"(?:api[_-]?key|private[_-]?key|license[_-]?key|jwt[_-]?secret|"
        r"access[_-]?token|refresh[_-]?token|password|passwd|secret|token|"
        r"authorization|cookie|session|signature|sig|auth|key))"
        r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
    ),
    re.compile(r"(?i)(bearer\s+)[a-z0-9._\-]{12,}"),
    re.compile(r"(?i)(x-api-key\s*[:=]\s*)[^\s,;]+"),
)


@contextmanager
def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def error_response(message: str, code: str = "error") -> dict[str, Any]:
    return {"error": True, "code": code, "message": message}


def safe_limit(
    limit: int | None,
    default: int = 50,
    maximum: int = MAX_LIST_LIMIT,
) -> int:
    try:
        value = int(limit) if limit is not None else default
    except (TypeError, ValueError):
        value = default
    return max(1, min(value, maximum))


def safe_offset(offset: int | None) -> int:
    try:
        value = int(offset) if offset is not None else 0
    except (TypeError, ValueError):
        value = 0
    return max(0, value)


def parse_json(value: Any, default: Any = None) -> Any:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str) or not value.strip():
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError, json.JSONDecodeError):
        return default


def redact_text(value: Any, limit: int = LIST_TEXT_LIMIT) -> str | None:
    if value is None:
        return None

    text = _core_redact_text(str(value))
    for pattern in SECRET_PATTERNS:
        if pattern.groups >= 2:
            text = pattern.sub(
                lambda match: f"{match.group(1)}{match.group(2)}{REDACTED}", text
            )
        else:
            text = pattern.sub(lambda match: f"{match.group(1)}{REDACTED}", text)

    if len(text) > limit:
        return f"{text[:limit]}...[truncated]"
    return text


def redact_json(value: Any, *, depth: int = 0) -> Any:
    if depth > 5:
        return "[truncated]"

    if isinstance(value, (Mapping, list)):
        value = _redact_json_leaves(value)

    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if SECRET_KEY_RE.search(key_text):
                result[key_text] = REDACTED
            else:
                result[key_text] = redact_json(item, depth=depth + 1)
        return result

    if isinstance(value, list):
        return [redact_json(item, depth=depth + 1) for item in value[:50]]

    if isinstance(value, str):
        return redact_text(value, DETAIL_TEXT_LIMIT)

    return _redact_json_leaves(value)


def iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def normalize_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    raw = value if isinstance(value, list) else [value]
    return [str(item).strip() for item in raw if str(item).strip()]


def normalize_severity(value: str | None) -> str | None:
    if not value:
        return None
    normalized = str(value).strip().lower()
    if normalized == "informational":
        normalized = "info"
    return normalized if normalized in SEVERITIES else None


def normalize_severity_filter(value: Any) -> list[str]:
    return [
        severity
        for severity in (
            normalize_severity(item) for item in normalize_string_list(value)
        )
        if severity
    ]


def severity_counts(severities: Iterable[str | None]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for severity in severities:
        normalized = normalize_severity(severity)
        if normalized:
            counts[normalized] += 1
    return {severity: counts.get(severity, 0) for severity in SEVERITIES}


def list_metadata(
    total: int,
    offset: int,
    limit: int,
    requested_limit: int | None,
) -> dict[str, Any]:
    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "requested_limit": requested_limit,
        "truncated": total > offset + limit,
    }


def current_user(db: Session) -> User | None:
    user_id = get_mcp_user_id()
    if not user_id:
        return None
    return db.query(User).filter_by(id=user_id, is_active=True).first()


def is_admin_user(user: User | None) -> bool:
    return bool(user and user.role in ("admin", "super_admin"))


def is_legacy_unrestricted_user(db: Session, user: User) -> bool:
    return user.role != "admin" and not is_module_restricted_user(db, user)


def accessible_project_ids(db: Session, module_key: str) -> list[int]:
    user = current_user(db)
    if not user:
        return []
    if is_admin_user(user) or is_legacy_unrestricted_user(db, user):
        return [
            project_id
            for (project_id,) in db.query(Project.id).filter_by(is_active=True).all()
        ]
    return list(get_user_project_ids_for_module(db, user, module_key))


def filter_project_ids_for_module(db: Session, module_key: str) -> list[int]:
    return accessible_project_ids(db, module_key)


def _coerce_ints(values: Iterable[Any] | None) -> list[int]:
    result: list[int] = []
    for value in values or []:
        try:
            result.append(int(value))
        except (TypeError, ValueError):
            continue
    return result


def project_ids_for_filters(
    db: Session,
    module_key: str,
    *,
    project_query: str | None = None,
    project_ids: list[int] | None = None,
    group_query: str | None = None,
    group_ids: list[int] | None = None,
) -> list[int]:
    accessible = set(accessible_project_ids(db, module_key))
    if not accessible:
        return []

    query = db.query(Project.id).filter(
        Project.id.in_(accessible),
        Project.is_active.is_(True),
    )
    if project_ids is not None:
        requested = set(_coerce_ints(project_ids))
        if not requested:
            return []
        query = query.filter(Project.id.in_(requested))
    if project_query:
        query = query.filter(Project.name.ilike(f"%{project_query.strip()}%"))
    if group_query or group_ids:
        query = query.join(
            ProjectGroupMapping,
            ProjectGroupMapping.project_id == Project.id,
        ).join(ProjectGroup, ProjectGroup.id == ProjectGroupMapping.group_id)
        if group_query:
            query = query.filter(ProjectGroup.name.ilike(f"%{group_query.strip()}%"))
        if group_ids:
            ids = _coerce_ints(group_ids)
            if not ids:
                return []
            query = query.filter(ProjectGroup.id.in_(ids))
    return [project_id for (project_id,) in query.distinct().all()]


def has_module(db: Session, module_key: str) -> bool:
    user = current_user(db)
    if not user:
        return False
    return is_admin_user(user) or bool(has_module_access(db, user, module_key))


def is_module_admin_user(db: Session, user: User | None, module_key: str) -> bool:
    return bool(
        user and (is_admin_user(user) or has_module_admin(db, user, module_key))
    )


def can_read_owner_row(
    db: Session,
    created_by: int | None,
    module_key: str,
) -> bool:
    user = current_user(db)
    if not user or not has_module(db, module_key):
        return False
    return is_module_admin_user(db, user, module_key) or created_by == user.id


def can_read_project_row(
    db: Session,
    project_id: int | None,
    module_key: str,
    created_by: int | None = None,
) -> bool:
    user = current_user(db)
    if not user or not has_module(db, module_key):
        return False
    if project_id is None:
        return is_module_admin_user(db, user, module_key) or created_by == user.id
    return project_id in accessible_project_ids(db, module_key)


def can_read_agent_task(db: Session, task: Any) -> bool:
    user = current_user(db)
    if not user or not has_module(db, "agent_scan"):
        return False
    if is_module_admin_user(db, user, "agent_scan"):
        return True
    target_owner = getattr(getattr(task, "target", None), "created_by", None)
    return getattr(task, "created_by", None) == user.id or target_owner == user.id


def project_group_names(
    db: Session,
    project_ids: Iterable[int],
) -> dict[int, list[str]]:
    ids = sorted(
        {int(project_id) for project_id in project_ids if project_id is not None}
    )
    if not ids:
        return {}

    rows = (
        db.query(ProjectGroupMapping.project_id, ProjectGroup.name)
        .join(ProjectGroup, ProjectGroup.id == ProjectGroupMapping.group_id)
        .filter(ProjectGroupMapping.project_id.in_(ids))
        .all()
    )
    grouped: dict[int, list[str]] = {project_id: [] for project_id in ids}
    for project_id, name in rows:
        grouped.setdefault(project_id, []).append(name)
    return grouped


def project_lookup(db: Session, project_ids: Iterable[int]) -> dict[int, Project]:
    ids = sorted(
        {int(project_id) for project_id in project_ids if project_id is not None}
    )
    if not ids:
        return {}
    projects = db.query(Project).filter(Project.id.in_(ids)).all()
    return {project.id: project for project in projects}


def apply_project_filters(
    query,
    project_model,
    db: Session,
    module_key: str,
    project_query: str | None,
    project_ids: list[int] | None,
    group_query: str | None,
    group_ids: list[int] | None,
):
    accessible = accessible_project_ids(db, module_key)
    if not accessible:
        return query.filter(False)

    query = query.filter(project_model.id.in_(accessible))
    if project_ids is not None:
        selected = sorted(set(_coerce_ints(project_ids)).intersection(accessible))
        if not selected:
            return query.filter(False)
        query = query.filter(project_model.id.in_(selected))
    if project_query:
        query = query.filter(project_model.name.ilike(f"%{project_query.strip()}%"))
    if group_query or group_ids:
        query = query.join(
            ProjectGroupMapping,
            ProjectGroupMapping.project_id == project_model.id,
        ).join(ProjectGroup, ProjectGroup.id == ProjectGroupMapping.group_id)
        if group_query:
            query = query.filter(ProjectGroup.name.ilike(f"%{group_query.strip()}%"))
        if group_ids:
            ids = _coerce_ints(group_ids)
            if not ids:
                return query.filter(False)
            query = query.filter(ProjectGroup.id.in_(ids))
    return query


def apply_time_filter(query, column, time_range: Mapping[str, Any] | None):
    since, until = parse_time_range(time_range)
    if since is not None:
        query = query.filter(column >= since)
    if until is not None:
        query = query.filter(column <= until)
    return query
