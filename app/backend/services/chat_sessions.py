"""Service helpers for persisted AI Chat sessions."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Iterable

from backend.core.auth import get_user_project_ids
from backend.db.models import ChatMessage, ChatSession, ScanTask, User, VulnTest


VALID_SCOPE_TYPES = {
    "general",
    "scan",
    "sca",
    "vulnerability",
    "vuln_test",
}


class ChatSessionError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _now() -> datetime:
    return datetime.utcnow()


def _normalize_title(title: str | None) -> str:
    cleaned = (title or "New Chat").strip()
    if not cleaned:
        raise ChatSessionError(400, "Session title cannot be empty")
    return cleaned[:255]


def auto_title(message: str) -> str:
    text = " ".join((message or "").strip().split())
    return text[:40] or "New Chat"


def _validate_scope_type(scope_type: str) -> None:
    if scope_type not in VALID_SCOPE_TYPES:
        raise ChatSessionError(400, f"Invalid chat scope: {scope_type}")


def _parse_project_branch(scope_id: str | None) -> tuple[int, str]:
    if not scope_id or ":" not in scope_id:
        raise ChatSessionError(400, "Scope ID must be '<project_id>:<branch>'")
    project_id_raw, branch = scope_id.split(":", 1)
    try:
        return int(project_id_raw), branch or "main"
    except ValueError:
        raise ChatSessionError(400, "Scope project ID must be an integer")


def validate_scope_access(db, *, user: User, scope_type: str, scope_id: str | None) -> None:
    _validate_scope_type(scope_type)
    if scope_type == "general":
        return

    accessible_ids = set(get_user_project_ids(db, user))
    if scope_type == "scan":
        try:
            scan_id = int(scope_id or "")
        except ValueError:
            raise ChatSessionError(400, "Scan scope ID must be an integer")
        scan = db.query(ScanTask).filter_by(id=scan_id).first()
        if not scan:
            raise ChatSessionError(404, "Scan not found")
        if scan.project_id not in accessible_ids:
            raise ChatSessionError(403, "No access to this scan")
        return

    if scope_type in {"sca", "vulnerability"}:
        project_id, _branch = _parse_project_branch(scope_id)
        if project_id not in accessible_ids:
            raise ChatSessionError(403, "No access to this project")
        return

    if scope_type == "vuln_test":
        try:
            test_id = int(scope_id or "")
        except ValueError:
            raise ChatSessionError(400, "Vuln test scope ID must be an integer")
        test = db.query(VulnTest).filter_by(id=test_id).first()
        if not test:
            raise ChatSessionError(404, "Vuln test not found")
        if test.test_type == "dex" and test.test_mode == "dynamic":
            raise ChatSessionError(404, "Vuln test not found")
        owns_test = test.created_by == user.id
        has_project_access = test.project_id is not None and test.project_id in accessible_ids
        if not owns_test and not has_project_access:
            raise ChatSessionError(403, "No access to this vuln test")
        return


def _encode_json(value: list[dict] | None) -> str | None:
    return json.dumps(value, ensure_ascii=False) if value is not None else None


def _decode_json(value: str | None) -> list[dict] | None:
    if value is None:
        return None
    loaded = json.loads(value)
    return loaded if isinstance(loaded, list) else None


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(
        marker in normalized
        for marker in (
            "authorization",
            "cookie",
            "token",
            "secret",
            "password",
            "api_key",
            "apikey",
            "private_key",
        )
    )


def _redact_structured_value(value):
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            if _is_sensitive_key(key):
                redacted[key] = "***"
            else:
                redacted[key] = _redact_structured_value(item)
        return redacted
    if isinstance(value, list):
        return [_redact_structured_value(item) for item in value]
    return value


def create_session(db, *, user: User, scope_type: str, scope_id: str | None, title: str | None) -> ChatSession:
    validate_scope_access(db, user=user, scope_type=scope_type, scope_id=scope_id)
    now = _now()
    row = ChatSession(
        user_id=user.id,
        scope_type=scope_type,
        scope_id=scope_id,
        title=_normalize_title(title),
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def get_session(db, *, user: User, session_id: int, include_archived: bool = False) -> ChatSession:
    query = db.query(ChatSession).filter(
        ChatSession.id == session_id,
        ChatSession.user_id == user.id,
    )
    if not include_archived:
        query = query.filter(ChatSession.archived_at.is_(None))
    row = query.first()
    if not row:
        raise ChatSessionError(404, "Chat session not found")
    return row


def list_sessions(
    db,
    *,
    user: User,
    scope_type: str | None = None,
    scope_id: str | None = None,
) -> list[ChatSession]:
    query = db.query(ChatSession).filter(
        ChatSession.user_id == user.id,
        ChatSession.archived_at.is_(None),
    )
    if scope_type:
        _validate_scope_type(scope_type)
        query = query.filter(ChatSession.scope_type == scope_type)
    if scope_id is not None:
        query = query.filter(ChatSession.scope_id == scope_id)
    rows = query.order_by(ChatSession.updated_at.desc(), ChatSession.id.desc()).all()
    visible_rows: list[ChatSession] = []
    for row in rows:
        try:
            validate_scope_access(
                db,
                user=user,
                scope_type=row.scope_type,
                scope_id=row.scope_id,
            )
        except ChatSessionError:
            continue
        visible_rows.append(row)
    return visible_rows


def rename_session(db, *, user: User, session_id: int, title: str) -> ChatSession:
    row = get_session(db, user=user, session_id=session_id)
    row.title = _normalize_title(title)
    row.updated_at = _now()
    db.commit()
    db.refresh(row)
    return row


def archive_session(db, *, user: User, session_id: int) -> None:
    row = get_session(db, user=user, session_id=session_id)
    row.archived_at = _now()
    row.updated_at = row.archived_at
    db.commit()


def clear_sessions(
    db,
    *,
    user: User,
    scope_type: str | None = None,
    scope_id: str | None = None,
) -> int:
    rows = list_sessions(db, user=user, scope_type=scope_type, scope_id=scope_id)
    now = _now()
    for row in rows:
        row.archived_at = now
        row.updated_at = now
    db.commit()
    return len(rows)


def append_message(
    db,
    *,
    session: ChatSession,
    role: str,
    content: str,
    tool_calls: list[dict] | None = None,
    action_results: list[dict] | None = None,
) -> ChatMessage:
    if role not in {"user", "assistant", "system"}:
        raise ChatSessionError(400, f"Invalid message role: {role}")
    message = ChatMessage(
        session_id=session.id,
        role=role,
        content=content,
        tool_calls=_encode_json(_redact_structured_value(tool_calls)),
        action_results=_encode_json(_redact_structured_value(action_results)),
        created_at=_now(),
    )
    session.updated_at = message.created_at
    db.add(message)
    db.commit()
    db.refresh(message)
    return message


class ChatMessageDTO:
    def __init__(self, row: ChatMessage):
        self.id = row.id
        self.session_id = row.session_id
        self.role = row.role
        self.content = row.content
        self.tool_calls = _decode_json(row.tool_calls)
        self.action_results = _decode_json(row.action_results)
        self.created_at = row.created_at


def get_messages(db, *, user: User, session_id: int) -> list[ChatMessageDTO]:
    session = get_session(db, user=user, session_id=session_id)
    validate_scope_access(
        db,
        user=user,
        scope_type=session.scope_type,
        scope_id=session.scope_id,
    )
    rows: Iterable[ChatMessage] = (
        db.query(ChatMessage)
        .filter(ChatMessage.session_id == session.id)
        .order_by(ChatMessage.created_at.asc(), ChatMessage.id.asc())
        .all()
    )
    return [ChatMessageDTO(row) for row in rows]
