"""Service helpers for chat turns and runtime events."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from backend.core.redact import redact_text_with_aggressive_tokens
from backend.db.models import ChatSession, ChatTurn, ChatTurnEvent
from backend.services.chat_sessions import _redact_structured_value

MAX_EVENT_STRING_LENGTH = 4000
MAX_EVENT_LIST_ITEMS = 50
MAX_EVENT_DICT_ITEMS = 50
MAX_EVENT_PAYLOAD_BYTES = 64000

def _now() -> datetime:
    return datetime.utcnow()


def _duration_ms(started_at: datetime, completed_at: datetime) -> int:
    return int((completed_at - started_at).total_seconds() * 1000)


def _redact_turn_text(value: str) -> str:
    return redact_text_with_aggressive_tokens(value)


def _redact_turn_payload(value: Any) -> Any:
    redacted = _redact_structured_value(value)
    if isinstance(redacted, dict):
        capped: dict[str, Any] = {}
        for index, (key, item) in enumerate(redacted.items()):
            if index >= MAX_EVENT_DICT_ITEMS:
                capped["_truncated"] = True
                break
            capped[str(key)[:128]] = _redact_turn_payload(item)
        return capped
    if isinstance(redacted, list):
        capped_list = [_redact_turn_payload(item) for item in redacted[:MAX_EVENT_LIST_ITEMS]]
        if len(redacted) > MAX_EVENT_LIST_ITEMS:
            capped_list.append({"_truncated": True})
        return capped_list
    if isinstance(redacted, str):
        text = _redact_turn_text(redacted)
        if len(text) > MAX_EVENT_STRING_LENGTH:
            return text[:MAX_EVENT_STRING_LENGTH] + "...[truncated]"
        return text
    return redacted


def _limit_turn_payload_size(value: Any) -> Any:
    import json

    try:
        encoded = json.dumps(value, ensure_ascii=False, default=str)
    except TypeError:
        return {"_truncated": True, "summary": "unserializable event payload"}
    if len(encoded.encode("utf-8")) <= MAX_EVENT_PAYLOAD_BYTES:
        return value
    return {
        "_truncated": True,
        "summary": "event payload exceeded size limit",
        "size_bytes": len(encoded.encode("utf-8")),
    }


def create_turn(db, *, session: ChatSession, user_message_id: int | None) -> ChatTurn:
    row = ChatTurn(
        session_id=session.id,
        user_message_id=user_message_id,
        status="running",
        started_at=_now(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def append_turn_event(
    db,
    *,
    turn: ChatTurn,
    event_type: str,
    payload: dict[str, Any] | None,
) -> ChatTurnEvent:
    last_seq = (
        db.query(ChatTurnEvent.seq)
        .filter(ChatTurnEvent.turn_id == turn.id)
        .order_by(ChatTurnEvent.seq.desc())
        .limit(1)
        .scalar()
    )
    row = ChatTurnEvent(
        turn_id=turn.id,
        seq=(last_seq or 0) + 1,
        event_type=event_type,
        payload_json=_limit_turn_payload_size(_redact_turn_payload(payload or {})),
        created_at=_now(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def list_turn_events(db, *, turn_id: int) -> list[ChatTurnEvent]:
    return (
        db.query(ChatTurnEvent)
        .filter(ChatTurnEvent.turn_id == turn_id)
        .order_by(ChatTurnEvent.seq.asc())
        .all()
    )


def complete_turn(
    db,
    *,
    turn: ChatTurn,
    assistant_message_id: int | None,
    provider_session_id: str | None,
) -> ChatTurn:
    completed_at = _now()
    turn.status = "completed"
    turn.assistant_message_id = assistant_message_id
    turn.provider_session_id = provider_session_id
    turn.completed_at = completed_at
    turn.duration_ms = _duration_ms(turn.started_at, completed_at)
    db.commit()
    db.refresh(turn)
    return turn


def fail_turn(db, *, turn: ChatTurn, error_message: str) -> ChatTurn:
    completed_at = _now()
    turn.status = "failed"
    turn.error_message = _redact_turn_text(error_message)[:2000]
    turn.completed_at = completed_at
    turn.duration_ms = _duration_ms(turn.started_at, completed_at)
    db.commit()
    db.refresh(turn)
    return turn
