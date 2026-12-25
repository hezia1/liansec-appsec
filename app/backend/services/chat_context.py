"""Prompt reconstruction helpers for persisted AI Chat sessions."""
from __future__ import annotations

from backend.db.models import ChatMessage, ChatSession


def recent_messages_for_context(
    db,
    *,
    session: ChatSession,
    limit: int,
) -> list[ChatMessage]:
    if limit <= 0:
        return []

    rows = (
        db.query(ChatMessage)
        .filter(ChatMessage.session_id == session.id)
        .order_by(ChatMessage.created_at.desc(), ChatMessage.id.desc())
        .limit(limit)
        .all()
    )
    return list(reversed(rows))


def recent_messages_before_latest_for_context(
    db,
    *,
    session: ChatSession,
    latest_user_message: str,
    limit: int,
) -> list[ChatMessage]:
    if limit <= 0:
        return []

    rows = recent_messages_for_context(db, session=session, limit=limit + 1)
    is_persisted_latest_message = (
        bool(rows)
        and rows[-1].role == "user"
        and rows[-1].content == latest_user_message
    )
    if is_persisted_latest_message:
        rows = rows[:-1]
    return rows[-limit:]


def _format_recent_messages(messages: list[ChatMessage]) -> str:
    lines = ["## Recent Conversation"]
    for message in messages:
        role = "User" if message.role == "user" else "Assistant"
        lines.append(f"{role}: {message.content}")
    return "\n".join(lines)


def build_reconstructed_prompt(
    db,
    *,
    session: ChatSession,
    system_prompt: str,
    business_context: str,
    latest_user_message: str,
    recent_limit: int,
    char_budget: int,
) -> str:
    parts = [system_prompt.strip()]
    if business_context.strip():
        parts.append(business_context.strip())
    if session.summary:
        parts.append(f"## Conversation Summary\n{session.summary.strip()}")
    recent = recent_messages_before_latest_for_context(
        db,
        session=session,
        latest_user_message=latest_user_message,
        limit=recent_limit,
    )
    if recent:
        parts.append(_format_recent_messages(recent))
    latest_part = f"---\nUser question: {latest_user_message}"
    parts.append(latest_part)
    prompt = "\n\n".join(parts)
    if len(prompt) <= char_budget:
        return prompt

    truncation_notice = (
        "## Context Truncated\n"
        "Older conversation was omitted because it exceeded budget."
    )
    base_parts = [system_prompt.strip()]
    if business_context.strip():
        base_parts.append(business_context.strip())
    summary_part = None
    if session.summary:
        summary_part = f"## Conversation Summary\n{session.summary.strip()}"

    candidates = []
    if summary_part:
        candidates.append(
            base_parts + [summary_part, truncation_notice, latest_part]
        )
    candidates.append(base_parts + [truncation_notice, latest_part])
    candidates.append([system_prompt.strip(), truncation_notice, latest_part])
    candidates.append([truncation_notice, latest_part])
    candidates.append([latest_part])

    for candidate_parts in candidates[:-1]:
        candidate = "\n\n".join(part for part in candidate_parts if part)
        if len(candidate) <= char_budget:
            return candidate

    return latest_part


def classify_resume_failure(error_text: str) -> bool:
    text = (error_text or "").lower()
    markers = [
        "session not found",
        "no conversation found",
        "invalid session",
        "could not be resumed",
        "could not resume",
        "couldn't resume",
        "cannot resume",
        "resume failed",
        "failed to resume",
        "context length",
        "maximum context",
        "too many tokens",
    ]
    return any(marker in text for marker in markers)
