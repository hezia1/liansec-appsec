"""Add chat turn event tables.

Revision ID: 067_chat_turn_events
Revises: 066_report_shares
Create Date: 2026-06-05
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None

logger = logging.getLogger(__name__)

revision = "067_chat_turn_events"
down_revision = "066_report_shares"
branch_labels = None
depends_on = None


@contextmanager
def _migration_connection():
    if op is not None:
        try:
            bind = op.get_bind()
        except Exception:
            bind = None
        if bind is not None:
            yield bind
            return

    from backend.core.database import engine

    with engine.begin() as conn:
        yield conn


def _table_names(conn) -> set[str]:
    return set(inspect(conn).get_table_names())


def _create_index(conn, index_name: str, table_name: str, columns: str, *, unique: bool = False) -> None:
    unique_sql = "UNIQUE " if unique else ""
    conn.execute(text(
        f"CREATE {unique_sql}INDEX IF NOT EXISTS {index_name} ON {table_name} ({columns})"
    ))


def upgrade() -> None:
    with _migration_connection() as conn:
        tables = _table_names(conn)
        id_sql = (
            "INTEGER PRIMARY KEY AUTOINCREMENT"
            if conn.dialect.name == "sqlite"
            else "SERIAL PRIMARY KEY"
        )
        json_sql = "JSON"

        if "chat_turns" not in tables:
            conn.execute(text(f"""
                CREATE TABLE chat_turns (
                    id {id_sql},
                    session_id INTEGER NOT NULL REFERENCES chat_sessions(id) ON DELETE CASCADE,
                    user_message_id INTEGER REFERENCES chat_messages(id),
                    assistant_message_id INTEGER REFERENCES chat_messages(id),
                    provider_session_id VARCHAR(255),
                    status VARCHAR(32) NOT NULL DEFAULT 'running',
                    error_message TEXT,
                    started_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    completed_at TIMESTAMP,
                    duration_ms INTEGER
                )
            """))

        _create_index(conn, "ix_chat_turns_session_id", "chat_turns", "session_id")
        _create_index(conn, "ix_chat_turns_user_message_id", "chat_turns", "user_message_id")
        _create_index(
            conn,
            "ix_chat_turns_assistant_message_id",
            "chat_turns",
            "assistant_message_id",
        )
        _create_index(
            conn,
            "ix_chat_turns_provider_session_id",
            "chat_turns",
            "provider_session_id",
        )
        _create_index(conn, "ix_chat_turns_status", "chat_turns", "status")
        _create_index(conn, "ix_chat_turns_started_at", "chat_turns", "started_at")
        _create_index(conn, "ix_chat_turns_completed_at", "chat_turns", "completed_at")
        _create_index(
            conn,
            "ix_chat_turns_session_started",
            "chat_turns",
            "session_id, started_at",
        )
        _create_index(
            conn,
            "ix_chat_turns_status_started",
            "chat_turns",
            "status, started_at",
        )

        tables = _table_names(conn)
        if "chat_turn_events" not in tables:
            conn.execute(text(f"""
                CREATE TABLE chat_turn_events (
                    id {id_sql},
                    turn_id INTEGER NOT NULL REFERENCES chat_turns(id) ON DELETE CASCADE,
                    seq INTEGER NOT NULL,
                    event_type VARCHAR(64) NOT NULL,
                    payload_json {json_sql},
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """))

        _create_index(conn, "ix_chat_turn_events_turn_id", "chat_turn_events", "turn_id")
        _create_index(conn, "ix_chat_turn_events_event_type", "chat_turn_events", "event_type")
        _create_index(conn, "ix_chat_turn_events_created_at", "chat_turn_events", "created_at")
        _create_index(
            conn,
            "ix_chat_turn_events_turn_seq",
            "chat_turn_events",
            "turn_id, seq",
            unique=True,
        )
        _create_index(
            conn,
            "ix_chat_turn_events_type_created",
            "chat_turn_events",
            "event_type, created_at",
        )

    logger.info("Migration 067: added chat turn event tables")


def downgrade() -> None:
    with _migration_connection() as conn:
        conn.execute(text("DROP TABLE IF EXISTS chat_turn_events"))
        conn.execute(text("DROP TABLE IF EXISTS chat_turns"))

    logger.info("Migration 067: removed chat turn event tables")
