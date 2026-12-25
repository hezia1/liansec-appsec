"""Add persisted AI Chat sessions.

Revision ID: 063
Revises: 062
Create Date: 2026-05-29
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None

logger = logging.getLogger(__name__)

revision = "063"
down_revision = "062"
branch_labels = None
depends_on = None


def _table_names(conn) -> set[str]:
    return set(inspect(conn).get_table_names())


def _create_index(conn, index_name: str, table_name: str, columns: str) -> None:
    conn.execute(text(
        f"CREATE INDEX IF NOT EXISTS {index_name} ON {table_name} ({columns})"
    ))


@contextmanager
def _migration_connection():
    if op is not None:
        try:
            yield op.get_bind()
            return
        except Exception:
            pass

    from backend.core.database import engine

    with engine.begin() as conn:
        yield conn


def upgrade():
    with _migration_connection() as conn:
        tables = _table_names(conn)
        id_sql = (
            "INTEGER PRIMARY KEY AUTOINCREMENT"
            if conn.dialect.name == "sqlite"
            else "SERIAL PRIMARY KEY"
        )
        if "chat_sessions" not in tables:
            conn.execute(text(f"""
                CREATE TABLE chat_sessions (
                    id {id_sql},
                    user_id INTEGER NOT NULL REFERENCES users(id),
                    scope_type VARCHAR(32) NOT NULL,
                    scope_id VARCHAR(128),
                    title VARCHAR(255) NOT NULL DEFAULT 'New Chat',
                    provider_session_id VARCHAR(255),
                    summary TEXT,
                    created_at TIMESTAMP NOT NULL,
                    updated_at TIMESTAMP NOT NULL,
                    archived_at TIMESTAMP
                )
            """))

        if "chat_messages" not in tables:
            conn.execute(text(f"""
                CREATE TABLE chat_messages (
                    id {id_sql},
                    session_id INTEGER NOT NULL REFERENCES chat_sessions(id),
                    role VARCHAR(16) NOT NULL,
                    content TEXT NOT NULL,
                    tool_calls TEXT,
                    action_results TEXT,
                    created_at TIMESTAMP NOT NULL
                )
            """))

        _create_index(conn, "ix_chat_sessions_user_id", "chat_sessions", "user_id")
        _create_index(conn, "ix_chat_sessions_scope_type", "chat_sessions", "scope_type")
        _create_index(conn, "ix_chat_sessions_scope_id", "chat_sessions", "scope_id")
        _create_index(
            conn,
            "ix_chat_sessions_provider_session_id",
            "chat_sessions",
            "provider_session_id",
        )
        _create_index(conn, "ix_chat_sessions_created_at", "chat_sessions", "created_at")
        _create_index(conn, "ix_chat_sessions_updated_at", "chat_sessions", "updated_at")
        _create_index(conn, "ix_chat_sessions_archived_at", "chat_sessions", "archived_at")
        _create_index(
            conn,
            "ix_chat_sessions_user_scope_updated",
            "chat_sessions",
            "user_id, scope_type, updated_at",
        )
        _create_index(
            conn,
            "ix_chat_sessions_user_scope_id_updated",
            "chat_sessions",
            "user_id, scope_type, scope_id, updated_at",
        )
        _create_index(
            conn,
            "ix_chat_sessions_user_archived",
            "chat_sessions",
            "user_id, archived_at",
        )
        _create_index(conn, "ix_chat_messages_session_id", "chat_messages", "session_id")
        _create_index(conn, "ix_chat_messages_created_at", "chat_messages", "created_at")
        _create_index(
            conn,
            "ix_chat_messages_session_created",
            "chat_messages",
            "session_id, created_at",
        )

    logger.info("Migration 063: added persisted AI Chat session tables")


def downgrade():
    with _migration_connection() as conn:
        conn.execute(text("DROP TABLE IF EXISTS chat_messages"))
        conn.execute(text("DROP TABLE IF EXISTS chat_sessions"))

    logger.info("Migration 063: removed persisted AI Chat session tables")
