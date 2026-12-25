"""Add Agent Scan report share links.

Revision ID: 064
Revises: 063
Create Date: 2026-06-03
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None

logger = logging.getLogger(__name__)

revision = "064"
down_revision = "063"
branch_labels = None
depends_on = None


def _table_names(conn) -> set[str]:
    return set(inspect(conn).get_table_names())


def _create_index(
    conn,
    index_name: str,
    table_name: str,
    columns: str,
) -> None:
    conn.execute(text(
        f"CREATE INDEX IF NOT EXISTS {index_name} ON {table_name} ({columns})"
    ))


def _create_unique_index(
    conn,
    index_name: str,
    table_name: str,
    columns: str,
) -> None:
    conn.execute(text(
        "CREATE UNIQUE INDEX IF NOT EXISTS "
        f"{index_name} ON {table_name} ({columns})"
    ))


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


def upgrade():
    with _migration_connection() as conn:
        tables = _table_names(conn)
        id_sql = (
            "INTEGER PRIMARY KEY AUTOINCREMENT"
            if conn.dialect.name == "sqlite"
            else "SERIAL PRIMARY KEY"
        )

        if "agent_scan_report_shares" not in tables:
            conn.execute(text(f"""
                CREATE TABLE agent_scan_report_shares (
                    id {id_sql},
                    task_id INTEGER NOT NULL REFERENCES agent_scan_tasks(id)
                        ON DELETE CASCADE,
                    token_hash VARCHAR(64) NOT NULL,
                    token_ciphertext TEXT NOT NULL,
                    created_by INTEGER REFERENCES users(id),
                    created_at TIMESTAMP NOT NULL,
                    expires_at TIMESTAMP NOT NULL,
                    revoked_at TIMESTAMP,
                    last_accessed_at TIMESTAMP,
                    access_count INTEGER NOT NULL DEFAULT 0
                )
            """))

        _create_index(
            conn,
            "ix_agent_scan_report_shares_task_id",
            "agent_scan_report_shares",
            "task_id",
        )
        _create_unique_index(
            conn,
            "ix_agent_scan_report_shares_token_hash",
            "agent_scan_report_shares",
            "token_hash",
        )
        _create_index(
            conn,
            "ix_agent_scan_report_shares_expires_at",
            "agent_scan_report_shares",
            "expires_at",
        )
        _create_index(
            conn,
            "ix_agent_scan_report_shares_revoked_at",
            "agent_scan_report_shares",
            "revoked_at",
        )

    logger.info("Migration 064: added Agent Scan report share table")


def downgrade():
    with _migration_connection() as conn:
        conn.execute(text("DROP TABLE IF EXISTS agent_scan_report_shares"))

    logger.info("Migration 064: removed Agent Scan report share table")
