"""Create generic report share table.

Revision ID: 066_report_shares
Revises: 065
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

revision = "066_report_shares"
down_revision = "065"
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


def upgrade() -> None:
    with _migration_connection() as conn:
        tables = _table_names(conn)
        id_sql = (
            "INTEGER PRIMARY KEY AUTOINCREMENT"
            if conn.dialect.name == "sqlite"
            else "SERIAL PRIMARY KEY"
        )
        timestamp_default = (
            "TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"
            if conn.dialect.name == "sqlite"
            else "TIMESTAMP NOT NULL DEFAULT NOW()"
        )

        if "report_shares" not in tables:
            conn.execute(text(f"""
                CREATE TABLE report_shares (
                    id {id_sql},
                    report_type VARCHAR(32) NOT NULL,
                    resource_id INTEGER NOT NULL,
                    project_id INTEGER NULL,
                    branch VARCHAR(255) NULL,
                    token_hash VARCHAR(64) NOT NULL UNIQUE,
                    token_ciphertext TEXT NOT NULL,
                    created_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
                    created_at {timestamp_default},
                    revoked_at TIMESTAMP NULL,
                    last_accessed_at TIMESTAMP NULL,
                    access_count INTEGER NOT NULL DEFAULT 0,
                    metadata_json TEXT NULL
                )
            """))

        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS idx_report_shares_resource "
            "ON report_shares (report_type, resource_id, project_id, branch)"
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS idx_report_shares_project "
            "ON report_shares (project_id, branch)"
        ))
        logger.info("Migration 066: ensured report_shares table")


def downgrade() -> None:
    with _migration_connection() as conn:
        conn.execute(text("DROP TABLE IF EXISTS report_shares"))
