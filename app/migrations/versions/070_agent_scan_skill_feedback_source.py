"""Add Agent Scan source fields to skill patch proposals.

Revision ID: 070_agent_scan_skill_feedback_source
Revises: 069_vuln_test_finding_false_positive
Create Date: 2026-06-06
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None

logger = logging.getLogger(__name__)

revision = "070_agent_scan_skill_feedback_source"
down_revision = "069_vuln_test_finding_false_positive"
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


def _columns(conn, table_name: str) -> set[str]:
    return {column["name"] for column in inspect(conn).get_columns(table_name)}


def _add_column(conn, table_name: str, column_name: str, column_sql: str) -> None:
    if column_name not in _columns(conn, table_name):
        conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_sql}"))


def upgrade() -> None:
    with _migration_connection() as conn:
        tables = set(inspect(conn).get_table_names())
        if "skill_patch_proposals" not in tables:
            return
        _add_column(
            conn,
            "skill_patch_proposals",
            "agent_scan_task_id",
            "INTEGER REFERENCES agent_scan_tasks(id)",
        )
        _add_column(
            conn,
            "skill_patch_proposals",
            "agent_scan_finding_id",
            "INTEGER REFERENCES agent_scan_findings(id)",
        )
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_skill_patch_proposals_agent_scan_task_id "
            "ON skill_patch_proposals (agent_scan_task_id)"
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_skill_patch_proposals_agent_scan_finding_id "
            "ON skill_patch_proposals (agent_scan_finding_id)"
        ))


def downgrade() -> None:
    with _migration_connection() as conn:
        tables = set(inspect(conn).get_table_names())
        if "skill_patch_proposals" not in tables:
            return
        for column_name in ("agent_scan_finding_id", "agent_scan_task_id"):
            try:
                conn.execute(text(f"ALTER TABLE skill_patch_proposals DROP COLUMN IF EXISTS {column_name}"))
            except Exception as exc:  # pragma: no cover - sqlite compatibility
                logger.warning("Could not drop skill_patch_proposals.%s: %s", column_name, exc)
