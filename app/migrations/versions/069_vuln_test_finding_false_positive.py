"""Add false-positive fields to vuln test findings.

Revision ID: 069_vuln_test_finding_false_positive
Revises: 068_skill_patch_proposals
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

revision = "069_vuln_test_finding_false_positive"
down_revision = "068_skill_patch_proposals"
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
        if "vuln_test_findings" not in tables:
            return

        bool_sql = "BOOLEAN DEFAULT FALSE"
        _add_column(conn, "vuln_test_findings", "is_fp", bool_sql)
        _add_column(conn, "vuln_test_findings", "fp_reason", "TEXT")
        _add_column(conn, "vuln_test_findings", "fp_marked_by", "INTEGER REFERENCES users(id)")
        _add_column(conn, "vuln_test_findings", "fp_marked_at", "TIMESTAMP")


def downgrade() -> None:
    with _migration_connection() as conn:
        tables = set(inspect(conn).get_table_names())
        if "vuln_test_findings" not in tables:
            return
        for column_name in ("fp_marked_at", "fp_marked_by", "fp_reason", "is_fp"):
            try:
                conn.execute(text(f"ALTER TABLE vuln_test_findings DROP COLUMN IF EXISTS {column_name}"))
            except Exception as exc:  # pragma: no cover - sqlite compatibility
                logger.warning("Could not drop vuln_test_findings.%s: %s", column_name, exc)
