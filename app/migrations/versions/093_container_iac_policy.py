"""Container/IaC scan policy fields.

Revision ID: 093_container_iac_policy
Revises: 077_src_report_feature_integration
Create Date: 2026-06-26
"""

from contextlib import contextmanager

import sqlalchemy as sa
from sqlalchemy import text

try:
    from alembic import op
except Exception:  # pragma: no cover - direct startup runner fallback
    op = None

try:
    from backend.core.database import engine as _database_engine
except Exception:  # pragma: no cover - direct migration import fallback
    _database_engine = None

engine = _database_engine


revision = "093_container_iac_policy"
down_revision = "077_src_report_feature_integration"
branch_labels = None
depends_on = None


TABLE_NAME = "scan_policies"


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

    global engine
    if engine is None:
        from backend.core.database import engine as _database_engine

        engine = _database_engine

    with engine.begin() as conn:
        yield conn


def _columns(conn) -> set[str]:
    inspector = sa.inspect(conn)
    if TABLE_NAME not in inspector.get_table_names():
        return set()
    return {column["name"] for column in inspector.get_columns(TABLE_NAME)}


def _exec(conn, sql: str) -> None:
    conn.execute(text(sql))


def _add_column_if_missing(
    conn,
    columns: set[str],
    column_name: str,
    ddl: str,
) -> None:
    if column_name in columns:
        return
    _exec(conn, ddl)
    columns.add(column_name)


def _drop_column_if_exists(
    conn,
    columns: set[str],
    column_name: str,
) -> None:
    if column_name not in columns:
        return
    _exec(conn, f"ALTER TABLE {TABLE_NAME} DROP COLUMN {column_name}")
    columns.remove(column_name)


def upgrade():
    with _migration_connection() as conn:
        columns = _columns(conn)
        if not columns:
            return
        _add_column_if_missing(
            conn,
            columns,
            "enable_container_iac",
            f"ALTER TABLE {TABLE_NAME} ADD COLUMN enable_container_iac VARCHAR(20)",
        )
        _add_column_if_missing(
            conn,
            columns,
            "enable_container_iac_ai",
            f"ALTER TABLE {TABLE_NAME} ADD COLUMN enable_container_iac_ai BOOLEAN",
        )
        _add_column_if_missing(
            conn,
            columns,
            "container_iac_disabled_tools",
            f"ALTER TABLE {TABLE_NAME} ADD COLUMN container_iac_disabled_tools TEXT",
        )


def downgrade():
    with _migration_connection() as conn:
        columns = _columns(conn)
        _drop_column_if_exists(conn, columns, "container_iac_disabled_tools")
        _drop_column_if_exists(conn, columns, "enable_container_iac_ai")
        _drop_column_if_exists(conn, columns, "enable_container_iac")
