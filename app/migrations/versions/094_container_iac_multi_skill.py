"""Container/IaC multi-skill metadata and policy fields.

Revision ID: 094_container_iac_multi_skill
Revises: 093_container_iac_policy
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


revision = "094_container_iac_multi_skill"
down_revision = "093_container_iac_policy"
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

    global engine
    if engine is None:
        from backend.core.database import engine as _database_engine

        engine = _database_engine

    with engine.begin() as conn:
        yield conn


def _columns(conn, table_name: str) -> set[str]:
    inspector = sa.inspect(conn)
    if table_name not in inspector.get_table_names():
        return set()
    return {column["name"] for column in inspector.get_columns(table_name)}


def _exec(conn, sql: str) -> None:
    conn.execute(text(sql))


def _add_column_if_missing(
    conn,
    table_name: str,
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
    table_name: str,
    columns: set[str],
    column_name: str,
) -> None:
    if column_name not in columns:
        return
    _exec(conn, f"ALTER TABLE {table_name} DROP COLUMN {column_name}")
    columns.remove(column_name)


def upgrade():
    with _migration_connection() as conn:
        skill_columns = _columns(conn, "skill_mappings")
        if skill_columns:
            _add_column_if_missing(
                conn,
                "skill_mappings",
                skill_columns,
                "container_iac_domains",
                "ALTER TABLE skill_mappings ADD COLUMN container_iac_domains TEXT",
            )

        policy_columns = _columns(conn, "scan_policies")
        if policy_columns:
            _add_column_if_missing(
                conn,
                "scan_policies",
                policy_columns,
                "container_iac_skill_mode",
                "ALTER TABLE scan_policies ADD COLUMN container_iac_skill_mode VARCHAR(40)",
            )
            _add_column_if_missing(
                conn,
                "scan_policies",
                policy_columns,
                "container_iac_skill_overrides",
                "ALTER TABLE scan_policies ADD COLUMN container_iac_skill_overrides TEXT",
            )
            _add_column_if_missing(
                conn,
                "scan_policies",
                policy_columns,
                "container_iac_disabled_default_skills",
                (
                    "ALTER TABLE scan_policies "
                    "ADD COLUMN container_iac_disabled_default_skills TEXT"
                ),
            )


def downgrade():
    with _migration_connection() as conn:
        policy_columns = _columns(conn, "scan_policies")
        _drop_column_if_exists(
            conn,
            "scan_policies",
            policy_columns,
            "container_iac_disabled_default_skills",
        )
        _drop_column_if_exists(
            conn,
            "scan_policies",
            policy_columns,
            "container_iac_skill_overrides",
        )
        _drop_column_if_exists(
            conn,
            "scan_policies",
            policy_columns,
            "container_iac_skill_mode",
        )

        skill_columns = _columns(conn, "skill_mappings")
        _drop_column_if_exists(
            conn,
            "skill_mappings",
            skill_columns,
            "container_iac_domains",
        )
