"""Add module permission groups.

Revision ID: 065
Revises: 064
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

revision = "065"
down_revision = "064"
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
        timestamp_default = (
            "TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"
            if conn.dialect.name == "sqlite"
            else "TIMESTAMP NOT NULL DEFAULT NOW()"
        )

        if "module_permission_groups" not in tables:
            conn.execute(text(f"""
                CREATE TABLE module_permission_groups (
                    id {id_sql},
                    name VARCHAR(200) NOT NULL UNIQUE,
                    description TEXT,
                    created_by INTEGER REFERENCES users(id),
                    created_at {timestamp_default},
                    updated_at {timestamp_default}
                )
            """))

        if "module_permission_group_modules" not in tables:
            conn.execute(text(f"""
                CREATE TABLE module_permission_group_modules (
                    id {id_sql},
                    group_id INTEGER NOT NULL
                        REFERENCES module_permission_groups(id)
                        ON DELETE CASCADE,
                    module_key VARCHAR(80) NOT NULL,
                    role VARCHAR(30) NOT NULL,
                    CONSTRAINT uq_module_permission_group_module
                        UNIQUE (group_id, module_key)
                )
            """))

        if "module_permission_group_members" not in tables:
            conn.execute(text(f"""
                CREATE TABLE module_permission_group_members (
                    id {id_sql},
                    group_id INTEGER NOT NULL
                        REFERENCES module_permission_groups(id)
                        ON DELETE CASCADE,
                    user_id INTEGER NOT NULL REFERENCES users(id)
                        ON DELETE CASCADE,
                    created_at {timestamp_default},
                    CONSTRAINT uq_module_permission_group_member
                        UNIQUE (group_id, user_id)
                )
            """))

        _create_unique_index(
            conn,
            "ix_module_permission_groups_name",
            "module_permission_groups",
            "name",
        )
        _create_index(
            conn,
            "ix_module_permission_group_modules_group_id",
            "module_permission_group_modules",
            "group_id",
        )
        _create_index(
            conn,
            "ix_module_permission_group_modules_module_key",
            "module_permission_group_modules",
            "module_key",
        )
        _create_index(
            conn,
            "ix_module_permission_group_members_group_id",
            "module_permission_group_members",
            "group_id",
        )
        _create_index(
            conn,
            "ix_module_permission_group_members_user_id",
            "module_permission_group_members",
            "user_id",
        )

    logger.info("Migration 065: added module permission group tables")


def downgrade():
    with _migration_connection() as conn:
        conn.execute(text(
            "DROP TABLE IF EXISTS module_permission_group_members"
        ))
        conn.execute(text(
            "DROP TABLE IF EXISTS module_permission_group_modules"
        ))
        conn.execute(text("DROP TABLE IF EXISTS module_permission_groups"))

    logger.info("Migration 065: removed module permission group tables")
