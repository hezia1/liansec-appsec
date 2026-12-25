"""Project runtime profiles for reusable Web/API DAST environments.

Revision ID: 071_project_runtime_profiles
Revises: 062
Create Date: 2026-06-08
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None

logger = logging.getLogger(__name__)

revision = "071_project_runtime_profiles"
down_revision = "062"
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
    inspector = inspect(conn)
    if not inspector.has_table(table_name):
        return set()
    return {column["name"] for column in inspector.get_columns(table_name)}


def _add_column(
    conn,
    table_name: str,
    column_name: str,
    column_sql: str,
) -> None:
    if column_name not in _columns(conn, table_name):
        conn.execute(text(
            f"ALTER TABLE {table_name} "
            f"ADD COLUMN {column_name} {column_sql}"
        ))


def _id_column_sql(dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "SERIAL PRIMARY KEY"
    return "INTEGER PRIMARY KEY"


def _bool_default(value: bool, dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "TRUE" if value else "FALSE"
    return "1" if value else "0"


def upgrade() -> None:
    with _migration_connection() as conn:
        inspector = inspect(conn)
        tables = set(inspector.get_table_names())
        dialect_name = conn.dialect.name

        if "project_runtime_profiles" not in tables:
            is_default = _bool_default(False, dialect_name)
            safe_mode = _bool_default(True, dialect_name)
            conn.execute(text(f"""
                CREATE TABLE project_runtime_profiles (
                    id {_id_column_sql(dialect_name)},
                    project_id INTEGER NOT NULL REFERENCES projects(id),
                    name VARCHAR(200) NOT NULL,
                    environment VARCHAR(50),
                    base_url VARCHAR(1000) NOT NULL,
                    is_default BOOLEAN DEFAULT {is_default} NOT NULL,
                    branch_mapping JSON,
                    scope_allow_hosts JSON,
                    scope_path_prefixes JSON,
                    scope_deny_paths JSON,
                    safe_mode BOOLEAN DEFAULT {safe_mode} NOT NULL,
                    rate_limit_per_minute INTEGER,
                    auth_mode VARCHAR(50) DEFAULT 'none' NOT NULL,
                    credential_profile_id INTEGER
                        REFERENCES credential_profiles(id),
                    test_identities JSON,
                    login_url VARCHAR(1000),
                    login_flow JSON,
                    login_validation JSON,
                    created_by INTEGER REFERENCES users(id),
                    created_at TIMESTAMP,
                    updated_at TIMESTAMP,
                    CONSTRAINT uq_project_runtime_profiles_project_name
                        UNIQUE (project_id, name)
                )
            """))
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS "
                "ix_project_runtime_profiles_project_id "
                "ON project_runtime_profiles (project_id)"
            ))
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS "
                "ix_project_runtime_profiles_project_default "
                "ON project_runtime_profiles (project_id, is_default)"
            ))

        if "vuln_tests" in tables:
            _add_column(
                conn,
                "vuln_tests",
                "runtime_profile_id",
                "INTEGER REFERENCES project_runtime_profiles(id)",
            )
            _add_column(conn, "vuln_tests", "runtime_snapshot", "TEXT")
        if "project_vulnerabilities" in tables and dialect_name == "postgresql":
            conn.execute(text(
                "ALTER TABLE project_vulnerabilities "
                "ALTER COLUMN dast_verdict TYPE VARCHAR(32)"
            ))


def downgrade() -> None:
    with _migration_connection() as conn:
        tables = set(inspect(conn).get_table_names())
        if "vuln_tests" in tables:
            for column_name in ("runtime_snapshot", "runtime_profile_id"):
                try:
                    conn.execute(text(
                        "ALTER TABLE vuln_tests "
                        f"DROP COLUMN IF EXISTS {column_name}"
                    ))
                except Exception as exc:  # pragma: no cover
                    logger.warning(
                        "Could not drop vuln_tests.%s: %s",
                        column_name,
                        exc,
                    )
        if "project_runtime_profiles" in tables:
            try:
                conn.execute(text("DROP TABLE project_runtime_profiles"))
            except Exception as exc:  # pragma: no cover
                logger.warning(
                    "Could not drop project_runtime_profiles: %s",
                    exc,
                )
