"""Add license entitlement and quota usage models.

Revision ID: 061
Revises: 060

This project runs migration files directly from ``backend.db.migrations`` during
release startup, without an Alembic MigrationContext. Keep this migration raw
SQL + inspect() compatible; do not use alembic.op here.
"""

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine



revision = "061"
down_revision = "060"
branch_labels = None
depends_on = None


def _table_names(conn) -> set[str]:
    return set(inspect(conn).get_table_names())


def _column_names(conn, table_name: str) -> set[str]:
    if table_name not in _table_names(conn):
        return set()
    return {column["name"] for column in inspect(conn).get_columns(table_name)}


def _index_names(conn, table_name: str) -> set[str]:
    if table_name not in _table_names(conn):
        return set()
    return {index["name"] for index in inspect(conn).get_indexes(table_name)}


def _add_column_if_missing(conn, table_name: str, column_name: str, ddl: str) -> None:
    if table_name not in _table_names(conn):
        return
    if column_name not in _column_names(conn, table_name):
        conn.execute(text(ddl))


def _create_index_if_missing(
    conn,
    table_name: str,
    index_name: str,
    ddl: str,
) -> None:
    if table_name not in _table_names(conn):
        return
    if index_name not in _index_names(conn, table_name):
        conn.execute(text(ddl))


def _drop_index_if_exists(conn, table_name: str, index_name: str) -> None:
    if table_name in _table_names(conn) and index_name in _index_names(conn, table_name):
        conn.execute(text(f"DROP INDEX {index_name}"))


def _drop_column_if_exists(conn, table_name: str, column_name: str) -> None:
    if table_name in _table_names(conn) and column_name in _column_names(conn, table_name):
        conn.execute(text(f"ALTER TABLE {table_name} DROP COLUMN {column_name}"))


def _pk_type(dialect_name: str) -> str:
    return "INTEGER PRIMARY KEY AUTOINCREMENT" if dialect_name == "sqlite" else "SERIAL PRIMARY KEY"


def _bool_default(dialect_name: str) -> str:
    return "0" if dialect_name == "sqlite" else "false"


def _now_default(dialect_name: str) -> str:
    return "CURRENT_TIMESTAMP" if dialect_name == "sqlite" else "now()"


def _create_license_entitlements(conn) -> None:
    if "license_entitlements" in _table_names(conn):
        return
    conn.execute(text(f"""
        CREATE TABLE license_entitlements (
            id {_pk_type(conn.dialect.name)},
            license_row_id INTEGER NOT NULL REFERENCES licenses(id),
            external_license_id VARCHAR(120) NOT NULL,
            module VARCHAR(40) NOT NULL,
            enabled BOOLEAN NOT NULL DEFAULT {_bool_default(conn.dialect.name)},
            quota_limit INTEGER,
            period_starts_at TIMESTAMP NOT NULL,
            period_ends_at TIMESTAMP NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT {_now_default(conn.dialect.name)}
        )
    """))


def _create_license_usage_ledger(conn) -> None:
    if "license_usage_ledger" in _table_names(conn):
        return
    conn.execute(text(f"""
        CREATE TABLE license_usage_ledger (
            id {_pk_type(conn.dialect.name)},
            license_row_id INTEGER NOT NULL REFERENCES licenses(id),
            external_license_id VARCHAR(120) NOT NULL,
            module VARCHAR(40) NOT NULL,
            delta INTEGER NOT NULL,
            reason VARCHAR(40) NOT NULL,
            task_type VARCHAR(40),
            task_id INTEGER,
            project_id INTEGER REFERENCES projects(id),
            group_id INTEGER REFERENCES project_groups(id),
            request_id VARCHAR(120),
            metadata_json TEXT,
            created_at TIMESTAMP NOT NULL DEFAULT {_now_default(conn.dialect.name)},
            created_by INTEGER REFERENCES users(id)
        )
    """))


def upgrade() -> None:
    with _get_engine().begin() as conn:
        _add_column_if_missing(
            conn,
            "licenses",
            "license_id",
            "ALTER TABLE licenses ADD COLUMN license_id VARCHAR(120)",
        )
        _add_column_if_missing(
            conn,
            "licenses",
            "license_mode",
            "ALTER TABLE licenses ADD COLUMN license_mode VARCHAR(20) NOT NULL DEFAULT 'reset'",
        )
        _add_column_if_missing(
            conn,
            "licenses",
            "payload_json",
            "ALTER TABLE licenses ADD COLUMN payload_json TEXT",
        )
        _add_column_if_missing(
            conn,
            "licenses",
            "activated_by",
            "ALTER TABLE licenses ADD COLUMN activated_by INTEGER",
        )
        _add_column_if_missing(
            conn,
            "licenses",
            "replaces_license_id",
            "ALTER TABLE licenses ADD COLUMN replaces_license_id VARCHAR(120)",
        )
        _create_index_if_missing(
            conn,
            "licenses",
            "ix_licenses_license_id",
            "CREATE UNIQUE INDEX ix_licenses_license_id ON licenses (license_id)",
        )

        _create_license_entitlements(conn)
        _create_license_usage_ledger(conn)

        for index_name, table_name, columns, unique in (
            ("ux_license_entitlements_row_module", "license_entitlements", "license_row_id, module", True),
            ("ix_license_entitlements_license_row_id", "license_entitlements", "license_row_id", False),
            ("ix_license_entitlements_external_license_id", "license_entitlements", "external_license_id", False),
            ("ix_license_entitlements_module", "license_entitlements", "module", False),
            ("ix_license_usage_ledger_license_row_id", "license_usage_ledger", "license_row_id", False),
            ("ix_license_usage_ledger_external_license_id", "license_usage_ledger", "external_license_id", False),
            ("ix_license_usage_ledger_module", "license_usage_ledger", "module", False),
            ("ix_license_usage_ledger_reason", "license_usage_ledger", "reason", False),
            ("ix_license_usage_ledger_task_type", "license_usage_ledger", "task_type", False),
            ("ix_license_usage_ledger_task_id", "license_usage_ledger", "task_id", False),
            ("ix_license_usage_ledger_project_id", "license_usage_ledger", "project_id", False),
            ("ix_license_usage_ledger_group_id", "license_usage_ledger", "group_id", False),
            ("ix_license_usage_ledger_request_id", "license_usage_ledger", "request_id", False),
            ("ix_license_usage_ledger_created_at", "license_usage_ledger", "created_at", False),
        ):
            unique_sql = "UNIQUE " if unique else ""
            _create_index_if_missing(
                conn,
                table_name,
                index_name,
                f"CREATE {unique_sql}INDEX {index_name} ON {table_name} ({columns})",
            )


def downgrade() -> None:
    with _get_engine().begin() as conn:
        if "license_usage_ledger" in _table_names(conn):
            conn.execute(text("DROP TABLE license_usage_ledger"))
        if "license_entitlements" in _table_names(conn):
            conn.execute(text("DROP TABLE license_entitlements"))
        _drop_index_if_exists(conn, "licenses", "ix_licenses_license_id")
        for column_name in (
            "replaces_license_id",
            "activated_by",
            "payload_json",
            "license_mode",
            "license_id",
        ):
            _drop_column_if_exists(conn, "licenses", column_name)
