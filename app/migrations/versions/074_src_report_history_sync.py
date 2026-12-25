"""SRC report history library and incremental sync.

Revision ID: 074_src_report_history_sync
Revises: 073_src_mcp_ingestion
Create Date: 2026-06-18
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None

logger = logging.getLogger(__name__)

revision = "074_src_report_history_sync"
down_revision = "073_src_mcp_ingestion"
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


def _run(conn, sql: str) -> None:
    conn.execute(text(sql))


def _add_column(conn, table_name: str, column_name: str, column_sql: str) -> None:
    allowed_tables = {"src_reports", "src_report_findings", "src_periodic_tasks"}
    if table_name not in allowed_tables:
        raise ValueError("Unsupported migration table")
    if column_name not in _columns(conn, table_name):
        _run(
            conn,
            "ALTER TABLE "
            + table_name
            + " ADD COLUMN "
            + column_name
            + " "
            + column_sql,
        )


def _id_column_sql(dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "SERIAL PRIMARY KEY"
    if dialect_name == "sqlite":
        return "INTEGER PRIMARY KEY AUTOINCREMENT"
    return "INTEGER PRIMARY KEY"


def _json_column_sql(dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "JSON"
    return "JSON"


def _now_default(dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "NOW()"
    return "CURRENT_TIMESTAMP"


def _create_execution_reports_sql(dialect_name: str) -> str:
    id_sql = _id_column_sql(dialect_name)
    json_sql = _json_column_sql(dialect_name)
    now_sql = _now_default(dialect_name)
    return f"""
        CREATE TABLE src_periodic_execution_reports (
            id {id_sql},
            periodic_execution_id INTEGER NOT NULL
                REFERENCES src_periodic_executions(id),
            periodic_task_id INTEGER NOT NULL
                REFERENCES src_periodic_tasks(id),
            report_id INTEGER NOT NULL
                REFERENCES src_reports(id),
            external_id VARCHAR(300) NOT NULL,
            external_state VARCHAR(100),
            sync_action VARCHAR(40) NOT NULL,
            parse_action VARCHAR(40),
            reason TEXT,
            diagnostics {json_sql},
            created_at TIMESTAMP DEFAULT {now_sql}
        )
    """


def _create_index(conn, table_name: str, index_name: str, sql: str) -> None:
    if not inspect(conn).has_table(table_name):
        return
    indexes = {row["name"] for row in inspect(conn).get_indexes(table_name)}
    if index_name not in indexes:
        _run(conn, sql)


def upgrade() -> None:
    with _migration_connection() as conn:
        dialect_name = conn.dialect.name
        json_sql = _json_column_sql(dialect_name)
        tables = set(inspect(conn).get_table_names())

        if "src_reports" in tables:
            _add_column(conn, "src_reports", "external_source_key", "VARCHAR(500)")
            _add_column(conn, "src_reports", "mcp_credential_profile_id", "INTEGER REFERENCES credential_profiles(id)")
            _add_column(conn, "src_reports", "external_company", "VARCHAR(200)")
            _add_column(conn, "src_reports", "external_program", "VARCHAR(300)")
            _add_column(conn, "src_reports", "external_state", "VARCHAR(100)")
            _add_column(conn, "src_reports", "external_state_group", "VARCHAR(50)")
            _add_column(conn, "src_reports", "external_severity", "VARCHAR(50)")
            _add_column(conn, "src_reports", "external_labels", json_sql)
            _add_column(conn, "src_reports", "external_target", "TEXT")
            _add_column(conn, "src_reports", "external_raw_metadata", json_sql)
            _add_column(conn, "src_reports", "external_content_hash", "VARCHAR(100)")
            _add_column(conn, "src_reports", "external_metadata_hash", "VARCHAR(100)")
            _add_column(conn, "src_reports", "last_seen_at", "TIMESTAMP")
            _add_column(conn, "src_reports", "last_synced_at", "TIMESTAMP")
            _add_column(conn, "src_reports", "last_content_changed_at", "TIMESTAMP")
            _add_column(conn, "src_reports", "sync_status", "VARCHAR(40)")
            # Backfill one canonical legacy periodic row per task/external id.
            # Duplicate dirty customer rows are left NULL so the partial unique
            # index can still be created and future sync can reconcile safely.
            _run(
                conn,
                "UPDATE src_reports "
                "SET external_source_key = 'src-periodic:' || CAST(periodic_task_id AS TEXT) "
                "WHERE external_source_key IS NULL "
                "AND external_id IS NOT NULL "
                "AND periodic_task_id IS NOT NULL "
                "AND id IN ("
                "SELECT MIN(id) FROM src_reports "
                "WHERE external_source_key IS NULL "
                "AND external_id IS NOT NULL "
                "AND periodic_task_id IS NOT NULL "
                "GROUP BY periodic_task_id, external_id"
                ")",
            )

        if "src_report_findings" in tables:
            _add_column(conn, "src_report_findings", "dedup_of_external_id", "VARCHAR(300)")
            _add_column(conn, "src_report_findings", "dedup_reason", "TEXT")
            _add_column(conn, "src_report_findings", "dedup_evidence_markers", json_sql)

        if "src_periodic_tasks" in tables:
            _add_column(conn, "src_periodic_tasks", "sync_mode", "VARCHAR(30)")
            _add_column(conn, "src_periodic_tasks", "active_state_filter", json_sql)
            _add_column(conn, "src_periodic_tasks", "history_state_filter", json_sql)
            _add_column(conn, "src_periodic_tasks", "last_seen_external_id", "VARCHAR(300)")
            _add_column(conn, "src_periodic_tasks", "last_sync_started_at", "TIMESTAMP")
            _add_column(conn, "src_periodic_tasks", "last_sync_completed_at", "TIMESTAMP")
            _add_column(conn, "src_periodic_tasks", "auto_verify_state_groups", json_sql)
            _run(conn, "UPDATE src_periodic_tasks SET sync_mode = 'incremental' WHERE sync_mode IS NULL")

        if "src_periodic_execution_reports" not in tables:
            _run(conn, _create_execution_reports_sql(dialect_name))
            tables.add("src_periodic_execution_reports")

        _create_index(
            conn,
            "src_reports",
            "ix_src_reports_source_external",
            "CREATE INDEX IF NOT EXISTS ix_src_reports_source_external "
            "ON src_reports (external_source_key, external_id)",
        )
        _create_index(
            conn,
            "src_reports",
            "ix_src_reports_state_submitted",
            "CREATE INDEX IF NOT EXISTS ix_src_reports_state_submitted "
            "ON src_reports (external_state_group, submitted_at)",
        )
        _create_index(
            conn,
            "src_periodic_execution_reports",
            "ix_src_periodic_execution_reports_execution_report",
            "CREATE INDEX IF NOT EXISTS ix_src_periodic_execution_reports_execution_report "
            "ON src_periodic_execution_reports (periodic_execution_id, report_id)",
        )
        _create_index(
            conn,
            "src_periodic_execution_reports",
            "ix_src_periodic_execution_reports_task",
            "CREATE INDEX IF NOT EXISTS ix_src_periodic_execution_reports_task "
            "ON src_periodic_execution_reports (periodic_task_id)",
        )
        _create_index(
            conn,
            "src_periodic_execution_reports",
            "ix_src_periodic_execution_reports_external",
            "CREATE INDEX IF NOT EXISTS ix_src_periodic_execution_reports_external "
            "ON src_periodic_execution_reports (external_id)",
        )
        if dialect_name in {"postgresql", "sqlite"}:
            _run(
                conn,
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_src_reports_external_identity "
                "ON src_reports (external_source_key, external_id) "
                "WHERE external_source_key IS NOT NULL AND external_id IS NOT NULL",
            )


def downgrade() -> None:
    with _migration_connection() as conn:
        _run(conn, "DROP INDEX IF EXISTS ix_src_periodic_execution_reports_external")
        _run(conn, "DROP INDEX IF EXISTS ix_src_periodic_execution_reports_task")
        _run(conn, "DROP INDEX IF EXISTS ix_src_periodic_execution_reports_execution_report")
        _run(conn, "DROP INDEX IF EXISTS ix_src_reports_state_submitted")
        _run(conn, "DROP INDEX IF EXISTS ix_src_reports_source_external")
        _run(conn, "DROP INDEX IF EXISTS uq_src_reports_external_identity")
        _run(conn, "DROP TABLE IF EXISTS src_periodic_execution_reports")
