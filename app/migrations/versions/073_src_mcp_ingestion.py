"""Add SRC MCP ingestion schema.

Revision ID: 073_src_mcp_ingestion
Revises: 072_bounty_scoring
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

revision = "073_src_mcp_ingestion"
down_revision = "072_bounty_scoring"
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


def _add_column(
    conn,
    table_name: str,
    column_name: str,
    column_sql: str,
) -> None:
    allowed_tables = {"src_periodic_tasks", "src_periodic_executions"}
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


def _bool_default(value: bool, dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "TRUE" if value else "FALSE"
    return "1" if value else "0"


def _now_default(dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "NOW()"
    return "CURRENT_TIMESTAMP"


def _json_column_sql(dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "JSON"
    return "JSON"


def _create_external_actions_sql(dialect_name: str) -> str:
    id_sql = _id_column_sql(dialect_name)
    now_sql = _now_default(dialect_name)
    dry_run_default = _bool_default(True, dialect_name)
    json_sql = _json_column_sql(dialect_name)
    return f"""
        CREATE TABLE src_external_actions (
            id {id_sql},
            periodic_task_id INTEGER NOT NULL
                REFERENCES src_periodic_tasks(id),
            periodic_execution_id INTEGER
                REFERENCES src_periodic_executions(id),
            report_id INTEGER REFERENCES src_reports(id),
            finding_id INTEGER REFERENCES src_report_findings(id),
            action_type VARCHAR(50) NOT NULL,
            status VARCHAR(30) NOT NULL DEFAULT 'draft',
            proposal_json {json_sql} NOT NULL,
            approved_json {json_sql},
            approved_payload_json {json_sql},
            mcp_tool_name VARCHAR(200),
            mcp_tool_arguments_redacted {json_sql},
            credential_profile_id INTEGER NOT NULL
                REFERENCES credential_profiles(id),
            credential_profile_updated_at TIMESTAMP,
            mcp_server_name VARCHAR(200),
            tool_schema_digest VARCHAR(100),
            external_report_id VARCHAR(200),
            dry_run BOOLEAN NOT NULL DEFAULT {dry_run_default},
            idempotency_key VARCHAR(200) NOT NULL UNIQUE,
            external_action_id VARCHAR(200),
            mcp_execution_result {json_sql},
            result_json {json_sql},
            error_message TEXT,
            created_by INTEGER REFERENCES users(id),
            approved_by INTEGER REFERENCES users(id),
            sent_by INTEGER REFERENCES users(id),
            created_at TIMESTAMP DEFAULT {now_sql},
            approved_at TIMESTAMP,
            sent_at TIMESTAMP,
            updated_at TIMESTAMP DEFAULT {now_sql}
        )
    """


def _create_index(conn, index_name: str, sql: str) -> None:
    indexes = {
        row["name"]
        for row in inspect(conn).get_indexes("src_external_actions")
    }
    if index_name not in indexes:
        _run(conn, sql)


def _add_external_action_column(
    conn,
    column_name: str,
    column_sql: str,
) -> None:
    if column_name not in _columns(conn, "src_external_actions"):
        _run(
            conn,
            "ALTER TABLE src_external_actions ADD COLUMN "
            + column_name
            + " "
            + column_sql,
        )


def upgrade() -> None:
    with _migration_connection() as conn:
        dialect_name = conn.dialect.name
        json_sql = _json_column_sql(dialect_name)
        tables = set(inspect(conn).get_table_names())

        if "src_periodic_tasks" in tables:
            _add_column(
                conn,
                "src_periodic_tasks",
                "source_kind",
                "VARCHAR(20) NOT NULL DEFAULT 'skill'",
            )
            _add_column(
                conn,
                "src_periodic_tasks",
                "mcp_credential_profile_id",
                "INTEGER REFERENCES credential_profiles(id)",
            )
            _add_column(
                conn,
                "src_periodic_tasks",
                "mcp_server_name",
                "VARCHAR(200)",
            )
            _add_column(
                conn,
                "src_periodic_tasks",
                "mcp_fetch_instructions",
                "TEXT",
            )
            _add_column(
                conn,
                "src_periodic_tasks",
                "mcp_read_policy",
                json_sql,
            )
            _add_column(
                conn,
                "src_periodic_tasks",
                "mcp_write_policy",
                json_sql,
            )

        if "src_periodic_executions" in tables:
            _add_column(
                conn,
                "src_periodic_executions",
                "fetch_scope",
                json_sql,
            )
            _add_column(
                conn,
                "src_periodic_executions",
                "fetched_report_ids",
                json_sql,
            )
            _add_column(
                conn,
                "src_periodic_executions",
                "fetch_diagnostics",
                json_sql,
            )

        if "src_external_actions" not in tables:
            _run(conn, _create_external_actions_sql(dialect_name))
            tables.add("src_external_actions")

        if "src_external_actions" in tables:
            _add_external_action_column(
                conn,
                "approved_json",
                json_sql,
            )
            _add_external_action_column(
                conn,
                "approved_payload_json",
                json_sql,
            )
            _add_external_action_column(
                conn,
                "mcp_execution_result",
                json_sql,
            )
            _add_external_action_column(
                conn,
                "result_json",
                json_sql,
            )
            _create_index(
                conn,
                "ix_src_external_actions_periodic_task_id",
                "CREATE INDEX ix_src_external_actions_periodic_task_id "
                "ON src_external_actions (periodic_task_id)",
            )
            _create_index(
                conn,
                "ix_src_external_actions_periodic_execution_id",
                "CREATE INDEX ix_src_external_actions_periodic_execution_id "
                "ON src_external_actions (periodic_execution_id)",
            )
            _create_index(
                conn,
                "ix_src_external_actions_report_id",
                "CREATE INDEX ix_src_external_actions_report_id "
                "ON src_external_actions (report_id)",
            )
            _create_index(
                conn,
                "ix_src_external_actions_finding_id",
                "CREATE INDEX ix_src_external_actions_finding_id "
                "ON src_external_actions (finding_id)",
            )
            _create_index(
                conn,
                "ix_src_external_actions_status",
                "CREATE INDEX ix_src_external_actions_status "
                "ON src_external_actions (status)",
            )
            _create_index(
                conn,
                "ix_src_external_actions_external_report_id",
                "CREATE INDEX ix_src_external_actions_external_report_id "
                "ON src_external_actions (external_report_id)",
            )
            _create_index(
                conn,
                "ix_src_external_actions_task_status",
                "CREATE INDEX ix_src_external_actions_task_status "
                "ON src_external_actions (periodic_task_id, status)",
            )
            _create_index(
                conn,
                "ix_src_external_actions_report_status",
                "CREATE INDEX ix_src_external_actions_report_status "
                "ON src_external_actions (external_report_id, status)",
            )
            _create_index(
                conn,
                "ix_src_external_actions_finding_status",
                "CREATE INDEX ix_src_external_actions_finding_status "
                "ON src_external_actions (finding_id, status)",
            )


def downgrade() -> None:
    # Existing project migrations are forward-only for local startup safety.
    logger.info("073_src_mcp_ingestion downgrade is intentionally a no-op")
