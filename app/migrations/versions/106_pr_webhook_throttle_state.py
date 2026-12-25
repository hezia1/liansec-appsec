"""Add PR webhook throttle state.

Revision ID: 106_pr_webhook_throttle_state
Revises: 105_scan_policy_sca_mode
Create Date: 2026-07-21
"""

from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - direct startup runner fallback
    op = None

try:
    from backend.core.database import engine as _database_engine
except Exception:  # pragma: no cover - direct migration import fallback
    _database_engine = None

engine = _database_engine


revision = "106_pr_webhook_throttle_state"
down_revision = "105_scan_policy_sca_mode"
branch_labels = None
depends_on = None


TABLE_NAME = "pr_webhook_throttle_states"
INDEXES = (
    ("ix_pr_webhook_throttle_states_provider", "provider"),
    ("ix_pr_webhook_throttle_states_project_id", "project_id"),
    ("ix_pr_webhook_throttle_states_repo_key", "repo_key"),
    ("ix_pr_webhook_throttle_states_pr_id", "pr_id"),
    ("ix_pr_webhook_throttle_states_latest_commit_sha", "latest_commit_sha"),
    ("ix_pr_webhook_throttle_states_latest_event_at", "latest_event_at"),
    ("ix_pr_webhook_throttle_states_first_pending_at", "first_pending_at"),
    (
        "ix_pr_webhook_throttle_states_last_scanned_commit_sha",
        "last_scanned_commit_sha",
    ),
    ("ix_pr_webhook_throttle_states_last_scan_created_at", "last_scan_created_at"),
    ("ix_pr_webhook_throttle_states_decision_status", "decision_status"),
    ("ix_pr_webhook_throttle_states_next_eligible_at", "next_eligible_at"),
    ("ix_pr_webhook_throttle_project_status", "project_id, decision_status"),
    ("ix_pr_webhook_throttle_next", "decision_status, next_eligible_at"),
)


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


def _table_names(conn) -> set[str]:
    return set(inspect(conn).get_table_names())


def _index_names(conn, table_name: str) -> set[str]:
    if table_name not in _table_names(conn):
        return set()
    return {index["name"] for index in inspect(conn).get_indexes(table_name)}


def _column_names(conn, table_name: str) -> set[str]:
    if table_name not in _table_names(conn):
        return set()
    return {column["name"] for column in inspect(conn).get_columns(table_name)}


def _pk_type(dialect_name: str) -> str:
    if dialect_name == "sqlite":
        return "INTEGER PRIMARY KEY AUTOINCREMENT"
    return "SERIAL PRIMARY KEY"


def _json_type(_: str) -> str:
    return "JSON"


def _exec(conn, sql: str) -> None:
    conn.execute(text(sql))


def _create_index_if_missing(
    conn,
    table_name: str,
    index_name: str,
    columns: str,
) -> None:
    if table_name not in _table_names(conn):
        return
    required_columns = {
        column.strip()
        for column in columns.split(",")
        if column.strip()
    }
    if not required_columns.issubset(_column_names(conn, table_name)):
        return
    if index_name in _index_names(conn, table_name):
        return
    _exec(conn, f"CREATE INDEX {index_name} ON {table_name} ({columns})")


def _drop_index_if_exists(conn, table_name: str, index_name: str) -> None:
    if table_name not in _table_names(conn):
        return
    if index_name not in _index_names(conn, table_name):
        return
    _exec(conn, f"DROP INDEX {index_name}")


def upgrade() -> None:
    with _migration_connection() as conn:
        if TABLE_NAME not in _table_names(conn):
            pk = _pk_type(conn.dialect.name)
            json_type = _json_type(conn.dialect.name)
            _exec(
                conn,
                f"""
                CREATE TABLE {TABLE_NAME} (
                    id {pk},
                    provider VARCHAR(20) NOT NULL,
                    project_id INTEGER NOT NULL REFERENCES projects(id),
                    repo_key VARCHAR(300) NOT NULL,
                    pr_id VARCHAR(100) NOT NULL,
                    target_branch VARCHAR(200),
                    source_branch VARCHAR(200),
                    latest_commit_sha VARCHAR(64),
                    latest_event_at TIMESTAMP NOT NULL,
                    first_pending_at TIMESTAMP NOT NULL,
                    last_scan_task_id INTEGER REFERENCES scan_tasks(id),
                    last_scanned_commit_sha VARCHAR(64),
                    last_scan_created_at TIMESTAMP,
                    active_scan_task_ids_json {json_type},
                    pending_changed_files_json {json_type},
                    pending_pr_identity_json {json_type},
                    pending_git_fetch_refs_json {json_type},
                    pending_notify_json {json_type},
                    pending_lane_policy_json {json_type},
                    pending_update_count INTEGER NOT NULL DEFAULT 0,
                    decision_status VARCHAR(40) NOT NULL DEFAULT 'idle',
                    decision_reason VARCHAR(120),
                    next_eligible_at TIMESTAMP,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    CONSTRAINT uq_pr_webhook_throttle_provider_project_pr
                        UNIQUE (provider, project_id, pr_id)
                )
                """,
            )

        for index_name, columns in INDEXES:
            _create_index_if_missing(conn, TABLE_NAME, index_name, columns)


def downgrade() -> None:
    with _migration_connection() as conn:
        for index_name, _columns in reversed(INDEXES):
            _drop_index_if_exists(conn, TABLE_NAME, index_name)
        _exec(conn, f"DROP TABLE IF EXISTS {TABLE_NAME}")
