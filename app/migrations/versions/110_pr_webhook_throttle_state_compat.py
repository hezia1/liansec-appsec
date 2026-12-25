"""Upgrade legacy PR webhook throttle rows to the universal schema.

Revision ID: 110_pr_webhook_throttle_state_compat
Revises: 109_universal_platform_feature_heads
Create Date: 2026-08-08
"""

from __future__ import annotations

from contextlib import contextmanager
import json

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

revision = "110_pr_webhook_throttle_state_compat"
down_revision = "109_universal_platform_feature_heads"
branch_labels = None
depends_on = None

TABLE_NAME = "pr_webhook_throttle_states"

COLUMN_DDL = (
    (
        "last_scan_task_id",
        "ALTER TABLE pr_webhook_throttle_states "
        "ADD COLUMN last_scan_task_id INTEGER REFERENCES scan_tasks(id)",
    ),
    (
        "active_scan_task_ids_json",
        "ALTER TABLE pr_webhook_throttle_states "
        "ADD COLUMN active_scan_task_ids_json JSON",
    ),
    (
        "pending_changed_files_json",
        "ALTER TABLE pr_webhook_throttle_states "
        "ADD COLUMN pending_changed_files_json JSON",
    ),
    (
        "pending_pr_identity_json",
        "ALTER TABLE pr_webhook_throttle_states "
        "ADD COLUMN pending_pr_identity_json JSON",
    ),
    (
        "pending_git_fetch_refs_json",
        "ALTER TABLE pr_webhook_throttle_states "
        "ADD COLUMN pending_git_fetch_refs_json JSON",
    ),
    (
        "pending_notify_json",
        "ALTER TABLE pr_webhook_throttle_states "
        "ADD COLUMN pending_notify_json JSON",
    ),
    (
        "pending_lane_policy_json",
        "ALTER TABLE pr_webhook_throttle_states "
        "ADD COLUMN pending_lane_policy_json JSON",
    ),
    (
        "pending_update_count",
        "ALTER TABLE pr_webhook_throttle_states "
        "ADD COLUMN pending_update_count INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "decision_status",
        "ALTER TABLE pr_webhook_throttle_states "
        "ADD COLUMN decision_status VARCHAR(40) NOT NULL DEFAULT 'idle'",
    ),
    (
        "decision_reason",
        "ALTER TABLE pr_webhook_throttle_states "
        "ADD COLUMN decision_reason VARCHAR(120)",
    ),
)

INDEX_DDL = (
    (
        "ix_pr_webhook_throttle_states_latest_commit_sha",
        "CREATE INDEX ix_pr_webhook_throttle_states_latest_commit_sha "
        "ON pr_webhook_throttle_states (latest_commit_sha)",
    ),
    (
        "ix_pr_webhook_throttle_states_latest_event_at",
        "CREATE INDEX ix_pr_webhook_throttle_states_latest_event_at "
        "ON pr_webhook_throttle_states (latest_event_at)",
    ),
    (
        "ix_pr_webhook_throttle_states_first_pending_at",
        "CREATE INDEX ix_pr_webhook_throttle_states_first_pending_at "
        "ON pr_webhook_throttle_states (first_pending_at)",
    ),
    (
        "ix_pr_webhook_throttle_states_last_scanned_commit_sha",
        "CREATE INDEX ix_pr_webhook_throttle_states_last_scanned_commit_sha "
        "ON pr_webhook_throttle_states (last_scanned_commit_sha)",
    ),
    (
        "ix_pr_webhook_throttle_states_last_scan_created_at",
        "CREATE INDEX ix_pr_webhook_throttle_states_last_scan_created_at "
        "ON pr_webhook_throttle_states (last_scan_created_at)",
    ),
    (
        "ix_pr_webhook_throttle_states_decision_status",
        "CREATE INDEX ix_pr_webhook_throttle_states_decision_status "
        "ON pr_webhook_throttle_states (decision_status)",
    ),
    (
        "ix_pr_webhook_throttle_next",
        "CREATE INDEX ix_pr_webhook_throttle_next "
        "ON pr_webhook_throttle_states (decision_status, next_eligible_at)",
    ),
    (
        "ix_pr_webhook_throttle_project_status",
        "CREATE INDEX ix_pr_webhook_throttle_project_status "
        "ON pr_webhook_throttle_states (project_id, decision_status)",
    ),
)

LEGACY_JSON_ASSIGNMENTS = (
    (
        "changed_files",
        "pending_changed_files_json = COALESCE("
        "pending_changed_files_json, changed_files)",
    ),
    (
        "pr_identity",
        "pending_pr_identity_json = COALESCE("
        "pending_pr_identity_json, pr_identity)",
    ),
    (
        "git_fetch_refs",
        "pending_git_fetch_refs_json = COALESCE("
        "pending_git_fetch_refs_json, git_fetch_refs)",
    ),
    (
        "notify",
        "pending_notify_json = COALESCE(pending_notify_json, notify)",
    ),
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


def _columns(conn) -> set[str]:
    inspector = inspect(conn)
    if TABLE_NAME not in inspector.get_table_names():
        return set()
    return {
        column["name"]
        for column in inspector.get_columns(TABLE_NAME)
    }


def _indexes(conn) -> set[str]:
    return {
        index["name"]
        for index in inspect(conn).get_indexes(TABLE_NAME)
    }


def _json_value(value):
    if value is None or isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return None


def _write_lane_policy(conn, row_id: int, scan_request) -> None:
    scan_request_dict = _json_value(scan_request)
    if not isinstance(scan_request_dict, dict):
        return
    payload = json.dumps(
        {"scan_request_dict": scan_request_dict},
        ensure_ascii=False,
    )
    if conn.dialect.name == "postgresql":
        statement = text(
            "UPDATE pr_webhook_throttle_states "
            "SET pending_lane_policy_json = CAST(:payload AS JSON) "
            "WHERE id = :row_id AND pending_lane_policy_json IS NULL"
        )
    else:
        statement = text(
            "UPDATE pr_webhook_throttle_states "
            "SET pending_lane_policy_json = :payload "
            "WHERE id = :row_id AND pending_lane_policy_json IS NULL"
        )
    conn.execute(statement, {"payload": payload, "row_id": row_id})


def _first_task_id(*values) -> int | None:
    for value in values:
        parsed = _json_value(value)
        if not isinstance(parsed, list):
            continue
        for item in parsed:
            if isinstance(item, int) and not isinstance(item, bool):
                return item
    return None


def _copy_legacy_state(conn, legacy_columns: set[str]) -> None:
    assignments = []
    if "active_scan_task_ids" in legacy_columns:
        if "pending_task_ids" in legacy_columns:
            assignments.append(
                "active_scan_task_ids_json = COALESCE("
                "active_scan_task_ids_json, active_scan_task_ids, "
                "pending_task_ids)"
            )
        else:
            assignments.append(
                "active_scan_task_ids_json = COALESCE("
                "active_scan_task_ids_json, active_scan_task_ids)"
            )
    elif "pending_task_ids" in legacy_columns:
        assignments.append(
            "active_scan_task_ids_json = COALESCE("
            "active_scan_task_ids_json, pending_task_ids)"
        )
    for old_name, assignment in LEGACY_JSON_ASSIGNMENTS:
        if old_name in legacy_columns:
            assignments.append(assignment)
    if "decision" in legacy_columns:
        assignments.extend(
            (
                "decision_status = CASE "
                "WHEN decision = 'throttled' THEN 'pending' "
                "WHEN decision IS NULL OR decision = '' THEN decision_status "
                "ELSE decision END",
                "pending_update_count = CASE "
                "WHEN decision = 'throttled' AND scan_request IS NOT NULL "
                "THEN CASE WHEN pending_update_count > 0 "
                "THEN pending_update_count ELSE 1 END "
                "ELSE pending_update_count END"
                if "scan_request" in legacy_columns
                else "pending_update_count = pending_update_count",
            )
        )
    if "reason" in legacy_columns:
        assignments.append(
            "decision_reason = COALESCE(decision_reason, reason)"
        )
    assignments.extend(
        (
            "latest_event_at = COALESCE(latest_event_at, created_at, CURRENT_TIMESTAMP)",
            "first_pending_at = COALESCE(first_pending_at, latest_event_at, "
            "created_at, CURRENT_TIMESTAMP)",
            "updated_at = COALESCE(updated_at, latest_event_at, created_at, "
            "CURRENT_TIMESTAMP)",
        )
    )
    conn.execute(
        text(
            "UPDATE pr_webhook_throttle_states SET "
            + ", ".join(assignments)
        )
    )

    task_rows = []
    if {
        "active_scan_task_ids",
        "pending_task_ids",
    }.issubset(legacy_columns):
        task_rows = conn.execute(
            text(
                "SELECT id, active_scan_task_ids, pending_task_ids "
                "FROM pr_webhook_throttle_states"
            )
        ).mappings()
    elif "active_scan_task_ids" in legacy_columns:
        task_rows = conn.execute(
            text(
                "SELECT id, active_scan_task_ids "
                "FROM pr_webhook_throttle_states"
            )
        ).mappings()
    elif "pending_task_ids" in legacy_columns:
        task_rows = conn.execute(
            text(
                "SELECT id, pending_task_ids "
                "FROM pr_webhook_throttle_states"
            )
        ).mappings()
    for row in task_rows:
        first_task_id = _first_task_id(
            row.get("active_scan_task_ids"),
            row.get("pending_task_ids"),
        )
        if first_task_id is None:
            continue
        conn.execute(
                text(
                    "UPDATE pr_webhook_throttle_states "
                    "SET last_scan_task_id = COALESCE(last_scan_task_id, :task_id) "
                    "WHERE id = :row_id "
                    "AND EXISTS (SELECT 1 FROM scan_tasks WHERE id = :task_id)"
                ),
            {"task_id": first_task_id, "row_id": row["id"]},
        )

    if "scan_request" in legacy_columns:
        scan_request_rows = conn.execute(
            text(
                "SELECT id, scan_request "
                "FROM pr_webhook_throttle_states"
            )
        ).mappings()
        for row in scan_request_rows:
            _write_lane_policy(conn, row["id"], row["scan_request"])


def _enforce_postgresql_contract(conn) -> None:
    if conn.dialect.name != "postgresql":
        return
    for statement in (
        "ALTER TABLE pr_webhook_throttle_states "
        "ALTER COLUMN pending_update_count SET DEFAULT 0",
        "ALTER TABLE pr_webhook_throttle_states "
        "ALTER COLUMN decision_status SET DEFAULT 'idle'",
        "ALTER TABLE pr_webhook_throttle_states "
        "ALTER COLUMN updated_at SET DEFAULT CURRENT_TIMESTAMP",
        "ALTER TABLE pr_webhook_throttle_states "
        "ALTER COLUMN latest_event_at SET NOT NULL",
        "ALTER TABLE pr_webhook_throttle_states "
        "ALTER COLUMN first_pending_at SET NOT NULL",
        "ALTER TABLE pr_webhook_throttle_states "
        "ALTER COLUMN pending_update_count SET NOT NULL",
        "ALTER TABLE pr_webhook_throttle_states "
        "ALTER COLUMN decision_status SET NOT NULL",
        "ALTER TABLE pr_webhook_throttle_states "
        "ALTER COLUMN updated_at SET NOT NULL",
    ):
        conn.execute(text(statement))


def upgrade() -> None:
    with _migration_connection() as conn:
        original_columns = _columns(conn)
        if not original_columns:
            return
        for column_name, statement in COLUMN_DDL:
            if column_name not in _columns(conn):
                conn.execute(text(statement))
        _copy_legacy_state(conn, original_columns)
        _enforce_postgresql_contract(conn)
        index_names = _indexes(conn)
        for index_name, statement in INDEX_DDL:
            if index_name not in index_names:
                conn.execute(text(statement))
                index_names.add(index_name)


def downgrade() -> None:
    # Compatibility migration preserves the legacy columns and data. Dropping
    # canonical columns here would make a rollback through 106 destructive.
    pass
