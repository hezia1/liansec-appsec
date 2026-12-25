"""Add the SAST PR webhook retest discovery anchor and effect outbox.

Revision ID: 111_sast_pr_webhook_retest_anchor
Revises: 110_pr_webhook_throttle_state_compat
Create Date: 2026-08-11
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone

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

revision = "111_sast_pr_webhook_retest_anchor"
down_revision = "110_pr_webhook_throttle_state_compat"
branch_labels = None
depends_on = None

THROTTLE_TABLE = "pr_webhook_throttle_states"
SCAN_TASK_TABLE = "scan_tasks"
EFFECT_TABLE = "scan_effect_deliveries"

THROTTLE_COLUMN_DDL = (
    (
        "last_sast_discovery_task_id",
        "ALTER TABLE pr_webhook_throttle_states ADD COLUMN "
        "last_sast_discovery_task_id INTEGER "
        "REFERENCES scan_tasks(id) ON DELETE SET NULL",
    ),
    (
        "last_sast_discovery_completed_at",
        "ALTER TABLE pr_webhook_throttle_states ADD COLUMN "
        "last_sast_discovery_completed_at TIMESTAMP",
    ),
    (
        "last_sast_discovery_vulnerability_ids_json",
        "ALTER TABLE pr_webhook_throttle_states ADD COLUMN "
        "last_sast_discovery_vulnerability_ids_json JSON",
    ),
)

SCAN_TASK_COLUMN_DDL = (
    (
        "sast_reconcile_succeeded",
        "ALTER TABLE scan_tasks ADD COLUMN sast_reconcile_succeeded BOOLEAN",
    ),
    (
        "execution_lease_expires_at",
        "ALTER TABLE scan_tasks ADD COLUMN execution_lease_expires_at TIMESTAMP",
    ),
    (
        "execution_attempt",
        "ALTER TABLE scan_tasks ADD COLUMN "
        "execution_attempt INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "execution_claim_token",
        "ALTER TABLE scan_tasks ADD COLUMN execution_claim_token VARCHAR(36)",
    ),
)

EFFECT_COLUMN_DDL = (
    ("id", "ALTER TABLE scan_effect_deliveries ADD COLUMN id INTEGER"),
    (
        "scan_task_id",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN scan_task_id INTEGER "
        "REFERENCES scan_tasks(id) ON DELETE CASCADE",
    ),
    (
        "effect_type",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN effect_type VARCHAR(64)",
    ),
    (
        "idempotency_key",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN "
        "idempotency_key VARCHAR(128)",
    ),
    (
        "payload_json",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN payload_json JSON",
    ),
    (
        "target_json",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN target_json JSON",
    ),
    (
        "payload_hash",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN payload_hash VARCHAR(64)",
    ),
    (
        "status",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN "
        "status VARCHAR(20) DEFAULT 'pending'",
    ),
    (
        "attempt_count",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN "
        "attempt_count INTEGER DEFAULT 0",
    ),
    (
        "external_ref",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN external_ref VARCHAR(500)",
    ),
    (
        "last_error",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN last_error VARCHAR(2000)",
    ),
    (
        "created_at",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN "
        "created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP",
    ),
    (
        "updated_at",
        "ALTER TABLE scan_effect_deliveries ADD COLUMN "
        "updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP",
    ),
)

INDEX_DDL = (
    (
        THROTTLE_TABLE,
        "last_sast_discovery_task_id",
        "ix_pr_webhook_sast_discovery_task",
        "CREATE INDEX ix_pr_webhook_sast_discovery_task "
        "ON pr_webhook_throttle_states (last_sast_discovery_task_id)",
    ),
    (
        THROTTLE_TABLE,
        "last_sast_discovery_completed_at",
        "ix_pr_webhook_sast_discovery_completed",
        "CREATE INDEX ix_pr_webhook_sast_discovery_completed "
        "ON pr_webhook_throttle_states (last_sast_discovery_completed_at)",
    ),
    (
        SCAN_TASK_TABLE,
        "execution_lease_expires_at",
        "ix_scan_tasks_execution_lease_expires_at",
        "CREATE INDEX ix_scan_tasks_execution_lease_expires_at "
        "ON scan_tasks (execution_lease_expires_at)",
    ),
    (
        SCAN_TASK_TABLE,
        "execution_claim_token",
        "ix_scan_tasks_execution_claim_token",
        "CREATE INDEX ix_scan_tasks_execution_claim_token "
        "ON scan_tasks (execution_claim_token)",
    ),
    (
        EFFECT_TABLE,
        "scan_task_id",
        "ix_scan_effect_deliveries_scan_task_id",
        "CREATE INDEX ix_scan_effect_deliveries_scan_task_id "
        "ON scan_effect_deliveries (scan_task_id)",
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

    with engine.begin() as connection:
        yield connection


def _columns(connection, table_name: str) -> set[str]:
    inspector = inspect(connection)
    if not inspector.has_table(table_name):
        return set()
    return {
        column["name"] for column in inspector.get_columns(table_name)
    }


def _add_missing_columns(connection, table_name, column_ddl) -> None:
    if not inspect(connection).has_table(table_name):
        return
    existing = _columns(connection, table_name)
    for column_name, statement in column_ddl:
        if column_name in existing:
            continue
        connection.execute(text(statement))
        existing.add(column_name)


def _create_effect_table(connection) -> None:
    if connection.dialect.name == "postgresql":
        statement = text(
            """
            CREATE TABLE scan_effect_deliveries (
                id SERIAL PRIMARY KEY,
                scan_task_id INTEGER NOT NULL
                    REFERENCES scan_tasks(id) ON DELETE CASCADE,
                effect_type VARCHAR(64) NOT NULL,
                idempotency_key VARCHAR(128) NOT NULL,
                payload_json JSON NOT NULL,
                target_json JSON NOT NULL,
                payload_hash VARCHAR(64) NOT NULL,
                status VARCHAR(20) NOT NULL DEFAULT 'pending',
                attempt_count INTEGER NOT NULL DEFAULT 0,
                external_ref VARCHAR(500),
                last_error VARCHAR(2000),
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                CONSTRAINT uq_scan_effect_delivery_task_type
                    UNIQUE (scan_task_id, effect_type)
            )
            """
        )
    else:
        statement = text(
            """
            CREATE TABLE scan_effect_deliveries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_task_id INTEGER NOT NULL
                    REFERENCES scan_tasks(id) ON DELETE CASCADE,
                effect_type VARCHAR(64) NOT NULL,
                idempotency_key VARCHAR(128) NOT NULL,
                payload_json JSON NOT NULL,
                target_json JSON NOT NULL,
                payload_hash VARCHAR(64) NOT NULL,
                status VARCHAR(20) NOT NULL DEFAULT 'pending',
                attempt_count INTEGER NOT NULL DEFAULT 0,
                external_ref VARCHAR(500),
                last_error VARCHAR(2000),
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                CONSTRAINT uq_scan_effect_delivery_task_type
                    UNIQUE (scan_task_id, effect_type)
            )
            """
        )
    connection.execute(statement)


def _create_indexes(connection) -> None:
    inspector = inspect(connection)
    for table_name, column_name, index_name, statement in INDEX_DDL:
        if not inspector.has_table(table_name):
            continue
        if column_name not in _columns(connection, table_name):
            continue
        indexes = {
            index["name"] for index in inspect(connection).get_indexes(table_name)
        }
        if index_name not in indexes:
            connection.execute(text(statement))

    if not inspect(connection).has_table(EFFECT_TABLE):
        return
    effect_columns = _columns(connection, EFFECT_TABLE)
    if {"scan_task_id", "effect_type"}.issubset(effect_columns):
        if not _has_unique_columns(
            inspect(connection),
            EFFECT_TABLE,
            ("scan_task_id", "effect_type"),
        ):
            connection.execute(
                text(
                    "CREATE UNIQUE INDEX uq_scan_effect_delivery_task_type "
                    "ON scan_effect_deliveries (scan_task_id, effect_type)"
                )
            )
    if "idempotency_key" in effect_columns:
        if not _has_unique_columns(
            inspect(connection),
            EFFECT_TABLE,
            ("idempotency_key",),
        ):
            connection.execute(
                text(
                    "CREATE UNIQUE INDEX "
                    "ux_scan_effect_deliveries_idempotency_key "
                    "ON scan_effect_deliveries (idempotency_key)"
                )
            )


def _has_unique_columns(inspector, table_name, expected_columns) -> bool:
    expected = tuple(expected_columns)
    for constraint in inspector.get_unique_constraints(table_name):
        if tuple(constraint.get("column_names") or ()) == expected:
            return True
    for index in inspector.get_indexes(table_name):
        if (
            index.get("unique")
            and tuple(index.get("column_names") or ()) == expected
        ):
            return True
    return False


def _activation_timestamp() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def upgrade() -> None:
    with _migration_connection() as connection:
        _add_missing_columns(
            connection,
            THROTTLE_TABLE,
            THROTTLE_COLUMN_DDL,
        )
        _add_missing_columns(
            connection,
            SCAN_TASK_TABLE,
            SCAN_TASK_COLUMN_DDL,
        )
        if not inspect(connection).has_table(EFFECT_TABLE):
            _create_effect_table(connection)
        else:
            _add_missing_columns(
                connection,
                EFFECT_TABLE,
                EFFECT_COLUMN_DDL,
            )
        _create_indexes(connection)
        if inspect(connection).has_table("system_settings"):
            activated_at = _activation_timestamp().isoformat()
            setting_params = {
                "key": "sast_pr_webhook_retest_evidence_activated_at",
                "description": (
                    "Migration-owned activation watermark for "
                    "authoritative SAST evidence"
                ),
                "category": "scan",
                "activated_at": activated_at,
            }
            connection.execute(
                text(
                    "UPDATE system_settings SET value = :activated_at "
                    "WHERE key = :key AND TRIM(value) = ''"
                ),
                setting_params,
            )
            connection.execute(
                text(
                    "INSERT INTO system_settings "
                    "(key, value, description, category) "
                    "SELECT :key, :activated_at, :description, :category "
                    "WHERE NOT EXISTS (SELECT 1 FROM system_settings "
                    "WHERE key = :key)"
                ),
                setting_params,
            )


def downgrade() -> None:
    # The discovery anchor and delivery ledger are durable audit state.
    # Keep downgrade non-destructive, matching revision 110's policy.
    pass
