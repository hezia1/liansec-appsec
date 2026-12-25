"""Tune PR webhook throttle default windows.

Revision ID: 107_pr_webhook_throttle_default_windows
Revises: 106_pr_webhook_throttle_state
Create Date: 2026-07-21
"""

from __future__ import annotations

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

revision = "107_pr_webhook_throttle_default_windows"
down_revision = "106_pr_webhook_throttle_state"
branch_labels = None
depends_on = None


SETTINGS = (
    (
        "pr_webhook_quiet_window_minutes",
        "30",
        "120",
        "Idle time after latest PR update before a deferred scan may start.",
    ),
    (
        "pr_webhook_cooldown_minutes",
        "120",
        "240",
        "Minimum time between scan creations for the same PR.",
    ),
    (
        "pr_webhook_max_delay_minutes",
        "360",
        "720",
        "Maximum time a pending PR update can wait before a latest-head scan.",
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


def _table_names(conn) -> set[str]:
    return set(inspect(conn).get_table_names())


def _setting_exists(conn, key: str) -> bool:
    return bool(
        conn.execute(
            text("SELECT 1 FROM system_settings WHERE key = :key"),
            {"key": key},
        ).first()
    )


def upgrade() -> None:
    with _migration_connection() as conn:
        if "system_settings" not in _table_names(conn):
            return
        for key, old_value, new_value, description in SETTINGS:
            if _setting_exists(conn, key):
                conn.execute(
                    text(
                        "UPDATE system_settings "
                        "SET value = :new_value, description = :description "
                        "WHERE key = :key AND value = :old_value"
                    ),
                    {
                        "key": key,
                        "old_value": old_value,
                        "new_value": new_value,
                        "description": description,
                    },
                )
                continue

            conn.execute(
                text(
                    "INSERT INTO system_settings "
                    "(key, value, description, category) "
                    "VALUES (:key, :value, :description, 'scan')"
                ),
                {
                    "key": key,
                    "value": new_value,
                    "description": description,
                },
            )


def downgrade() -> None:
    with _migration_connection() as conn:
        if "system_settings" not in _table_names(conn):
            return
        for key, old_value, new_value, _description in SETTINGS:
            conn.execute(
                text(
                    "UPDATE system_settings "
                    "SET value = :old_value "
                    "WHERE key = :key AND value = :new_value"
                ),
                {
                    "key": key,
                    "old_value": old_value,
                    "new_value": new_value,
                },
            )
