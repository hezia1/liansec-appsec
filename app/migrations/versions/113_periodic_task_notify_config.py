"""Add event-driven notify_config JSON to src_periodic_tasks.

Revision ID: 113_periodic_task_notify_config
Revises: 112_bounty_evaluation_factor_audit
Create Date: 2026-09-01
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

revision = "113_periodic_task_notify_config"
down_revision = "112_bounty_evaluation_factor_audit"
branch_labels = None
depends_on = None

TABLE = "src_periodic_tasks"
COLUMN = "notify_config"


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


def upgrade() -> None:
    with _migration_connection() as connection:
        inspector = inspect(connection)
        if not inspector.has_table(TABLE):
            return
        existing = {
            column["name"]
            for column in inspector.get_columns(TABLE)
        }
        if COLUMN in existing:
            return
        connection.execute(
            text(
                f"ALTER TABLE {TABLE} ADD COLUMN {COLUMN} JSON NULL"
            )
        )


def downgrade() -> None:
    with _migration_connection() as connection:
        inspector = inspect(connection)
        if not inspector.has_table(TABLE):
            return
        existing = {
            column["name"]
            for column in inspector.get_columns(TABLE)
        }
        if COLUMN not in existing:
            return
        connection.execute(
            text(f"ALTER TABLE {TABLE} DROP COLUMN {COLUMN}")
        )
