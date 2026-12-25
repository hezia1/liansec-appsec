"""Add asset-tier factor audit columns to bounty_evaluations.

Revision ID: 112_bounty_evaluation_factor_audit
Revises: 111_sast_pr_webhook_retest_anchor
Create Date: 2026-08-25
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

revision = "112_bounty_evaluation_factor_audit"
down_revision = "111_sast_pr_webhook_retest_anchor"
branch_labels = None
depends_on = None

TABLE = "bounty_evaluations"

COLUMN_DDL = (
    (
        "asset_tier",
        "ALTER TABLE bounty_evaluations ADD COLUMN asset_tier VARCHAR(50)",
    ),
    (
        "band_factor",
        "ALTER TABLE bounty_evaluations ADD COLUMN band_factor NUMERIC(6,4)",
    ),
    (
        "tier_factor",
        "ALTER TABLE bounty_evaluations ADD COLUMN tier_factor NUMERIC(6,4)",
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


def upgrade() -> None:
    with _migration_connection() as connection:
        inspector = inspect(connection)
        if not inspector.has_table(TABLE):
            return
        existing = {
            column["name"] for column in inspector.get_columns(TABLE)
        }
        for column_name, statement in COLUMN_DDL:
            if column_name in existing:
                continue
            connection.execute(text(statement))


def downgrade() -> None:
    # Nullable audit columns; keep downgrade non-destructive per repo policy.
    pass