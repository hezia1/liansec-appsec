"""Add SCA policy mode.

Revision ID: 105_scan_policy_sca_mode
Revises: 104_security_result_bot_fanout
Create Date: 2026-07-17
"""

from contextlib import contextmanager

import sqlalchemy as sa
from sqlalchemy import text

try:
    from alembic import op
except Exception:  # pragma: no cover - direct startup runner fallback
    op = None

try:
    from backend.core.database import engine as _database_engine
except Exception:  # pragma: no cover - direct migration import fallback
    _database_engine = None

engine = _database_engine

revision = "105_scan_policy_sca_mode"
down_revision = "094_container_iac_multi_skill"
branch_labels = None
depends_on = None

TABLE_NAME = "scan_policies"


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
    inspector = sa.inspect(conn)
    if TABLE_NAME not in inspector.get_table_names():
        return set()
    return {column["name"] for column in inspector.get_columns(TABLE_NAME)}


def upgrade():
    with _migration_connection() as conn:
        columns = _columns(conn)
        if not columns or "enable_sca_mode" in columns:
            return
        conn.execute(text("ALTER TABLE scan_policies ADD COLUMN enable_sca_mode VARCHAR(20)"))


def downgrade():
    with _migration_connection() as conn:
        columns = _columns(conn)
        if "enable_sca_mode" not in columns:
            return
        conn.execute(text("ALTER TABLE scan_policies DROP COLUMN enable_sca_mode"))
