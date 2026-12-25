"""Add licenses table.

Revision: 018
Revises: 017
"""

from contextlib import contextmanager

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None
from sqlalchemy import inspect, text


revision = "018"
down_revision = "017"
branch_labels = None
depends_on = None


@contextmanager
def _migration_connection():
    if op is not None:
        try:
            yield op.get_bind()
            return
        except Exception:
            pass

    from backend.core.database import engine

    with engine.begin() as conn:
        yield conn


def upgrade():
    with _migration_connection() as conn:
        insp = inspect(conn)
        if "licenses" not in insp.get_table_names():
            conn.execute(text("""
                CREATE TABLE licenses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    license_key TEXT NOT NULL,
                    licensed_to VARCHAR(200) NOT NULL,
                    max_projects INTEGER NOT NULL,
                    max_users INTEGER NOT NULL,
                    features TEXT,
                    expires_at DATETIME NOT NULL,
                    issued_at DATETIME NOT NULL,
                    activated_at DATETIME,
                    is_active BOOLEAN DEFAULT 1
                )
            """))


def downgrade():
    with _migration_connection() as conn:
        conn.execute(text("DROP TABLE IF EXISTS licenses"))
