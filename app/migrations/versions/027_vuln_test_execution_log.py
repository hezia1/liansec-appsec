"""Add execution_log column to vuln_tests for persistent streaming log storage.

Persists Redis streaming events to DB so they survive Redis TTL expiry (24h).
"""

from alembic import op  # noqa: F401 — alembic compat

revision = "027"
down_revision = "026"
branch_labels = None
depends_on = None


import logging
from sqlalchemy import inspect, text
def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)


def upgrade():
    insp = inspect(_get_engine())

    with _get_engine().begin() as conn:
        existing = {c["name"] for c in insp.get_columns("vuln_tests")}
        if "execution_log" not in existing:
            conn.execute(text("ALTER TABLE vuln_tests ADD COLUMN execution_log TEXT"))
            logger.info("Added vuln_tests.execution_log column")
