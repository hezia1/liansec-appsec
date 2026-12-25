"""Add group_id to scan_tasks and vuln_tests for unified scan API."""

from alembic import op  # noqa: F401 — alembic compat

revision = "025"
down_revision = "024"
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
        # scan_tasks.group_id
        existing = {c["name"] for c in insp.get_columns("scan_tasks")}
        if "group_id" not in existing:
            conn.execute(text("ALTER TABLE scan_tasks ADD COLUMN group_id VARCHAR(36)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_scan_tasks_group_id ON scan_tasks(group_id)"))
            logger.info("Added scan_tasks.group_id column")

        # vuln_tests.group_id
        existing = {c["name"] for c in insp.get_columns("vuln_tests")}
        if "group_id" not in existing:
            conn.execute(text("ALTER TABLE vuln_tests ADD COLUMN group_id VARCHAR(36)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_vuln_tests_group_id ON vuln_tests(group_id)"))
            logger.info("Added vuln_tests.group_id column")
