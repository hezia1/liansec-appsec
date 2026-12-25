"""Add project context fields to vuln_tests table.

Phase 1: SAST findings auto-injection + sandbox support fields.
"""

from alembic import op  # noqa: F401 — alembic compat

revision = "022"
down_revision = "021"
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
        existing_cols = {c["name"] for c in insp.get_columns("vuln_tests")}

        if "sast_findings_injected" not in existing_cols:
            conn.execute(text("ALTER TABLE vuln_tests ADD COLUMN sast_findings_injected INTEGER DEFAULT 0"))
            logger.info("Added vuln_tests.sast_findings_injected column")

        if "auto_deploy" not in existing_cols:
            conn.execute(text("ALTER TABLE vuln_tests ADD COLUMN auto_deploy BOOLEAN DEFAULT 0"))
            logger.info("Added vuln_tests.auto_deploy column")

        if "sandbox_container_id" not in existing_cols:
            conn.execute(text("ALTER TABLE vuln_tests ADD COLUMN sandbox_container_id VARCHAR(255)"))
            logger.info("Added vuln_tests.sandbox_container_id column")
