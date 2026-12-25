"""Add deploy_ref to vuln_tests and deploy persistence fields to projects.

- VulnTest.deploy_ref: branch/commit/PR ref for sandbox checkout
- Project.deploy_notes: AI deployment notes (lessons learned)
- Project.deploy_last_updated_at: when deploy config was last auto-updated
- Project.deploy_last_updated_by_test_id: which VulnTest auto-updated the config
"""

from alembic import op  # noqa: F401 — alembic compat

revision = "026"
down_revision = "025"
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
        # vuln_tests.deploy_ref
        existing = {c["name"] for c in insp.get_columns("vuln_tests")}
        if "deploy_ref" not in existing:
            conn.execute(text("ALTER TABLE vuln_tests ADD COLUMN deploy_ref VARCHAR(500)"))
            logger.info("Added vuln_tests.deploy_ref column")

        # projects: deploy persistence fields
        existing = {c["name"] for c in insp.get_columns("projects")}
        if "deploy_notes" not in existing:
            conn.execute(text("ALTER TABLE projects ADD COLUMN deploy_notes TEXT"))
            logger.info("Added projects.deploy_notes column")
        if "deploy_last_updated_at" not in existing:
            conn.execute(text("ALTER TABLE projects ADD COLUMN deploy_last_updated_at DATETIME"))
            logger.info("Added projects.deploy_last_updated_at column")
        if "deploy_last_updated_by_test_id" not in existing:
            conn.execute(text("ALTER TABLE projects ADD COLUMN deploy_last_updated_by_test_id INTEGER"))
            logger.info("Added projects.deploy_last_updated_by_test_id column")
