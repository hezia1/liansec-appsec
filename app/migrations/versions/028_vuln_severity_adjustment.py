"""Add severity adjustment columns to project_vulnerabilities.

Allows admins to downgrade severity (e.g. CRITICAL→MEDIUM) with reason,
separate from suppression/whitelisting.
"""

from alembic import op  # noqa: F401 — alembic compat

revision = "028"
down_revision = "027"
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
        existing = {c["name"] for c in insp.get_columns("project_vulnerabilities")}

        for col, ddl in [
            ("adjusted_severity", "ALTER TABLE project_vulnerabilities ADD COLUMN adjusted_severity VARCHAR(20)"),
            ("adjust_reason", "ALTER TABLE project_vulnerabilities ADD COLUMN adjust_reason TEXT"),
            ("adjusted_by", "ALTER TABLE project_vulnerabilities ADD COLUMN adjusted_by INTEGER REFERENCES users(id)"),
            ("adjusted_at", "ALTER TABLE project_vulnerabilities ADD COLUMN adjusted_at DATETIME"),
        ]:
            if col not in existing:
                conn.execute(text(ddl))
                logger.info(f"Added project_vulnerabilities.{col} column")
