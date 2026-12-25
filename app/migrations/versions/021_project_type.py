"""Add project_type and vendor_name columns to projects table.

Supports vendor/third-party projects that only need SCA scanning (no source code).
"""

from alembic import op  # noqa: F401 — alembic compat

revision = "021"
down_revision = "020"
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
        existing_cols = {c["name"] for c in insp.get_columns("projects")}

        if "project_type" not in existing_cols:
            conn.execute(text("ALTER TABLE projects ADD COLUMN project_type VARCHAR(20) DEFAULT 'source'"))
            logger.info("Added projects.project_type column")

        if "vendor_name" not in existing_cols:
            conn.execute(text("ALTER TABLE projects ADD COLUMN vendor_name VARCHAR(200)"))
            logger.info("Added projects.vendor_name column")
