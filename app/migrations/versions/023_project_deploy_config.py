"""Add deploy configuration fields to projects table.

Phase 2: Sandbox auto-deploy support.
"""

from alembic import op  # noqa: F401 — alembic compat

revision = "023"
down_revision = "022"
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

        new_cols = {
            "dockerfile_path": "VARCHAR(500)",
            "dockerfile_content": "TEXT",
            "build_context": "VARCHAR(500) DEFAULT '.'",
            "expose_port": "INTEGER",
            "deploy_env_vars": "TEXT",
            "health_check_path": "VARCHAR(200) DEFAULT '/'",
            "deploy_docs_path": "VARCHAR(500)",
        }

        for col_name, col_type in new_cols.items():
            if col_name not in existing_cols:
                conn.execute(text(f"ALTER TABLE projects ADD COLUMN {col_name} {col_type}"))
                logger.info(f"Added projects.{col_name} column")
