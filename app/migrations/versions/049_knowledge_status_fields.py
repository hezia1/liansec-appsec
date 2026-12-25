"""Add knowledge extraction status fields to projects table.

PR-N — Async wiki + business knowledge extraction after graph build.

Revision ID: 049
"""

import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "049"
down_revision = "048"


def upgrade():
    insp = inspect(_get_engine())
    columns = {c["name"] for c in insp.get_columns("projects")}

    add_columns = []
    if "knowledge_status" not in columns:
        add_columns.append(
            "ALTER TABLE projects ADD COLUMN knowledge_status VARCHAR(20) DEFAULT 'pending'"
        )
    if "knowledge_error" not in columns:
        add_columns.append(
            "ALTER TABLE projects ADD COLUMN knowledge_error TEXT"
        )

    if add_columns:
        with _get_engine().begin() as conn:
            for sql in add_columns:
                conn.execute(text(sql))
        logger.info(f"Migration 049: added {len(add_columns)} knowledge columns to projects")
    else:
        logger.info("Migration 049: knowledge columns already exist, skip")


def downgrade():
    with _get_engine().begin() as conn:
        for col in ["knowledge_error", "knowledge_status"]:
            conn.execute(text(f"ALTER TABLE projects DROP COLUMN IF EXISTS {col}"))
    logger.info("Migration 049: dropped knowledge columns from projects")
