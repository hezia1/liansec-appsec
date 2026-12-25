"""Add periodic_task_id to SRCReport for per-task fetch dedup.

Revision ID: 062_src_periodic_task_id
Revises: 061_src_last_fetched_at
Create Date: 2026-05-26
"""

import logging

from sqlalchemy import inspect, text

logger = logging.getLogger(__name__)

revision = "062_src_periodic_task_id"
down_revision = "061_src_last_fetched_at"
branch_labels = None
depends_on = None


def upgrade():
    from backend.core.database import engine

    insp = inspect(engine)

    if "src_reports" in insp.get_table_names():
        cols = {c["name"] for c in insp.get_columns("src_reports")}
        with engine.begin() as conn:
            if "periodic_task_id" not in cols:
                conn.execute(text(
                    "ALTER TABLE src_reports ADD COLUMN periodic_task_id INTEGER "
                    "REFERENCES src_periodic_tasks(id)"
                ))

    logger.info("Migration 062: added periodic_task_id to src_reports")


def downgrade():
    from backend.core.database import engine

    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE src_reports DROP COLUMN IF EXISTS periodic_task_id"))

    logger.info("Migration 062: removed periodic_task_id from src_reports")
