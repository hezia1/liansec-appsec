"""Add last_fetched_at cursor column to SRCPeriodicTask for incremental fetch.

Revision ID: 061_src_last_fetched_at
Revises: 060_src_periodic_task
Create Date: 2026-05-25
"""

import logging

from sqlalchemy import inspect, text

logger = logging.getLogger(__name__)

revision = "061_src_last_fetched_at"
down_revision = "060_src_periodic_task"
branch_labels = None
depends_on = None


def upgrade():
    from backend.core.database import engine

    insp = inspect(engine)

    if "src_periodic_tasks" in insp.get_table_names():
        cols = {c["name"] for c in insp.get_columns("src_periodic_tasks")}
        with engine.begin() as conn:
            if "last_fetched_at" not in cols:
                conn.execute(text(
                    "ALTER TABLE src_periodic_tasks ADD COLUMN last_fetched_at TIMESTAMP"
                ))
            if "total_reports_processed" not in cols:
                conn.execute(text(
                    "ALTER TABLE src_periodic_tasks ADD COLUMN total_reports_processed INTEGER DEFAULT 0"
                ))
            if "execution_number" not in {c["name"] for c in insp.get_columns("src_periodic_executions")}:
                conn.execute(text(
                    "ALTER TABLE src_periodic_executions ADD COLUMN execution_number INTEGER DEFAULT 0"
                ))

    logger.info("Migration 061: added last_fetched_at to src_periodic_tasks")


def downgrade():
    from backend.core.database import engine

    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE src_periodic_tasks DROP COLUMN IF EXISTS last_fetched_at"))

    logger.info("Migration 061: removed last_fetched_at from src_periodic_tasks")
