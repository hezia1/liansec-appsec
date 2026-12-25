"""Add filters to generic report share links.

Revision ID: 071_report_share_filters
Revises: 070_agent_scan_skill_feedback_source
Create Date: 2026-06-10
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None

logger = logging.getLogger(__name__)

revision = "071_report_share_filters"
down_revision = "070_agent_scan_skill_feedback_source"
branch_labels = None
depends_on = None


@contextmanager
def _migration_connection():
    if op is not None:
        try:
            bind = op.get_bind()
        except Exception:
            bind = None
        if bind is not None:
            yield bind
            return

    from backend.core.database import engine

    with engine.begin() as conn:
        yield conn


def _column_names(conn, table_name: str) -> set[str]:
    return {column["name"] for column in inspect(conn).get_columns(table_name)}


def upgrade() -> None:
    with _migration_connection() as conn:
        tables = set(inspect(conn).get_table_names())
        if "report_shares" not in tables:
            logger.info(
                "Migration 071: report_shares missing, skip filters_json"
            )
            return
        if "filters_json" not in _column_names(conn, "report_shares"):
            conn.execute(text(
                "ALTER TABLE report_shares ADD COLUMN filters_json TEXT NULL"
            ))
        logger.info("Migration 071: ensured report_shares.filters_json")


def downgrade() -> None:
    logger.info(
        "Migration 071 downgrade is no-op; report_shares.filters_json is retained"
    )
