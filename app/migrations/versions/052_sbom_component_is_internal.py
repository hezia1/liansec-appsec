"""add is_internal to sbom_components

Revision ID: 052a
Revises: 051
Create Date: 2026-04-28
"""

import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = '052a'
down_revision = '051'
branch_labels = None
depends_on = None


def upgrade():
    insp = inspect(_get_engine())
    if not insp.has_table('sbom_components'):
        return
    columns = {c['name'] for c in insp.get_columns('sbom_components')}
    if 'is_internal' not in columns:
        with _get_engine().begin() as conn:
            conn.execute(text('ALTER TABLE sbom_components ADD COLUMN is_internal BOOLEAN'))
        logger.info("Migration 052: added is_internal column to sbom_components")
    else:
        logger.info("Migration 052: is_internal already exists, skip")


def downgrade():
    with _get_engine().begin() as conn:
        conn.execute(text('ALTER TABLE sbom_components DROP COLUMN IF EXISTS is_internal'))
    logger.info("Migration 052: dropped is_internal from sbom_components")
