"""add source_url to sbom_components

Revision ID: 050a
Revises: 049
Create Date: 2026-04-26
"""

import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = '050a'
down_revision = '049'
branch_labels = None
depends_on = None


def upgrade():
    insp = inspect(_get_engine())
    columns = {c['name'] for c in insp.get_columns('sbom_components')}
    if 'source_url' not in columns:
        with _get_engine().begin() as conn:
            conn.execute(text('ALTER TABLE sbom_components ADD COLUMN source_url TEXT'))
        logger.info("Migration 050: added source_url column to sbom_components")
    else:
        logger.info("Migration 050: source_url already exists, skip")


def downgrade():
    with _get_engine().begin() as conn:
        conn.execute(text('ALTER TABLE sbom_components DROP COLUMN IF EXISTS source_url'))
    logger.info("Migration 050: dropped source_url from sbom_components")
