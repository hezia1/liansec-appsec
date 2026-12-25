"""Add ``deploy_supplementary_files`` to ``projects``

PR-K — Sandbox Smart Deploy (supplementary file persistence).

Background
----------
When AI deploys a sandbox, it may create files that don't exist in the
git repo — e.g. .env, config/local/*, credentials.json.  These files
are needed at build time (COPY in Dockerfile) and at runtime (app
reads them for config).

Previously only the Dockerfile text was persisted, so cached builds
would fail because the supplementary files were missing.

``deploy_supplementary_files`` stores a JSON map of {relative_path: content}
so cached builds can restore the full build context.

Invariant #5 / #22: raw SQL + ``inspect()`` idempotent guard.

Revision ID: 046
"""

import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "046"
down_revision = "045"


def upgrade():
    insp = inspect(_get_engine())

    if not insp.has_table("projects"):
        logger.info("Migration 046: projects table missing, skip")
        return

    existing_cols = {c["name"] for c in insp.get_columns("projects")}

    with _get_engine().begin() as conn:
        if "deploy_supplementary_files" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE projects ADD COLUMN deploy_supplementary_files TEXT"
            ))
            logger.info("Migration 046: added projects.deploy_supplementary_files")


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        try:
            conn.execute(text(
                "ALTER TABLE projects DROP COLUMN deploy_supplementary_files"
            ))
        except Exception:
            pass
