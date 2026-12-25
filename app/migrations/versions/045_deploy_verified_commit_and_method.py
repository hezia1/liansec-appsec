"""Add ``deploy_verified_commit`` and ``deploy_method`` to ``projects``

(PR-K — Sandbox Smart Deploy).

Background
----------
PR-K introduces a deploy decision tree that classifies how a sandbox was
deployed (project_dockerfile / project_compose / ai_generated / cached).
To persist this classification across runs and enable commit-SHA-based
cache validation, two new columns are needed on ``projects``:

  - ``deploy_verified_commit`` TEXT — the commit SHA at the time of the
    last successful sandbox deploy.  Used by the cached-path to skip
    AI Dockerfile regeneration when the source has not changed.
  - ``deploy_method`` TEXT — one of: "project_dockerfile", "project_compose",
    "ai_generated", "cached".  Backfilled to "ai_generated" for existing
    rows that already have ``dockerfile_content``.

Invariant #5 / #22: raw SQL + ``inspect()`` idempotent guard, no ``alembic.op``.

Revision ID: 045
"""

import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "045"
down_revision = "044"


def upgrade():
    insp = inspect(_get_engine())

    if not insp.has_table("projects"):
        logger.info("Migration 045: projects table missing, skip")
        return

    existing_cols = {c["name"] for c in insp.get_columns("projects")}

    with _get_engine().begin() as conn:
        if "deploy_verified_commit" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE projects ADD COLUMN deploy_verified_commit TEXT"
            ))
            logger.info("Migration 045: added projects.deploy_verified_commit")

        if "deploy_method" not in existing_cols:
            conn.execute(text(
                "ALTER TABLE projects ADD COLUMN deploy_method TEXT"
            ))
            logger.info("Migration 045: added projects.deploy_method")

        # Backfill: existing projects with AI-generated Dockerfile content
        conn.execute(text(
            "UPDATE projects SET deploy_method = 'ai_generated' "
            "WHERE dockerfile_content IS NOT NULL AND deploy_method IS NULL"
        ))
        logger.info("Migration 045: backfilled deploy_method for existing projects")


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        for col in ("deploy_verified_commit", "deploy_method"):
            try:
                conn.execute(text(
                    f"ALTER TABLE projects DROP COLUMN {col}"
                ))
            except Exception:
                pass
