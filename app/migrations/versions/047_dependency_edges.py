"""Create ``dependency_edges`` table for SCA dependency graph.

PR-M — SCA Dependency Graph Enhancement.

Stores parent-child relationships between SBOM components, parsed from
Maven/Gradle dependency tree output.  Used by the graph API and the
frontend AntV G6 visualization.

Invariant #5 / #22: raw SQL + ``inspect()`` idempotent guard.

Revision ID: 047
"""

import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "047"
down_revision = "046"


def upgrade():
    insp = inspect(_get_engine())

    if "dependency_edges" not in insp.get_table_names():
        with _get_engine().begin() as conn:
            conn.execute(text("""
                CREATE TABLE dependency_edges (
                    id SERIAL PRIMARY KEY,
                    sbom_id INTEGER NOT NULL REFERENCES project_sboms(id) ON DELETE CASCADE,
                    parent_id INTEGER REFERENCES sbom_components(id) ON DELETE CASCADE,
                    child_id INTEGER NOT NULL REFERENCES sbom_components(id) ON DELETE CASCADE,
                    depth INTEGER DEFAULT 0,
                    rel_type VARCHAR(20) DEFAULT 'depends_on'
                )
            """))
            conn.execute(text(
                "CREATE INDEX idx_dep_edges_sbom_parent ON dependency_edges(sbom_id, parent_id)"
            ))
            conn.execute(text(
                "CREATE INDEX idx_dep_edges_sbom_child ON dependency_edges(sbom_id, child_id)"
            ))
            logger.info("Migration 047: created dependency_edges table with indexes")
    else:
        logger.info("Migration 047: dependency_edges already exists, skip")


def downgrade():
    """Dead code — migration runner never calls downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        try:
            conn.execute(text("DROP TABLE IF EXISTS dependency_edges"))
        except Exception:
            pass
