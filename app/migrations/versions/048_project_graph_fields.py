"""Add graph fields to projects table for code graph support.

PR-N — SAST Code Graph Integration.

Revision ID: 048
"""

import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "048"
down_revision = "047"


def upgrade():
    insp = inspect(_get_engine())
    columns = {c["name"] for c in insp.get_columns("projects")}

    add_columns = []
    if "has_graph" not in columns:
        add_columns.append("ALTER TABLE projects ADD COLUMN has_graph BOOLEAN DEFAULT FALSE")
    if "graph_node_count" not in columns:
        add_columns.append("ALTER TABLE projects ADD COLUMN graph_node_count INTEGER DEFAULT 0")
    if "graph_edge_count" not in columns:
        add_columns.append("ALTER TABLE projects ADD COLUMN graph_edge_count INTEGER DEFAULT 0")
    if "graph_last_updated" not in columns:
        add_columns.append("ALTER TABLE projects ADD COLUMN graph_last_updated TIMESTAMP")
    if "graph_branch" not in columns:
        add_columns.append("ALTER TABLE projects ADD COLUMN graph_branch VARCHAR(255)")
    if "graph_commit_sha" not in columns:
        add_columns.append("ALTER TABLE projects ADD COLUMN graph_commit_sha VARCHAR(40)")

    if add_columns:
        with _get_engine().begin() as conn:
            for sql in add_columns:
                conn.execute(text(sql))
        logger.info(f"Migration 048: added {len(add_columns)} graph columns to projects")
    else:
        logger.info("Migration 048: graph columns already exist, skip")


def downgrade():
    with _get_engine().begin() as conn:
        for col in [
            "graph_commit_sha", "graph_branch", "graph_last_updated",
            "graph_edge_count", "graph_node_count", "has_graph",
        ]:
            conn.execute(text(f"ALTER TABLE projects DROP COLUMN IF EXISTS {col}"))
    logger.info("Migration 048: dropped graph columns from projects")
