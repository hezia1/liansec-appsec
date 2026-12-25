"""Add skill patch proposal tables.

Revision ID: 068_skill_patch_proposals
Revises: 067_chat_turn_events
Create Date: 2026-06-06
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None

logger = logging.getLogger(__name__)

revision = "068_skill_patch_proposals"
down_revision = "067_chat_turn_events"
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


def _table_names(conn) -> set[str]:
    return set(inspect(conn).get_table_names())


def _create_index(conn, index_name: str, table_name: str, columns: str) -> None:
    conn.execute(text(
        f"CREATE INDEX IF NOT EXISTS {index_name} ON {table_name} ({columns})"
    ))


def upgrade() -> None:
    with _migration_connection() as conn:
        tables = _table_names(conn)
        id_sql = (
            "INTEGER PRIMARY KEY AUTOINCREMENT"
            if conn.dialect.name == "sqlite"
            else "SERIAL PRIMARY KEY"
        )
        timestamp_default = (
            "TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"
            if conn.dialect.name == "sqlite"
            else "TIMESTAMP NOT NULL DEFAULT NOW()"
        )
        json_sql = "JSON"

        if "skill_patch_proposals" not in tables:
            conn.execute(text(f"""
                CREATE TABLE skill_patch_proposals (
                    id {id_sql},
                    skill_id INTEGER NOT NULL REFERENCES skill_mappings(id),
                    source_skill_used VARCHAR(200),
                    project_id INTEGER REFERENCES projects(id),
                    branch VARCHAR(255),
                    scan_task_id INTEGER REFERENCES scan_tasks(id),
                    finding_id INTEGER REFERENCES scan_findings(id),
                    project_vulnerability_id INTEGER REFERENCES project_vulnerabilities(id),
                    fingerprint VARCHAR(64),
                    status VARCHAR(32) NOT NULL DEFAULT 'draft',
                    fp_reason TEXT NOT NULL,
                    evidence_json {json_sql},
                    base_skill_version VARCHAR(100),
                    base_content_hash VARCHAR(80) NOT NULL,
                    proposal_json {json_sql},
                    diff_text TEXT NOT NULL,
                    risk_summary TEXT,
                    quality_gate_result {json_sql},
                    applied_content_hash VARCHAR(80),
                    applied_by_user_id INTEGER REFERENCES users(id),
                    created_by_user_id INTEGER NOT NULL REFERENCES users(id),
                    created_at {timestamp_default},
                    updated_at {timestamp_default},
                    applied_at TIMESTAMP
                )
            """))

        _create_index(conn, "ix_skill_patch_proposals_skill_id", "skill_patch_proposals", "skill_id")
        _create_index(conn, "ix_skill_patch_proposals_project_id", "skill_patch_proposals", "project_id")
        _create_index(conn, "ix_skill_patch_proposals_branch", "skill_patch_proposals", "branch")
        _create_index(conn, "ix_skill_patch_proposals_scan_task_id", "skill_patch_proposals", "scan_task_id")
        _create_index(conn, "ix_skill_patch_proposals_finding_id", "skill_patch_proposals", "finding_id")
        _create_index(
            conn,
            "ix_skill_patch_proposals_project_vulnerability_id",
            "skill_patch_proposals",
            "project_vulnerability_id",
        )
        _create_index(conn, "ix_skill_patch_proposals_fingerprint", "skill_patch_proposals", "fingerprint")
        _create_index(conn, "ix_skill_patch_proposals_status", "skill_patch_proposals", "status")
        _create_index(
            conn,
            "ix_skill_patch_proposals_project_branch_fp",
            "skill_patch_proposals",
            "project_id, branch, fingerprint",
        )
        _create_index(
            conn,
            "ix_skill_patch_proposals_skill_status",
            "skill_patch_proposals",
            "skill_id, status",
        )

        tables = _table_names(conn)
        if "skill_patch_application_logs" not in tables:
            conn.execute(text(f"""
                CREATE TABLE skill_patch_application_logs (
                    id {id_sql},
                    proposal_id INTEGER NOT NULL REFERENCES skill_patch_proposals(id),
                    skill_id INTEGER NOT NULL REFERENCES skill_mappings(id),
                    previous_content TEXT NOT NULL,
                    new_content TEXT NOT NULL,
                    diff_text TEXT NOT NULL,
                    actor_user_id INTEGER NOT NULL REFERENCES users(id),
                    result VARCHAR(32) NOT NULL,
                    error_message TEXT,
                    created_at {timestamp_default}
                )
            """))

        _create_index(
            conn,
            "ix_skill_patch_application_logs_proposal_id",
            "skill_patch_application_logs",
            "proposal_id",
        )
        _create_index(
            conn,
            "ix_skill_patch_application_logs_skill_id",
            "skill_patch_application_logs",
            "skill_id",
        )

    logger.info("Migration 068: added skill patch proposal tables")


def downgrade() -> None:
    with _migration_connection() as conn:
        conn.execute(text("DROP TABLE IF EXISTS skill_patch_application_logs"))
        conn.execute(text("DROP TABLE IF EXISTS skill_patch_proposals"))

    logger.info("Migration 068: removed skill patch proposal tables")
