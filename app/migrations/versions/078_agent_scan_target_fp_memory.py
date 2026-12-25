"""Add target-scoped Agent Scan false-positive memory.

Revision ID: 078_agent_scan_target_fp_memory
Revises: 077_src_report_feature_integration
Create Date: 2026-08-03
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None


revision = "078_agent_scan_target_fp_memory"
down_revision = "077_src_report_feature_integration"
branch_labels = None
depends_on = None

logger = logging.getLogger(__name__)
engine = None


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

    bind = engine
    if bind is None:
        from backend.core.database import engine as database_engine

        bind = database_engine

    with bind.begin() as conn:
        yield conn


def _has_table(conn, table_name: str) -> bool:
    return inspect(conn).has_table(table_name)


def _columns(conn, table_name: str) -> set[str]:
    if not _has_table(conn, table_name):
        return set()
    return {column["name"] for column in inspect(conn).get_columns(table_name)}


def _add_column(
    conn,
    table_name: str,
    column_name: str,
    column_sql: str,
) -> None:
    allowed_tables = {"agent_scan_findings", "skill_patch_proposals"}
    if table_name not in allowed_tables:
        raise ValueError("Unsupported migration table")
    if not _has_table(conn, table_name):
        return
    if column_name not in _columns(conn, table_name):
        conn.execute(text(
            "ALTER TABLE "
            + table_name
            + " ADD COLUMN "
            + column_name
            + " "
            + column_sql
        ))


def _create_index(
    conn,
    table_name: str,
    index_name: str,
    columns: str,
) -> None:
    if not _has_table(conn, table_name):
        return
    existing = {item["name"] for item in inspect(conn).get_indexes(table_name)}
    if index_name not in existing:
        conn.execute(text(
            "CREATE INDEX "
            + index_name
            + " ON "
            + table_name
            + " ("
            + columns
            + ")"
        ))


def _create_agent_scan_fp_memories(conn) -> None:
    if not _has_table(conn, "agent_scan_fp_memories"):
        id_sql = (
            "INTEGER PRIMARY KEY AUTOINCREMENT"
            if conn.dialect.name == "sqlite"
            else "SERIAL PRIMARY KEY"
        )
        now_sql = (
            "CURRENT_TIMESTAMP"
            if conn.dialect.name == "sqlite"
            else "NOW()"
        )
        conn.execute(text(
            "CREATE TABLE agent_scan_fp_memories ("
            "id " + id_sql + ", "
            "target_id INTEGER NOT NULL REFERENCES agent_scan_targets(id) "
            "ON DELETE CASCADE, "
            "target_type VARCHAR(20) NOT NULL, "
            "skill_id INTEGER REFERENCES skill_mappings(id) ON DELETE SET NULL, "
            "skill_key VARCHAR(200) NOT NULL, "
            "source VARCHAR(20) NOT NULL, "
            "rule_id VARCHAR(100), "
            "category VARCHAR(100) NOT NULL, "
            "normalized_file_path VARCHAR(1000) NOT NULL, "
            "finding_fingerprint VARCHAR(64), "
            "matched_text_hash VARCHAR(64), "
            "signature_hash VARCHAR(64) NOT NULL, "
            "signature_version INTEGER NOT NULL DEFAULT 1, "
            "title VARCHAR(500) NOT NULL, "
            "reason TEXT NOT NULL, "
            "applies_when JSON, "
            "still_report_when JSON, "
            "source_task_id INTEGER REFERENCES agent_scan_tasks(id) "
            "ON DELETE SET NULL, "
            "source_run_id INTEGER REFERENCES agent_scan_task_runs(id) "
            "ON DELETE SET NULL, "
            "source_finding_id INTEGER REFERENCES agent_scan_findings(id) "
            "ON DELETE SET NULL, "
            "created_by INTEGER REFERENCES users(id) ON DELETE SET NULL, "
            "status VARCHAR(20) NOT NULL DEFAULT 'active', "
            "deactivated_by INTEGER REFERENCES users(id) ON DELETE SET NULL, "
            "deactivated_reason TEXT, "
            "created_at TIMESTAMP NOT NULL DEFAULT " + now_sql + ", "
            "updated_at TIMESTAMP NOT NULL DEFAULT " + now_sql + ", "
            "deactivated_at TIMESTAMP, "
            "last_matched_at TIMESTAMP, "
            "match_count INTEGER NOT NULL DEFAULT 0, "
            "CONSTRAINT uq_agent_scan_fp_memory_signature UNIQUE "
            "(target_id, skill_key, signature_version, signature_hash))"
        ))

    for index_name, columns in (
        ("ix_agent_scan_fp_memories_target_id", "target_id"),
        ("ix_agent_scan_fp_memories_skill_id", "skill_id"),
        ("ix_agent_scan_fp_memories_skill_key", "skill_key"),
        ("ix_agent_scan_fp_memories_status", "status"),
        (
            "ix_agent_scan_fp_memory_target_skill_status",
            "target_id, skill_key, status",
        ),
    ):
        _create_index(
            conn,
            "agent_scan_fp_memories",
            index_name,
            columns,
        )


def _add_finding_suppression_columns(conn) -> None:
    _add_column(
        conn,
        "agent_scan_findings",
        "suppression_type",
        "VARCHAR(40)",
    )
    _add_column(
        conn,
        "agent_scan_findings",
        "suppressed_by_fp_memory_id",
        "INTEGER CONSTRAINT fk_agent_scan_findings_suppressed_by_fp_memory "
        "REFERENCES agent_scan_fp_memories(id) ON DELETE SET NULL",
    )
    _add_column(
        conn,
        "agent_scan_findings",
        "suppression_metadata",
        "JSON",
    )
    _create_index(
        conn,
        "agent_scan_findings",
        "ix_agent_scan_findings_suppressed_by_fp_memory_id",
        "suppressed_by_fp_memory_id",
    )


def _add_proposal_scope_columns(conn) -> None:
    _add_column(
        conn,
        "skill_patch_proposals",
        "proposal_scope",
        "VARCHAR(20) NOT NULL DEFAULT 'global_skill'",
    )
    _add_column(
        conn,
        "skill_patch_proposals",
        "agent_scan_fp_memory_id",
        "INTEGER REFERENCES agent_scan_fp_memories(id) ON DELETE SET NULL",
    )
    _create_index(
        conn,
        "skill_patch_proposals",
        "ix_skill_patch_proposals_agent_scan_fp_memory_id",
        "agent_scan_fp_memory_id",
    )


def upgrade() -> None:
    with _migration_connection() as conn:
        _create_agent_scan_fp_memories(conn)
        _add_finding_suppression_columns(conn)
        _add_proposal_scope_columns(conn)
        if _has_table(conn, "skill_patch_proposals"):
            conn.execute(text(
                "UPDATE skill_patch_proposals SET proposal_scope = 'global_skill' "
                "WHERE proposal_scope IS NULL"
            ))

    logger.info("Migration 078: added Agent Scan target false-positive memory")


def _drop_column(conn, table_name: str, column_name: str) -> None:
    if _has_table(conn, table_name) and column_name in _columns(conn, table_name):
        conn.execute(text(
            "ALTER TABLE " + table_name + " DROP COLUMN " + column_name
        ))


def downgrade() -> None:
    with _migration_connection() as conn:
        conn.execute(text(
            "DROP INDEX IF EXISTS ix_skill_patch_proposals_agent_scan_fp_memory_id"
        ))
        conn.execute(text(
            "DROP INDEX IF EXISTS ix_agent_scan_findings_suppressed_by_fp_memory_id"
        ))
        _drop_column(conn, "skill_patch_proposals", "agent_scan_fp_memory_id")
        _drop_column(conn, "skill_patch_proposals", "proposal_scope")
        _drop_column(conn, "agent_scan_findings", "suppression_metadata")
        _drop_column(conn, "agent_scan_findings", "suppressed_by_fp_memory_id")
        _drop_column(conn, "agent_scan_findings", "suppression_type")
        conn.execute(text("DROP TABLE IF EXISTS agent_scan_fp_memories"))

    logger.info("Migration 078: removed Agent Scan target false-positive memory")
