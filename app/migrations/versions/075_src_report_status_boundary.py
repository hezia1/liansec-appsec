"""Add SRC report LianSec status boundary fields.

Revision ID: 075_src_report_status_boundary
Revises: 074_src_report_history_sync
Create Date: 2026-06-18
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None

logger = logging.getLogger(__name__)

revision = "075_src_report_status_boundary"
down_revision = "074_src_report_history_sync"
branch_labels = None
depends_on = None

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


def _run(conn, sql: str) -> None:
    conn.execute(text(sql))


def _add_column(conn, table_name: str, column_name: str, column_sql: str) -> None:
    allowed_tables = {"src_reports", "src_report_findings"}
    if table_name not in allowed_tables:
        raise ValueError("Unsupported migration table")
    if column_name not in _columns(conn, table_name):
        _run(
            conn,
            "ALTER TABLE "
            + table_name
            + " ADD COLUMN "
            + column_name
            + " "
            + column_sql,
        )


def _drop_column(conn, table_name: str, column_name: str) -> None:
    allowed_tables = {"src_reports", "src_report_findings"}
    if table_name not in allowed_tables:
        raise ValueError("Unsupported migration table")
    if column_name in _columns(conn, table_name):
        _run(conn, "ALTER TABLE " + table_name + " DROP COLUMN " + column_name)


def _create_index(conn, table_name: str, index_name: str, sql: str) -> None:
    if not _has_table(conn, table_name):
        return
    indexes = {row["name"] for row in inspect(conn).get_indexes(table_name)}
    if index_name not in indexes:
        _run(conn, sql)


def _drop_index(conn, table_name: str, index_name: str) -> None:
    if not _has_table(conn, table_name):
        return
    indexes = {row["name"] for row in inspect(conn).get_indexes(table_name)}
    if index_name in indexes:
        _run(conn, "DROP INDEX IF EXISTS " + index_name)


def _bool_false(dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "FALSE"
    return "0"


def _backfill_report_timestamps(conn) -> None:
    _run(
        conn,
        """
        UPDATE src_reports
        SET
            first_seen_at = COALESCE(first_seen_at, last_seen_at, last_synced_at, created_at),
            last_seen_at = COALESCE(last_seen_at, last_synced_at, created_at),
            last_synced_at = COALESCE(last_synced_at, last_seen_at, created_at)
        """,
    )


def _backfill_finding_status(conn) -> None:
    _run(
        conn,
        """
        UPDATE src_report_findings
        SET liansec_finding_status = CASE
            WHEN dedup_status = 'duplicate' THEN 'duplicate'
            WHEN verify_result = 'reproduced' THEN 'reproduced'
            WHEN verify_result IN ('failed', 'blocked') THEN 'false_positive'
            WHEN verify_result = 'uncertain' THEN 'unsupported'
            WHEN verify_result = 'running' THEN 'verifying'
            WHEN verify_result = 'error' THEN 'error'
            ELSE 'pending_verify'
        END
        WHERE liansec_finding_status IS NULL
        """,
    )


def _backfill_report_status(conn) -> None:
    _run(
        conn,
        """
        UPDATE src_reports
        SET liansec_status = CASE
            WHEN parse_status = 'failed' THEN 'error'
            WHEN parse_status IN ('pending', 'running') THEN 'new'
            WHEN (
                SELECT COUNT(1)
                FROM src_report_findings f
                WHERE f.report_id = src_reports.id
            ) = 0 THEN CASE
                WHEN COALESCE(external_state_group, '') IN (
                    'confirmed',
                    'duplicate',
                    'informational',
                    'closed_invalid',
                    'closed_resolved',
                    'historical'
                ) THEN 'historical'
                ELSE 'needs_verify'
            END
            WHEN (
                SELECT COUNT(1)
                FROM src_report_findings f
                WHERE f.report_id = src_reports.id
                AND f.liansec_finding_status = 'duplicate'
            ) = (
                SELECT COUNT(1)
                FROM src_report_findings f
                WHERE f.report_id = src_reports.id
            ) THEN 'duplicate'
            WHEN (
                SELECT COUNT(1)
                FROM src_report_findings f
                WHERE f.report_id = src_reports.id
                AND f.liansec_finding_status = 'false_positive'
            ) = (
                SELECT COUNT(1)
                FROM src_report_findings f
                WHERE f.report_id = src_reports.id
            ) THEN 'false_positive'
            WHEN EXISTS (
                SELECT 1
                FROM src_report_findings f
                WHERE f.report_id = src_reports.id
                AND f.liansec_finding_status = 'verifying'
            ) THEN 'verifying'
            WHEN EXISTS (
                SELECT 1
                FROM src_report_findings f
                WHERE f.report_id = src_reports.id
                AND f.liansec_finding_status IN ('pending_verify', 'extracted')
            ) THEN 'needs_verify'
            WHEN (
                SELECT COUNT(1)
                FROM src_report_findings f
                WHERE f.report_id = src_reports.id
                AND f.liansec_finding_status IN (
                    'reproduced',
                    'false_positive',
                    'duplicate',
                    'unsupported',
                    'error'
                )
            ) = (
                SELECT COUNT(1)
                FROM src_report_findings f
                WHERE f.report_id = src_reports.id
            ) THEN 'verified'
            ELSE 'needs_verify'
        END
        WHERE liansec_status IS NULL
        """,
    )


def _severity_rank_sql(expression: str) -> str:
    return (
        "CASE UPPER(COALESCE("
        + expression
        + ", '')) "
        + "WHEN 'CRITICAL' THEN 5 "
        + "WHEN 'HIGH' THEN 4 "
        + "WHEN 'MEDIUM' THEN 3 "
        + "WHEN 'LOW' THEN 2 "
        + "WHEN 'INFO' THEN 1 "
        + "WHEN 'INFORMATIONAL' THEN 1 "
        + "ELSE 0 END"
    )


def _backfill_evaluation_severity(conn) -> None:
    if not _has_table(conn, "bounty_evaluations"):
        return
    final_rank = _severity_rank_sql("be.final_severity")
    recommended_rank = _severity_rank_sql("be.recommended_severity")
    _run(
        conn,
        """
        UPDATE src_reports
        SET
            display_severity = (
                SELECT be.final_severity
                FROM src_report_findings f
                JOIN bounty_evaluations be
                    ON be.id = f.latest_bounty_evaluation_id
                WHERE f.report_id = src_reports.id
                AND NULLIF(be.final_severity, '') IS NOT NULL
                ORDER BY """
        + final_rank
        + """ DESC
                LIMIT 1
            ),
            display_severity_source = 'final'
        WHERE display_severity IS NULL
        AND EXISTS (
            SELECT 1
            FROM src_report_findings f
            JOIN bounty_evaluations be
                ON be.id = f.latest_bounty_evaluation_id
            WHERE f.report_id = src_reports.id
            AND NULLIF(be.final_severity, '') IS NOT NULL
        )
        """,
    )
    _run(
        conn,
        """
        UPDATE src_reports
        SET
            display_severity = (
                SELECT be.recommended_severity
                FROM src_report_findings f
                JOIN bounty_evaluations be
                    ON be.id = f.latest_bounty_evaluation_id
                WHERE f.report_id = src_reports.id
                AND NULLIF(be.recommended_severity, '') IS NOT NULL
                ORDER BY """
        + recommended_rank
        + """ DESC
                LIMIT 1
            ),
            display_severity_source = 'evaluated'
        WHERE display_severity IS NULL
        AND EXISTS (
            SELECT 1
            FROM src_report_findings f
            JOIN bounty_evaluations be
                ON be.id = f.latest_bounty_evaluation_id
            WHERE f.report_id = src_reports.id
            AND NULLIF(be.recommended_severity, '') IS NOT NULL
        )
        """,
    )


def _backfill_finding_severity(conn) -> None:
    finding_rank = _severity_rank_sql("f.severity")
    _run(
        conn,
        """
        UPDATE src_reports
        SET
            display_severity = (
                SELECT CASE MAX("""
        + finding_rank
        + """)
                    WHEN 5 THEN 'CRITICAL'
                    WHEN 4 THEN 'HIGH'
                    WHEN 3 THEN 'MEDIUM'
                    WHEN 2 THEN 'LOW'
                    WHEN 1 THEN 'INFO'
                    ELSE NULL
                END
                FROM src_report_findings f
                WHERE f.report_id = src_reports.id
            ),
            display_severity_source = 'extracted'
        WHERE display_severity IS NULL
        AND EXISTS (
            SELECT 1
            FROM src_report_findings f
            WHERE f.report_id = src_reports.id
            AND """
        + finding_rank
        + """ > 0
        )
        """,
    )


def _backfill_external_severity(conn) -> None:
    _run(
        conn,
        """
        UPDATE src_reports
        SET
            display_severity = external_severity,
            display_severity_source = 'src'
        WHERE display_severity IS NULL
        AND NULLIF(external_severity, '') IS NOT NULL
        """,
    )


def _backfill_unknown_severity(conn) -> None:
    _run(
        conn,
        """
        UPDATE src_reports
        SET
            display_severity = COALESCE(NULLIF(display_severity, ''), 'unknown'),
            display_severity_source = COALESCE(NULLIF(display_severity_source, ''), 'none')
        WHERE display_severity IS NULL
        OR display_severity_source IS NULL
        OR display_severity = ''
        OR display_severity_source = ''
        """,
    )


def upgrade() -> None:
    with _migration_connection() as conn:
        dialect_name = conn.dialect.name

        if _has_table(conn, "src_reports"):
            _add_column(conn, "src_reports", "liansec_status", "VARCHAR(40)")
            _add_column(conn, "src_reports", "is_new", "BOOLEAN")
            _add_column(conn, "src_reports", "first_seen_at", "TIMESTAMP")
            _add_column(conn, "src_reports", "last_seen_at", "TIMESTAMP")
            _add_column(conn, "src_reports", "last_synced_at", "TIMESTAMP")
            _add_column(conn, "src_reports", "last_status_recomputed_at", "TIMESTAMP")
            _add_column(conn, "src_reports", "display_severity", "VARCHAR(20)")
            _add_column(conn, "src_reports", "display_severity_source", "VARCHAR(30)")

            _create_index(
                conn,
                "src_reports",
                "ix_src_reports_liansec_status",
                "CREATE INDEX IF NOT EXISTS ix_src_reports_liansec_status "
                "ON src_reports (liansec_status)",
            )
            _create_index(
                conn,
                "src_reports",
                "ix_src_reports_is_new",
                "CREATE INDEX IF NOT EXISTS ix_src_reports_is_new "
                "ON src_reports (is_new)",
            )
            _create_index(
                conn,
                "src_reports",
                "ix_src_reports_display_severity",
                "CREATE INDEX IF NOT EXISTS ix_src_reports_display_severity "
                "ON src_reports (display_severity)",
            )

            _run(
                conn,
                "UPDATE src_reports "
                "SET is_new = COALESCE(is_new, " + _bool_false(dialect_name) + ")",
            )
            _backfill_report_timestamps(conn)

        if _has_table(conn, "src_report_findings"):
            _add_column(
                conn,
                "src_report_findings",
                "liansec_finding_status",
                "VARCHAR(40)",
            )
            _create_index(
                conn,
                "src_report_findings",
                "ix_src_report_findings_liansec_finding_status",
                "CREATE INDEX IF NOT EXISTS ix_src_report_findings_liansec_finding_status "
                "ON src_report_findings (liansec_finding_status)",
            )
            _backfill_finding_status(conn)

        if _has_table(conn, "src_reports") and _has_table(conn, "src_report_findings"):
            _backfill_report_status(conn)
            _backfill_evaluation_severity(conn)
            _backfill_finding_severity(conn)
            _backfill_external_severity(conn)
            _backfill_unknown_severity(conn)

        logger.info("Migration 075: added SRC report LianSec status boundary fields")


def downgrade() -> None:
    with _migration_connection() as conn:
        _drop_index(conn, "src_report_findings", "ix_src_report_findings_liansec_finding_status")
        _drop_index(conn, "src_reports", "ix_src_reports_display_severity")
        _drop_index(conn, "src_reports", "ix_src_reports_is_new")
        _drop_index(conn, "src_reports", "ix_src_reports_liansec_status")

        _drop_column(conn, "src_report_findings", "liansec_finding_status")
        for column_name in (
            "display_severity_source",
            "display_severity",
            "last_status_recomputed_at",
            "first_seen_at",
            "is_new",
            "liansec_status",
        ):
            _drop_column(conn, "src_reports", column_name)

        logger.info("Migration 075: removed SRC report LianSec status boundary fields")
