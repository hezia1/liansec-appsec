"""Lightweight schema migrations for columns added after initial create_all.

SQLAlchemy's create_all() creates new tables but won't ALTER existing ones.
This module adds missing columns idempotently on startup, and runs
versioned migrations from migrations/versions/ directory.
"""

import importlib
import logging
import re
from pathlib import Path
from sqlalchemy import DateTime, Integer, JSON, String, Text, inspect, text
from sqlalchemy.exc import OperationalError, ProgrammingError

logger = logging.getLogger(__name__)


class AgentScanFpMemorySchemaError(RuntimeError):
    """Revision 078 is absent or unsafe for the current runtime."""


class SASTPRWebhookRetestSchemaError(RuntimeError):
    """Revision 111 is absent or unsafe for the current runtime."""


class GRCIntegrationSchemaError(RuntimeError):
    """Revision 112 is absent or unsafe for the GRC runtime."""


class SCAMultiLicenseSchemaError(RuntimeError):
    """Revision 114 is absent or unsafe for SCA multi-license runtime."""


GRC_COLUMN_CONTRACT = {
    "project_grc_integrations": {
        "id": (False, None),
        "project_id": (False, None),
        "enabled": (False, "0"),
        "callback_url": (True, None),
        "app_id": (True, None),
        "secret_ciphertext": (True, None),
        "allow_private_network": (False, "0"),
        "created_by": (True, None),
        "updated_by": (True, None),
        "created_at": (False, "current_timestamp"),
        "updated_at": (False, "current_timestamp"),
    },
    "grc_callback_deliveries": {
        "id": (False, None),
        "group_id": (False, None),
        "project_id": (False, None),
        "callback_url": (False, None),
        "app_id": (False, None),
        "secret_ciphertext": (False, None),
        "allow_private_network": (False, "0"),
        "callback_context": (True, None),
        "payload_json": (True, None),
        "payload_hash": (True, None),
        "status": (False, "waiting"),
        "attempt_count": (False, "0"),
        "next_attempt_at": (True, None),
        "last_error": (True, None),
        "created_at": (False, "current_timestamp"),
        "updated_at": (False, "current_timestamp"),
        "completed_at": (True, None),
    },
    "grc_callback_attempts": {
        "id": (False, None),
        "delivery_id": (False, None),
        "attempt_no": (False, None),
        "requested_at": (False, None),
        "completed_at": (False, None),
        "duration_ms": (False, None),
        "timestamp_header": (False, None),
        "response_status": (True, None),
        "response_body": (True, None),
        "error_message": (True, None),
        "success": (False, "0"),
    },
}

GRC_REQUIRED_COLUMNS = {
    table_name: set(columns)
    for table_name, columns in GRC_COLUMN_CONTRACT.items()
}
GRC_NON_NULL_COLUMNS = {
    table_name: {
        column_name
        for column_name, (nullable, _default) in columns.items()
        if not nullable
    }
    for table_name, columns in GRC_COLUMN_CONTRACT.items()
}
GRC_SERVER_DEFAULT_COLUMNS = {
    table_name: {
        column_name
        for column_name, (_nullable, default) in columns.items()
        if default is not None
    }
    for table_name, columns in GRC_COLUMN_CONTRACT.items()
}


# Each migration: (table, column, SQL type default)
_COLUMN_MIGRATIONS = [
    ("scan_tasks", "parent_task_id", "INTEGER REFERENCES scan_tasks(id)"),
    ("src_reports", "source_type", "VARCHAR(20) DEFAULT 'upload'"),
    ("src_reports", "external_id", "VARCHAR(300)"),
    ("src_report_findings", "dedup_fingerprint", "VARCHAR(64)"),
    ("src_report_findings", "dedup_of_finding_id", "INTEGER REFERENCES src_report_findings(id)"),
    ("src_report_findings", "dedup_status", "VARCHAR(20) DEFAULT 'unique'"),
    ("src_periodic_tasks", "approval_mode", "VARCHAR(20) DEFAULT 'auto'"),
    ("projects", "total_bounty", "NUMERIC(12,2)"),
    ("projects", "bounty_currency", "VARCHAR(10) DEFAULT 'CNY'"),
    ("src_periodic_tasks", "bounty_enabled", "BOOLEAN DEFAULT FALSE"),
    ("src_report_findings", "bounty_amount", "NUMERIC(12,2)"),
    ("src_periodic_tasks", "locked_at", "TIMESTAMP"),
    ("bounty_evaluations", "asset_tier", "VARCHAR(50)"),
    ("bounty_evaluations", "band_factor", "NUMERIC(6,4)"),
    ("bounty_evaluations", "tier_factor", "NUMERIC(6,4)"),
]


def _has_unique_columns(inspector, table_name: str, columns: list[str]) -> bool:
    expected = tuple(columns)
    for constraint in inspector.get_unique_constraints(table_name):
        if tuple(constraint.get("column_names") or ()) == expected:
            return True
    for index in inspector.get_indexes(table_name):
        if index.get("unique") and tuple(index.get("column_names") or ()) == expected:
            return True
    return False


def prepare_create_all_dependencies(engine):
    """Prepare legacy schemas for ORM tables with composite foreign keys.

    ``Base.metadata.create_all`` can add newly introduced tables before the
    versioned startup migrations run.  On legacy PostgreSQL databases that
    already have ``project_vulnerabilities`` but not ProjectFacts, the
    ProjectFacts composite FK needs the referenced ``(project_id, id)`` pair
    to be unique before ``create_all`` attempts to create ``project_facts``.
    """
    inspector = inspect(engine)
    if inspector.has_table("project_vulnerabilities") and not _has_unique_columns(
        inspector,
        "project_vulnerabilities",
        ["project_id", "id"],
    ):
        with engine.begin() as conn:
            conn.execute(text(
                "CREATE UNIQUE INDEX IF NOT EXISTS "
                "uq_project_vulnerabilities_project_id_id "
                "ON project_vulnerabilities (project_id, id)"
            ))
        logger.info(
            "Migration preflight: added "
            "uq_project_vulnerabilities_project_id_id"
        )

    _prepare_scan_policy_lane_columns(engine)
    _add_column_if_missing(
        engine,
        "skill_mappings",
        "container_iac_domains",
        "TEXT",
    )


def _prepare_scan_policy_lane_columns(engine):
    """Add multi-lane policy columns to legacy scan_policies tables."""
    if not inspect(engine).has_table("scan_policies"):
        return
    _add_column_if_missing(engine, "scan_policies", "enable_sca_mode", "VARCHAR(20)")
    with engine.begin() as conn:
        conn.execute(text(
            """
            UPDATE scan_policies
            SET enable_sca_mode = CASE
                WHEN enable_sca IS TRUE THEN 'on'
                WHEN enable_sca IS FALSE THEN 'off'
                ELSE 'auto'
            END
            WHERE enable_sca_mode IS NULL OR enable_sca_mode = ''
            """
        ))
    _add_column_if_missing(engine, "scan_policies", "enable_container_iac", "VARCHAR(20)")
    _add_column_if_missing(engine, "scan_policies", "enable_container_iac_ai", "BOOLEAN")
    _add_column_if_missing(engine, "scan_policies", "container_iac_disabled_tools", "JSON")
    _add_column_if_missing(engine, "scan_policies", "container_iac_skill_mode", "VARCHAR(30)")
    _add_column_if_missing(engine, "scan_policies", "container_iac_skill_overrides", "JSON")
    _add_column_if_missing(
        engine,
        "scan_policies",
        "container_iac_disabled_default_skills",
        "JSON",
    )


def migration_src_report():
    """Create src_reports and src_report_findings tables if not present.

    Idempotent — safe to call repeatedly. Tables are also auto-created by
    ``Base.metadata.create_all`` in main.py startup, so this is a defense-in-depth
    guard for environments that bypass the normal startup path (e.g. worker-only
    containers, test fixtures).
    """
    from backend.core.database import engine as _engine

    insp = inspect(_engine)

    if not insp.has_table("src_reports"):
        _create_src_report_tables(_engine)
        logger.info("Migration: created src_reports table")

    if not insp.has_table("src_report_findings"):
        _create_src_report_tables(_engine)
        logger.info("Migration: created src_report_findings table")


def _create_src_report_tables(engine):
    """Execute CREATE TABLE for src_reports and src_report_findings."""
    from sqlalchemy import MetaData, Table, Column, Integer, String, Text, Boolean, DateTime, ForeignKey

    metadata = MetaData()

    Table(
        "src_reports", metadata,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("project_id", Integer, ForeignKey("projects.id"), nullable=True),
        Column("filename", String(300)),
        Column("file_type", String(10)),
        Column("raw_text", Text, nullable=True),
        Column("parse_status", String(20), server_default="pending"),
        Column("findings_count", Integer, server_default="0"),
        Column("verify_all", Boolean, server_default="false"),
        Column("auth_type", String(20), nullable=True),
        Column("auth_config", Text, nullable=True),
        Column("created_by", Integer, ForeignKey("users.id"), nullable=True),
        Column("created_at", DateTime),
    )

    Table(
        "src_report_findings", metadata,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("report_id", Integer, ForeignKey("src_reports.id"), nullable=False),
        Column("title", String(500)),
        Column("severity", String(20)),
        Column("vuln_type", String(100), nullable=True),
        Column("target_url", Text, nullable=True),
        Column("affected_endpoint", Text, nullable=True),
        Column("description", Text, nullable=True),
        Column("suggested_steps", Text, nullable=True),
        Column("request_example", Text, nullable=True),
        Column("review_status", String(20), server_default="pending"),
        Column("test_case", Text, nullable=True),
        Column("test_auth_type", String(20), nullable=True),
        Column("test_auth_config", Text, nullable=True),
        Column("vuln_test_id", Integer, ForeignKey("vuln_tests.id"), nullable=True),
        Column("verify_result", String(20), server_default="pending"),
        Column("bounty_amount", String(20), nullable=True),
    )

    metadata.create_all(engine)


def migration_src_periodic_task():
    """Create src_periodic_tasks and src_periodic_executions tables if not present.

    Idempotent — safe to call repeatedly. Defense-in-depth guard for environments
    that bypass the normal startup path (e.g. worker-only containers, test fixtures).
    """
    from backend.core.database import engine as _engine

    insp = inspect(_engine)

    if not insp.has_table("src_periodic_tasks"):
        _create_src_periodic_tables(_engine)
        logger.info("Migration: created src_periodic_tasks table")

    if not insp.has_table("src_periodic_executions"):
        _create_src_periodic_tables(_engine)
        logger.info("Migration: created src_periodic_executions table")


def _create_src_periodic_tables(engine):
    """Execute CREATE TABLE for src_periodic_tasks and src_periodic_executions."""
    from sqlalchemy import MetaData, Table, Column, Integer, String, Text, Boolean, DateTime, ForeignKey

    metadata = MetaData()

    Table(
        "src_periodic_tasks", metadata,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("project_id", Integer, ForeignKey("projects.id"), nullable=True),
        Column("name", String(200), nullable=False),
        Column("description", Text, nullable=True),
        Column("skill_md_path", String(500), nullable=True),
        Column("skill_md_raw", Text, nullable=True),
        Column("schedule_type", String(20), server_default="daily"),
        Column("cron_expression", String(100), nullable=True),
        Column("time_window_start", String(5), nullable=True),
        Column("time_window_end", String(5), nullable=True),
        Column("approval_mode", String(20), server_default="auto"),
        Column("webhook_type", String(20), nullable=True),
        Column("webhook_url", String(500), nullable=True),
        Column("status", String(20), server_default="active"),
        Column("locked", Boolean, server_default="false"),
        Column("locked_at", DateTime, nullable=True),
        Column("bounty_enabled", Boolean, server_default="false"),
        Column("created_by", Integer, ForeignKey("users.id"), nullable=True),
        Column("created_at", DateTime),
        Column("updated_at", DateTime),
    )

    Table(
        "src_periodic_executions", metadata,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("task_id", Integer, ForeignKey("src_periodic_tasks.id"), nullable=False),
        Column("status", String(30), server_default="pending"),
        Column("phase", String(30), nullable=True),
        Column("reports_fetched", Integer, server_default="0"),
        Column("findings_parsed", Integer, server_default="0"),
        Column("findings_verified", Integer, server_default="0"),
        Column("findings_valid", Integer, server_default="0"),
        Column("findings_false_positive", Integer, server_default="0"),
        Column("findings_unsupported", Integer, server_default="0"),
        Column("findings_submitted", Integer, server_default="0"),
        Column("notification_sent", Boolean, server_default="false"),
        Column("notification_status", String(20), nullable=True),
        Column("error_message", Text, nullable=True),
        Column("started_at", DateTime),
        Column("completed_at", DateTime, nullable=True),
        Column("created_at", DateTime),
    )

    metadata.create_all(engine)


def _migrate_approval_mode(engine):
    """Migrate auto_verify boolean to approval_mode string column.

    Steps:
      1. If approval_mode column already exists and has data, skip.
      2. If auto_verify column exists, copy data: true -> "auto", false -> "manual".
      3. Attempt to drop auto_verify column (no-op on SQLite).
    """
    insp = inspect(engine)
    if not insp.has_table("src_periodic_tasks"):
        return

    existing = {c["name"] for c in insp.get_columns("src_periodic_tasks")}

    # Skip if approval_mode doesn't exist yet (column migration adds it)
    if "approval_mode" not in existing:
        return

    # Check if data migration already ran
    with engine.begin() as conn:
        has_data = conn.execute(text(
            "SELECT COUNT(*) FROM src_periodic_tasks WHERE approval_mode IS NOT NULL"
        )).scalar() or 0
        total = conn.execute(text(
            "SELECT COUNT(*) FROM src_periodic_tasks"
        )).scalar() or 0

        if has_data > 0 and has_data >= total:
            logger.info("Migration approval_mode: data already present, skipping")
        elif "auto_verify" in existing:
            logger.info("Migration approval_mode: migrating auto_verify -> approval_mode")
            conn.execute(text(
                "UPDATE src_periodic_tasks "
                "SET approval_mode = CASE WHEN auto_verify THEN 'auto' ELSE 'manual' END "
                "WHERE approval_mode IS NULL"
            ))
            logger.info("Migration approval_mode: data migrated")

    # Try to drop auto_verify column (works on PostgreSQL, no-op on SQLite)
    if "auto_verify" in existing:
        try:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE src_periodic_tasks DROP COLUMN auto_verify"))
                logger.info("Migration approval_mode: dropped auto_verify column")
        except Exception:
            logger.debug("Migration approval_mode: drop auto_verify skipped (likely SQLite)")


def migration_sca_sbom_lookup_indexes(engine):
    """Create indexes needed by SCA latest-SBOM lookups."""
    insp = inspect(engine)
    if not insp.has_table("project_sboms"):
        return

    if engine.dialect.name == "postgresql":
        index_sql = (
            "CREATE INDEX IF NOT EXISTS "
            "ix_project_sboms_project_branch_generated_id "
            "ON project_sboms "
            "(project_id, branch, generated_at DESC, id DESC)"
        )
    else:
        index_sql = (
            "CREATE INDEX IF NOT EXISTS "
            "ix_project_sboms_project_branch_generated_id "
            "ON project_sboms (project_id, branch, generated_at, id)"
        )

    with engine.begin() as conn:
        conn.execute(text(index_sql))
    logger.info("Migration: ensured SCA latest SBOM lookup index")


# Internal DDL helper only. Keep table/column/type arguments as literal values
# from this migration; never pass request or setting values into SQL identifiers.
def _add_column_if_missing(engine, table: str, column: str, col_type: str) -> None:
    insp = inspect(engine)
    if not insp.has_table(table):
        return
    existing = {c["name"] for c in insp.get_columns(table)}
    if column in existing:
        return
    with engine.begin() as conn:
        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}"))
        if column.endswith("_id"):
            idx_name = f"ix_{table}_{column}"
            conn.execute(text(
                f"CREATE INDEX IF NOT EXISTS {idx_name} ON {table} ({column})"
            ))
            logger.info(f"Migration: added index {idx_name}")
    logger.info(f"Migration: added {table}.{column}")


def migration_api_key_types(engine):
    """Add and backfill the global/project/personal key discriminator."""
    inspector = inspect(engine)
    if not inspector.has_table("project_api_keys"):
        return
    _add_column_if_missing(
        engine,
        "project_api_keys",
        "key_type",
        "VARCHAR(20)",
    )
    with engine.begin() as connection:
        connection.execute(text("""
            UPDATE project_api_keys
            SET key_type = CASE
                WHEN project_id IS NULL THEN 'global'
                ELSE 'project'
            END
            WHERE key_type IS NULL OR key_type = ''
        """))


def migration_agent_scan_task_runs(engine):
    """Create and backfill Agent Scan run-history tables."""
    from sqlalchemy import (
        MetaData,
        Table,
        Column,
        Integer,
        String,
        Text,
        Boolean,
        DateTime,
        ForeignKey,
        JSON,
        Float,
    )

    if not inspect(engine).has_table("agent_scan_tasks"):
        return

    insp = inspect(engine)
    metadata = MetaData()

    if not insp.has_table("agent_scan_task_runs"):
        metadata.reflect(bind=engine, only=[
            table_name
            for table_name in ("agent_scan_tasks", "users")
            if insp.has_table(table_name)
        ])
        task_runs = Table(
            "agent_scan_task_runs",
            metadata,
            Column("id", Integer, primary_key=True, autoincrement=True),
            Column("task_id", Integer, ForeignKey("agent_scan_tasks.id", ondelete="CASCADE"), nullable=False),
            Column("run_number", Integer, nullable=False),
            Column("requested_execution_mode", String(20), nullable=False, default="rescan"),
            Column("execution_mode", String(20), nullable=False),
            Column("baseline_run_id", Integer, ForeignKey("agent_scan_task_runs.id"), nullable=True),
            Column("scan_mode", String(20), nullable=False),
            Column("scan_config", JSON, nullable=True),
            Column("target_snapshot", JSON, nullable=True),
            Column("status", String(20), default="pending"),
            Column("progress", Integer, default=0),
            Column("started_at", DateTime, nullable=True),
            Column("completed_at", DateTime, nullable=True),
            Column("duration_ms", Integer, nullable=True),
            Column("error_message", Text, nullable=True),
            Column("log_text", Text, nullable=True),
            Column("summary", JSON, nullable=True),
            Column("trust_score", Float, nullable=True),
            Column("checklist", JSON, nullable=True),
            Column("sandbox_enabled", Boolean, nullable=True, default=False),
            Column("sandbox_agent", String(30), nullable=True),
            Column("sandbox_status", String(20), nullable=True),
            Column("sandbox_result", JSON, nullable=True),
            Column("sandbox_started_at", DateTime, nullable=True),
            Column("sandbox_completed_at", DateTime, nullable=True),
            Column("sandbox_container_id", String(80), nullable=True),
            Column("celery_task_id", String(255), nullable=True),
            Column("created_by", Integer, ForeignKey("users.id"), nullable=True),
            Column("created_at", DateTime),
        )
        metadata.create_all(engine, tables=[task_runs])
        logger.info("Migration: created agent_scan_task_runs table")

    _add_column_if_missing(engine, "agent_scan_tasks", "current_run_id", "INTEGER")
    _add_column_if_missing(
        engine,
        "agent_scan_findings",
        "scan_run_id",
        "INTEGER REFERENCES agent_scan_task_runs(id)",
    )
    _add_column_if_missing(
        engine,
        "agent_scan_findings",
        "lifecycle_status",
        "VARCHAR(20) DEFAULT 'new'",
    )
    _add_column_if_missing(
        engine,
        "agent_scan_findings",
        "baseline_finding_id",
        "INTEGER REFERENCES agent_scan_findings(id)",
    )
    _add_column_if_missing(
        engine,
        "agent_scan_findings",
        "fingerprint",
        "VARCHAR(64)",
    )
    insp = inspect(engine)
    task_columns = {c["name"] for c in insp.get_columns("agent_scan_tasks")}
    default_rules_only_sql = "'rules_only'"
    default_completed_sql = "'completed'"

    def _task_column_or_default(column: str, default_sql: str) -> str:
        """Return a literal task-column reference or a migration-defined SQL default."""
        return f"t.{column}" if column in task_columns else default_sql

    with engine.begin() as conn:
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_agent_scan_task_runs_task_id "
            "ON agent_scan_task_runs (task_id)"
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_agent_scan_task_runs_baseline_run_id "
            "ON agent_scan_task_runs (baseline_run_id)"
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_agent_scan_task_runs_celery_task_id "
            "ON agent_scan_task_runs (celery_task_id)"
        ))

        if insp.has_table("agent_scan_tasks"):
            conn.execute(text(
                "INSERT INTO agent_scan_task_runs ("
                "task_id, run_number, requested_execution_mode, execution_mode, "
                "scan_mode, scan_config, target_snapshot, status, progress, "
                "started_at, completed_at, duration_ms, error_message, log_text, "
                "summary, trust_score, checklist, sandbox_enabled, sandbox_agent, "
                "sandbox_status, sandbox_result, sandbox_started_at, "
                "sandbox_completed_at, sandbox_container_id, celery_task_id, "
                "created_by, created_at"
                ") "
                "SELECT "
                "t.id, "
                "1, "
                "'rescan', "
                "'rescan', "
                f"{_task_column_or_default('scan_mode', default_rules_only_sql)}, "
                f"{_task_column_or_default('scan_config', 'NULL')}, "
                f"{_task_column_or_default('scan_config', 'NULL')}, "
                f"{_task_column_or_default('status', default_completed_sql)}, "
                f"{_task_column_or_default('progress', '0')}, "
                f"{_task_column_or_default('started_at', 'NULL')}, "
                f"{_task_column_or_default('completed_at', 'NULL')}, "
                f"{_task_column_or_default('duration_ms', 'NULL')}, "
                f"{_task_column_or_default('error_message', 'NULL')}, "
                f"{_task_column_or_default('log_text', 'NULL')}, "
                f"{_task_column_or_default('summary', 'NULL')}, "
                f"{_task_column_or_default('trust_score', 'NULL')}, "
                f"{_task_column_or_default('checklist', 'NULL')}, "
                f"{_task_column_or_default('sandbox_enabled', 'FALSE')}, "
                f"{_task_column_or_default('sandbox_agent', 'NULL')}, "
                f"{_task_column_or_default('sandbox_status', 'NULL')}, "
                f"{_task_column_or_default('sandbox_result', 'NULL')}, "
                f"{_task_column_or_default('sandbox_started_at', 'NULL')}, "
                f"{_task_column_or_default('sandbox_completed_at', 'NULL')}, "
                f"{_task_column_or_default('sandbox_container_id', 'NULL')}, "
                f"{_task_column_or_default('celery_task_id', 'NULL')}, "
                f"{_task_column_or_default('created_by', 'NULL')}, "
                f"{_task_column_or_default('created_at', 'NULL')} "
                "FROM agent_scan_tasks t "
                "WHERE NOT EXISTS ("
                "SELECT 1 FROM agent_scan_task_runs r WHERE r.task_id = t.id"
                ")"
            ))
            conn.execute(text(
                "UPDATE agent_scan_tasks "
                "SET current_run_id = ("
                "SELECT r.id FROM agent_scan_task_runs r "
                "WHERE r.task_id = agent_scan_tasks.id "
                "ORDER BY r.run_number DESC, r.id DESC LIMIT 1"
                ") "
                "WHERE current_run_id IS NULL"
            ))
            conn.execute(text(
                "UPDATE agent_scan_findings "
                "SET scan_run_id = ("
                "SELECT t.current_run_id FROM agent_scan_tasks t "
                "WHERE t.id = agent_scan_findings.scan_task_id"
                ") "
                "WHERE scan_run_id IS NULL"
            ))
            conn.execute(text(
                "UPDATE agent_scan_findings "
                "SET lifecycle_status = 'new' "
                "WHERE lifecycle_status IS NULL"
            ))


def migration_vuln_master_sso_codes(engine):
    from sqlalchemy import (
        Column,
        DateTime,
        Integer,
        MetaData,
        String,
        Table,
        Text,
    )

    inspector = inspect(engine)
    if inspector.has_table("vuln_master_sso_codes"):
        return
    metadata = MetaData()
    Table(
        "vuln_master_sso_codes",
        metadata,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("code_hash", String(64), nullable=False),
        Column("user_id", Integer, nullable=False),
        Column("username", String(200), nullable=False),
        Column("nonce", String(128), nullable=True),
        Column("capabilities_json", Text, nullable=False),
        Column("expires_at", DateTime, nullable=False),
        Column("consumed_at", DateTime, nullable=True),
        Column("created_at", DateTime, nullable=False),
    )
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_vuln_master_sso_codes_code_hash "
            "ON vuln_master_sso_codes (code_hash)"
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_vuln_master_sso_codes_user_id "
            "ON vuln_master_sso_codes (user_id)"
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_vuln_master_sso_codes_expires_at "
            "ON vuln_master_sso_codes (expires_at)"
        ))


def run_pending_migrations(engine):
    """Add any missing columns to existing tables, then run versioned migrations."""
    insp = inspect(engine)

    with engine.begin() as conn:
        for table, column, col_type in _COLUMN_MIGRATIONS:
            if not insp.has_table(table):
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            if column not in existing:
                stmt = f"ALTER TABLE {table} ADD COLUMN {column} {col_type}"
                conn.execute(text(stmt))
                logger.info(f"Migration: added {table}.{column}")

                # Add index if column name ends with _id
                if column.endswith("_id"):
                    idx_name = f"ix_{table}_{column}"
                    conn.execute(text(f"CREATE INDEX IF NOT EXISTS {idx_name} ON {table} ({column})"))
                    logger.info(f"Migration: added index {idx_name}")

        # Explicit index for dedup_fingerprint (not an _id column)
        if insp.has_table("src_report_findings"):
            sf_cols = {c["name"] for c in insp.get_columns("src_report_findings")}
            if "dedup_fingerprint" in sf_cols:
                conn.execute(text(
                    "CREATE INDEX IF NOT EXISTS ix_src_report_findings_dedup_fingerprint "
                    "ON src_report_findings (dedup_fingerprint)"
                ))

    migration_api_key_types(engine)

    # Create SRC report tables (defense-in-depth guard for worker-only containers)
    migration_src_report()

    # Create SRC periodic task tables (defense-in-depth guard for worker-only containers)
    migration_src_periodic_task()

    # Run data migration: auto_verify boolean -> approval_mode string
    _migrate_approval_mode(engine)

    # Hot-patch safe SCA indexes: run via startup migration, not Alembic.
    migration_sca_sbom_lookup_indexes(engine)

    # Agent Scan run-history schema must run after generic column migrations
    # because dependent columns reference the run table created here.
    migration_agent_scan_task_runs(engine)

    # Run versioned migrations from migrations/versions/
    _run_versioned_migrations(engine)

    # Revision 114 must be complete before ORM access. The legacy versioned
    # runner logs most migration failures, including a half-applied PostgreSQL
    # widening, so validate both columns after all revisions have run.
    _assert_sca_multi_license_schema(engine)

    # Revision 112 is a hard runtime dependency for group-level GRC delivery.
    # The direct migration runner preserves best-effort behavior for legacy
    # revisions, so this feature contract is checked separately and loudly.
    _assert_grc_integration_schema(engine)

    # Revision 111 is a hard runtime dependency for SAST PR webhook retest.
    # The legacy versioned runner logs most DDL failures, so validate the
    # complete contract before either API or worker startup can continue.
    _assert_sast_pr_webhook_retest_schema(engine)

    # VulnMaster SSO codes are required before the sidecar launcher can issue
    # one-time login handoff tokens.
    migration_vuln_master_sso_codes(engine)

    # Revision 078 is a hard runtime dependency once Agent Scan tables exist.
    # The legacy versioned runner intentionally logs most migration failures,
    # so verify this feature schema explicitly before backend/worker startup.
    _assert_agent_scan_fp_memory_schema(engine)

    # F-LB3-2 preflight guard: the generic runner in
    # ``_run_versioned_migrations`` catches all Exceptions and logs them as
    # warnings (to keep legacy migrations idempotent). That behaviour
    # silently swallows migration 034's ``ALTER COLUMN ... SET NOT NULL``
    # failure when the 033 → backfill → 034 order has been skipped. We
    # cannot change the generic runner without risking regressions across
    # 33 other migrations (Phase 6 scope), so we enforce the invariant with
    # a dedicated, loud post-migration check. This runs BEFORE the app
    # serves requests.
    try:
        insp2 = inspect(engine)
        if insp2.has_table("project_vulnerabilities"):
            pv_cols = {c["name"] for c in insp2.get_columns("project_vulnerabilities")}
            if "source_class" in pv_cols:
                with engine.begin() as conn:
                    null_count = conn.execute(text(
                        "SELECT COUNT(*) FROM project_vulnerabilities "
                        "WHERE source_class IS NULL"
                    )).scalar() or 0
                if null_count:
                    raise RuntimeError(
                        f"migration 034 preflight: {null_count} project_vulnerabilities "
                        "row(s) still have NULL source_class — run "
                        "`python -m backend.scripts.backfill_pv_scope --apply` "
                        "before starting the backend"
                    )
    except RuntimeError:
        raise
    except (OperationalError, ProgrammingError) as e:
        # F-LB4-1: only downgrade known DB-schema inspection failures to
        # warning (e.g. permissions, transient connectivity). Any other
        # exception here is a real bug and must surface, not be swallowed.
        logger.warning(f"PV source_class preflight check skipped: {e}")


def _grc_unique_column_sets(inspector, table_name):
    values = {
        tuple(constraint.get("column_names") or ())
        for constraint in inspector.get_unique_constraints(table_name)
    }
    values.update(
        tuple(index.get("column_names") or ())
        for index in inspector.get_indexes(table_name)
        if index.get("unique")
    )
    return values


def _assert_sca_multi_license_schema(engine):
    inspector = inspect(engine)
    if not inspector.has_table("sbom_components"):
        return
    columns = {
        column["name"]: column
        for column in inspector.get_columns("sbom_components")
    }
    if "licenses_json" not in columns:
        raise SCAMultiLicenseSchemaError(
            "migration 114 preflight: missing sbom_components.licenses_json"
        )
    if "license" not in columns:
        raise SCAMultiLicenseSchemaError(
            "migration 114 preflight: missing sbom_components.license"
        )
    if (
        engine.dialect.name == "postgresql"
        and columns["license"]["type"].__class__.__name__.upper() != "TEXT"
    ):
        raise SCAMultiLicenseSchemaError(
            "migration 114 preflight: sbom_components.license is still bounded"
        )


def _normalize_grc_default(value):
    if value is None:
        return None
    raw_expression = _strip_grc_outer_parentheses(str(value).strip())
    sequence_match = re.fullmatch(
        r"nextval\('(?:public\.)?([a-z_][a-z0-9_$]*)'::regclass\)",
        raw_expression,
        flags=re.IGNORECASE,
    )
    if sequence_match:
        return ("sequence", sequence_match.group(1))
    string_match = re.fullmatch(
        r"'((?:''|[^'])*)'(?:\s*::\s*(?:character varying|text))?",
        raw_expression,
        flags=re.IGNORECASE,
    )
    if string_match:
        return string_match.group(1).replace("''", "'")
    normalized = raw_expression.lower()
    normalized = re.sub(r"::[a-z_ ]+(?:\[\])?$", "", normalized)
    while normalized.startswith("(") and normalized.endswith(")"):
        normalized = normalized[1:-1].strip()
    normalized = normalized.strip("'\"")
    return {
        "false": "0",
        "true": "1",
        "now()": "current_timestamp",
    }.get(normalized, normalized)


def _grc_fk_metadata(foreign_key):
    return (
        tuple(foreign_key.get("constrained_columns") or ()),
        foreign_key.get("referred_table"),
        tuple(foreign_key.get("referred_columns") or ()),
        str((foreign_key.get("options") or {}).get("ondelete") or "").upper(),
    )


def _strip_grc_outer_parentheses(sqltext):
    value = sqltext.strip()
    while value.startswith("(") and value.endswith(")"):
        depth = 0
        in_quote = False
        wraps_expression = True
        for position, character in enumerate(value):
            if character == "'":
                in_quote = not in_quote
            elif not in_quote and character == "(":
                depth += 1
            elif not in_quote and character == ")":
                depth -= 1
                if depth == 0 and position != len(value) - 1:
                    wraps_expression = False
                    break
        if not wraps_expression or depth != 0 or in_quote:
            break
        value = value[1:-1].strip()
    return value


def _grc_status_check_states(check):
    expression = _strip_grc_outer_parentheses(
        str(check.get("sqltext") or "")
    )
    bare_literal = r"'[^']+'(?:\s*::\s*(?:character varying|text)){0,2}"
    # pg_dump/pg_restore may render VARCHAR array elements as
    # ('waiting'::character varying)::text. Accept this equivalent literal
    # form while retaining full-expression matching and exact state checks.
    literal = rf"(?:{bare_literal}|\(\s*{bare_literal}\s*\)\s*::\s*text)"
    state_list = rf"({literal}(?:\s*,\s*{literal})*)"
    lhs = r"(?:status|\(\s*status\s*\))(?:\s*::\s*text)?"
    array_cast = r"(?:\s*::\s*(?:character varying|text)\s*\[\s*\])?"
    patterns = (
        rf"{lhs}\s+in\s*\(\s*{state_list}\s*\)",
        rf"{lhs}\s*=\s*any\s*\(\s*array\s*\[\s*{state_list}\s*\]"
        rf"{array_cast}\s*\)",
        rf"{lhs}\s*=\s*any\s*\(\s*\(\s*array\s*\[\s*{state_list}\s*\]"
        rf"{array_cast}\s*\)\s*::\s*text\s*\[\s*\]\s*\)",
    )
    match = next(
        (
            candidate
            for pattern in patterns
            if (
                candidate := re.fullmatch(
                    pattern,
                    expression,
                    flags=re.IGNORECASE,
                )
            )
        ),
        None,
    )
    if match is None:
        return None
    states = re.findall(r"'([^']+)'", match.group(1))
    if len(states) != len(set(states)):
        return None
    return frozenset(states)


def _grc_constraint_and_index_issues(engine, inspector):
    issues = []
    unique_contracts = {
        "project_grc_integrations": {("project_id",)},
        "grc_callback_deliveries": {("group_id",)},
        "grc_callback_attempts": {("delivery_id", "attempt_no")},
    }
    for table_name, expected in unique_contracts.items():
        if not inspector.has_table(table_name):
            continue
        actual = _grc_unique_column_sets(inspector, table_name)
        if actual != expected:
            issues.append(f"invalid unique metadata {table_name}")

    index_contracts = {
        "project_grc_integrations": {},
        "grc_callback_deliveries": {
            "ix_grc_callback_deliveries_group_id": (("group_id",), True),
            "ix_grc_callback_deliveries_project_id": (("project_id",), False),
            "ix_grc_delivery_due": (("status", "next_attempt_at"), False),
            "ix_grc_delivery_stale": (("status", "updated_at"), False),
        },
        "grc_callback_attempts": {
            "ix_grc_callback_attempts_delivery_id": (("delivery_id",), False),
        },
    }
    for table_name, expected in index_contracts.items():
        if not inspector.has_table(table_name):
            continue
        unique_constraint_names = {
            constraint.get("name")
            for constraint in inspector.get_unique_constraints(table_name)
            if constraint.get("name")
        }
        actual = {
            index["name"]: (
                tuple(index.get("column_names") or ()),
                bool(index.get("unique")),
            )
            for index in inspector.get_indexes(table_name)
            if (
                index.get("duplicates_constraint")
                not in unique_constraint_names
            )
        }
        if actual != expected:
            issues.append(f"invalid index metadata {table_name}")

    fk_contracts = {
        "project_grc_integrations": {
            (("project_id",), "projects", ("id",), "CASCADE"),
            (("created_by",), "users", ("id",), "SET NULL"),
            (("updated_by",), "users", ("id",), "SET NULL"),
        },
        "grc_callback_deliveries": {
            (("project_id",), "projects", ("id",), "CASCADE"),
        },
        "grc_callback_attempts": {
            (
                ("delivery_id",),
                "grc_callback_deliveries",
                ("id",),
                "CASCADE",
            ),
        },
    }
    for table_name, expected in fk_contracts.items():
        if not inspector.has_table(table_name):
            continue
        actual = {
            _grc_fk_metadata(foreign_key)
            for foreign_key in inspector.get_foreign_keys(table_name)
        }
        if actual != expected:
            issues.append(f"invalid FK metadata {table_name}")

    check_contracts = {
        "project_grc_integrations": {},
        "grc_callback_deliveries": {
            "ck_grc_delivery_status": frozenset({
                "waiting", "pending", "sending", "succeeded", "exhausted",
            }),
        },
        "grc_callback_attempts": {},
    }
    for table_name, expected in check_contracts.items():
        if not inspector.has_table(table_name):
            continue
        actual = {
            check.get("name"): _grc_status_check_states(check)
            for check in inspector.get_check_constraints(table_name)
        }
        if actual != expected:
            issues.append(f"invalid check metadata {table_name}")
    return issues


def _assert_grc_integration_schema(engine) -> None:
    inspector = inspect(engine)
    issues = []
    for table_name, expected_columns in GRC_COLUMN_CONTRACT.items():
        if not inspector.has_table(table_name):
            issues.append(f"missing table {table_name}")
            continue
        columns = {
            column["name"]: column
            for column in inspector.get_columns(table_name)
        }
        if set(columns) != set(expected_columns):
            issues.append(f"invalid column set {table_name}")
        for column_name, (nullable, default) in expected_columns.items():
            if column_name not in columns:
                continue
            column = columns[column_name]
            if bool(column["nullable"]) is not nullable:
                issues.append(f"invalid nullable {table_name}.{column_name}")
            if column.get("identity") is not None:
                issues.append(f"invalid identity {table_name}.{column_name}")
            actual_default = _normalize_grc_default(column.get("default"))
            expected_default = default
            if column_name == "id" and engine.dialect.name == "postgresql":
                expected_default = ("sequence", f"{table_name}_id_seq")
            if actual_default != expected_default:
                issues.append(f"invalid default {table_name}.{column_name}")
        pk_columns = tuple(
            inspector.get_pk_constraint(table_name).get("constrained_columns")
            or ()
        )
        if pk_columns != ("id",):
            issues.append(f"invalid PK {table_name}")

    issues.extend(_grc_constraint_and_index_issues(engine, inspector))
    if issues:
        raise GRCIntegrationSchemaError(
            "migration 112 preflight: " + "; ".join(issues)
        )


def _assert_sast_pr_webhook_retest_schema(engine) -> None:
    """Fail loudly when revision 111 is absent or only partially applied."""
    inspector = inspect(engine)
    issues = []
    required_tables = {
        "pr_webhook_throttle_states",
        "scan_tasks",
        "scan_effect_deliveries",
    }
    missing_tables = sorted(
        name for name in required_tables if not inspector.has_table(name)
    )
    issues.extend(f"missing table {name}" for name in missing_tables)

    required_columns = {
        "pr_webhook_throttle_states": {
            "last_sast_discovery_task_id",
            "last_sast_discovery_completed_at",
            "last_sast_discovery_vulnerability_ids_json",
        },
        "scan_tasks": {
            "sast_reconcile_succeeded",
            "execution_lease_expires_at",
            "execution_attempt",
            "execution_claim_token",
        },
        "scan_effect_deliveries": {
            "id",
            "scan_task_id",
            "effect_type",
            "idempotency_key",
            "payload_json",
            "target_json",
            "payload_hash",
            "status",
            "attempt_count",
            "external_ref",
            "last_error",
            "created_at",
            "updated_at",
        },
    }
    actual_columns = {}
    column_metadata = {}
    for table_name, expected in required_columns.items():
        if not inspector.has_table(table_name):
            continue
        metadata = {
            column["name"]: column
            for column in inspector.get_columns(table_name)
        }
        actual = set(metadata)
        actual_columns[table_name] = actual
        column_metadata[table_name] = metadata
        issues.extend(
            f"missing {table_name}.{column_name}"
            for column_name in sorted(expected - actual)
        )

    nullable_columns = {
        "pr_webhook_throttle_states": {
            "last_sast_discovery_task_id",
            "last_sast_discovery_completed_at",
            "last_sast_discovery_vulnerability_ids_json",
        },
        "scan_tasks": {
            "sast_reconcile_succeeded",
            "execution_lease_expires_at",
            "execution_claim_token",
        },
    }
    for table_name, expected_nullable in nullable_columns.items():
        metadata = column_metadata.get(table_name, {})
        issues.extend(
            f"invalid {table_name}.{column_name} nullable"
            for column_name in sorted(expected_nullable & metadata.keys())
            if metadata[column_name].get("nullable") is not True
        )

    scan_metadata = column_metadata.get("scan_tasks", {})
    execution_attempt = scan_metadata.get("execution_attempt")
    if execution_attempt is not None:
        if execution_attempt.get("nullable") is not False:
            issues.append("invalid scan_tasks.execution_attempt NOT NULL")
        if not _is_zero_server_default(execution_attempt.get("default")):
            issues.append("invalid scan_tasks.execution_attempt DEFAULT 0")
        with engine.connect() as connection:
            null_attempt_count = connection.execute(
                text(
                    "SELECT COUNT(*) FROM scan_tasks "
                    "WHERE execution_attempt IS NULL"
                )
            ).scalar_one()
        if null_attempt_count:
            issues.append(
                "invalid scan_tasks.execution_attempt NULL rows: "
                f"{null_attempt_count}"
            )

    if inspector.has_table("scan_effect_deliveries"):
        effect_columns = actual_columns.get("scan_effect_deliveries", set())
        effect_column_metadata = column_metadata.get(
            "scan_effect_deliveries",
            {},
        )
        effect_id = effect_column_metadata.get("id")
        effect_pk_columns = (
            inspector.get_pk_constraint("scan_effect_deliveries") or {}
        ).get("constrained_columns") or []
        if effect_id is not None and effect_pk_columns != ["id"]:
            issues.append("invalid scan_effect_deliveries.id primary key")
        required_not_null = {
            "scan_task_id",
            "effect_type",
            "idempotency_key",
            "payload_json",
            "target_json",
            "payload_hash",
            "status",
            "attempt_count",
            "created_at",
            "updated_at",
        }
        issues.extend(
            f"invalid scan_effect_deliveries.{column_name} NOT NULL"
            for column_name in sorted(required_not_null & effect_columns)
            if effect_column_metadata[column_name].get("nullable") is not False
        )
        attempt_column = effect_column_metadata.get("attempt_count")
        if attempt_column is not None and not _is_zero_server_default(
            attempt_column.get("default")
        ):
            issues.append(
                "invalid scan_effect_deliveries.attempt_count DEFAULT 0"
            )
        for timestamp_column in ("created_at", "updated_at"):
            metadata = effect_column_metadata.get(timestamp_column)
            if metadata is not None and metadata.get("default") is None:
                issues.append(
                    f"invalid scan_effect_deliveries.{timestamp_column} default"
                )
        if {
            "scan_task_id",
            "effect_type",
        }.issubset(effect_columns) and not _has_unique_columns(
            inspector,
            "scan_effect_deliveries",
            ["scan_task_id", "effect_type"],
        ):
            issues.append("missing unique (scan_task_id,effect_type)")
        if "idempotency_key" in effect_columns and not _has_unique_columns(
            inspector,
            "scan_effect_deliveries",
            ["idempotency_key"],
        ):
            issues.append("missing unique idempotency_key")

    _validate_revision_111_fk(
        inspector,
        issues,
        table_name="pr_webhook_throttle_states",
        column_name="last_sast_discovery_task_id",
        expected_ondelete="SET NULL",
    )
    _validate_revision_111_fk(
        inspector,
        issues,
        table_name="scan_effect_deliveries",
        column_name="scan_task_id",
        expected_ondelete="CASCADE",
    )

    if issues:
        raise SASTPRWebhookRetestSchemaError(
            "migration 111 preflight: " + "; ".join(issues)
        )


def _is_zero_server_default(value) -> bool:
    normalized = (
        str(value or "")
        .lower()
        .replace("::integer", "")
        .replace("'", "")
        .replace('"', "")
        .replace("(", "")
        .replace(")", "")
        .strip()
    )
    return normalized == "0"


def _validate_revision_111_fk(
    inspector,
    issues,
    *,
    table_name: str,
    column_name: str,
    expected_ondelete: str,
) -> None:
    if not inspector.has_table(table_name):
        return
    columns = {
        column["name"] for column in inspector.get_columns(table_name)
    }
    if column_name not in columns:
        return
    matches = [
        foreign_key
        for foreign_key in inspector.get_foreign_keys(table_name)
        if foreign_key.get("constrained_columns") == [column_name]
    ]
    actual_ondelete = ""
    if len(matches) == 1:
        foreign_key = matches[0]
        actual_ondelete = str(
            (foreign_key.get("options") or {}).get("ondelete") or ""
        ).upper()
        valid_target = (
            foreign_key.get("referred_table") == "scan_tasks"
            and foreign_key.get("referred_columns") == ["id"]
        )
    else:
        valid_target = False
    if inspector.bind.dialect.name == "sqlite":
        pragma_statements = {
            "pr_webhook_throttle_states": (
                "PRAGMA foreign_key_list(pr_webhook_throttle_states)"
            ),
            "scan_effect_deliveries": (
                "PRAGMA foreign_key_list(scan_effect_deliveries)"
            ),
        }
        with inspector.bind.connect() as connection:
            pragma_rows = connection.exec_driver_sql(
                pragma_statements[table_name]
            ).all()
        pragma_match = next(
            (
                row
                for row in pragma_rows
                if row[3] == column_name
                and row[2] == "scan_tasks"
                and row[4] == "id"
            ),
            None,
        )
        if pragma_match is not None:
            valid_target = True
            actual_ondelete = str(pragma_match[6]).upper()
    if not valid_target or actual_ondelete != expected_ondelete:
        issues.append(
            f"invalid {column_name} ON DELETE {expected_ondelete}"
        )


def _assert_agent_scan_fp_memory_schema(engine):
    inspector = inspect(engine)
    if not inspector.has_table("agent_scan_targets"):
        return

    required_tables = {
        "agent_scan_fp_memories",
        "agent_scan_findings",
        "skill_patch_proposals",
    }
    missing_tables = sorted(
        table for table in required_tables if not inspector.has_table(table)
    )
    if missing_tables:
        raise AgentScanFpMemorySchemaError(
            "migration 078 preflight: missing tables "
            + ", ".join(missing_tables)
        )

    required_columns = {
        "agent_scan_fp_memories": {
            "id", "target_id", "target_type", "skill_id", "skill_key",
            "source", "rule_id", "category", "normalized_file_path",
            "finding_fingerprint", "matched_text_hash", "signature_hash",
            "signature_version", "title", "reason", "applies_when",
            "still_report_when", "source_task_id", "source_run_id",
            "source_finding_id", "created_by", "status", "deactivated_by",
            "deactivated_reason", "created_at", "updated_at",
            "deactivated_at", "last_matched_at", "match_count",
        },
        "agent_scan_findings": {
            "suppression_type",
            "suppressed_by_fp_memory_id",
            "suppression_metadata",
        },
        "skill_patch_proposals": {
            "proposal_scope",
            "agent_scan_fp_memory_id",
        },
    }
    for table_name, expected in required_columns.items():
        if not inspector.has_table(table_name):
            continue
        actual = {
            column["name"]
            for column in inspector.get_columns(table_name)
        }
        missing = sorted(expected - actual)
        if missing:
            raise AgentScanFpMemorySchemaError(
                "migration 078 preflight: "
                + table_name
                + " is missing "
                + ", ".join(missing)
            )

    columns_by_table = {
        table_name: {
            column["name"]: column
            for column in inspector.get_columns(table_name)
        }
        for table_name in required_columns
    }
    memory_columns = columns_by_table["agent_scan_fp_memories"]
    proposal_columns = columns_by_table["skill_patch_proposals"]

    # Runtime code depends on the full revision-078 shape, not only column
    # presence. SQLAlchemy type classes keep these checks portable across
    # SQLite's reflected names and PostgreSQL's dialect-specific types.
    column_contract = {
        "agent_scan_fp_memories": {
            # SQLite may reflect INTEGER PRIMARY KEY as nullable, so its
            # nullability is enforced by the PK constraint below.
            "id": (Integer, None, None),
            "target_id": (Integer, None, False),
            "target_type": (String, 20, False),
            "skill_id": (Integer, None, True),
            "skill_key": (String, 200, False),
            "source": (String, 20, False),
            "rule_id": (String, 100, True),
            "category": (String, 100, False),
            "normalized_file_path": (String, 1000, False),
            "finding_fingerprint": (String, 64, True),
            "matched_text_hash": (String, 64, True),
            "signature_hash": (String, 64, False),
            "signature_version": (Integer, None, False),
            "title": (String, 500, False),
            "reason": (Text, None, False),
            "applies_when": (JSON, None, True),
            "still_report_when": (JSON, None, True),
            "source_task_id": (Integer, None, True),
            "source_run_id": (Integer, None, True),
            "source_finding_id": (Integer, None, True),
            "created_by": (Integer, None, True),
            "status": (String, 20, False),
            "deactivated_by": (Integer, None, True),
            "deactivated_reason": (Text, None, True),
            "created_at": (DateTime, None, False),
            "updated_at": (DateTime, None, False),
            "deactivated_at": (DateTime, None, True),
            "last_matched_at": (DateTime, None, True),
            "match_count": (Integer, None, False),
        },
        "agent_scan_findings": {
            "suppression_type": (String, 40, True),
            "suppressed_by_fp_memory_id": (Integer, None, True),
            "suppression_metadata": (JSON, None, True),
        },
        "skill_patch_proposals": {
            "proposal_scope": (String, 20, False),
            "agent_scan_fp_memory_id": (Integer, None, True),
        },
    }
    for table_name, expected_columns in column_contract.items():
        for column_name, (type_class, length, nullable) in expected_columns.items():
            actual = columns_by_table[table_name][column_name]
            actual_type = actual.get("type")
            if not isinstance(actual_type, type_class) or (
                length is not None
                and getattr(actual_type, "length", None) != length
            ):
                raise AgentScanFpMemorySchemaError(
                    "migration 078 preflight: "
                    f"{table_name}.{column_name} type/length mismatch"
                )
            if nullable is not None and actual.get("nullable") is not nullable:
                raise AgentScanFpMemorySchemaError(
                    "migration 078 preflight: "
                    f"{table_name}.{column_name} nullable mismatch"
                )
    primary_key = inspector.get_pk_constraint("agent_scan_fp_memories")
    if primary_key.get("constrained_columns") != ["id"]:
        raise AgentScanFpMemorySchemaError(
            "migration 078 preflight: memory primary key must be id"
        )
    for table_name, column_name, expected in (
        ("agent_scan_fp_memories", "signature_version", "1"),
        ("agent_scan_fp_memories", "match_count", "0"),
        ("agent_scan_fp_memories", "status", "active"),
        ("skill_patch_proposals", "proposal_scope", "global_skill"),
    ):
        columns = memory_columns if table_name == "agent_scan_fp_memories" else proposal_columns
        default = str(columns[column_name].get("default") or "").lower()
        normalized_default = default.split("::", 1)[0].strip("() '\"")
        if normalized_default != expected:
            raise AgentScanFpMemorySchemaError(
                f"migration 078 preflight: {table_name}.{column_name} default"
            )

    if not _has_unique_columns(
        inspector,
        "agent_scan_fp_memories",
        ["target_id", "skill_key", "signature_version", "signature_hash"],
    ):
        raise AgentScanFpMemorySchemaError(
            "migration 078 preflight: logical signature uniqueness missing"
        )
    index_columns = {
        tuple(index.get("column_names") or ())
        for index in inspector.get_indexes("agent_scan_fp_memories")
    }
    for expected_index in (
        ("target_id",), ("skill_id",), ("skill_key",), ("status",),
        ("target_id", "skill_key", "status"),
    ):
        if expected_index not in index_columns:
            raise AgentScanFpMemorySchemaError(
                "migration 078 preflight: required index missing "
                + ",".join(expected_index)
            )
    for table_name, expected_index in (
        ("agent_scan_findings", ("suppressed_by_fp_memory_id",)),
        ("skill_patch_proposals", ("agent_scan_fp_memory_id",)),
    ):
        table_indexes = {
            tuple(index.get("column_names") or ())
            for index in inspector.get_indexes(table_name)
        }
        if expected_index not in table_indexes:
            raise AgentScanFpMemorySchemaError(
                "migration 078 preflight: required index missing "
                + table_name
                + "."
                + expected_index[0]
            )

    expected_fks = {
        ("agent_scan_fp_memories", "target_id"): ("agent_scan_targets", "id", "CASCADE"),
        ("agent_scan_fp_memories", "skill_id"): ("skill_mappings", "id", "SET NULL"),
        ("agent_scan_fp_memories", "source_task_id"): ("agent_scan_tasks", "id", "SET NULL"),
        ("agent_scan_fp_memories", "source_run_id"): ("agent_scan_task_runs", "id", "SET NULL"),
        ("agent_scan_fp_memories", "source_finding_id"): ("agent_scan_findings", "id", "SET NULL"),
        ("agent_scan_fp_memories", "created_by"): ("users", "id", "SET NULL"),
        ("agent_scan_fp_memories", "deactivated_by"): ("users", "id", "SET NULL"),
        ("agent_scan_findings", "suppressed_by_fp_memory_id"): ("agent_scan_fp_memories", "id", "SET NULL"),
        ("skill_patch_proposals", "agent_scan_fp_memory_id"): ("agent_scan_fp_memories", "id", "SET NULL"),
    }
    for (table_name, column_name), expected_fk in expected_fks.items():
        referred_table, referred_column, ondelete = expected_fk
        matches = [
            fk for fk in inspector.get_foreign_keys(table_name)
            if fk.get("constrained_columns") == [column_name]
        ]
        if not matches:
            raise AgentScanFpMemorySchemaError(
                f"migration 078 preflight: FK missing {table_name}.{column_name}"
            )
        fk = matches[0]
        actual_ondelete = str(
            (fk.get("options") or {}).get("ondelete") or ""
        ).upper()
        if engine.dialect.name == "sqlite":
            with engine.connect() as connection:
                pragma_rows = connection.execute(
                    text("PRAGMA foreign_key_list(" + table_name + ")")
                ).all()
            pragma_match = next(
                (
                    row for row in pragma_rows
                    if row[3] == column_name and row[2] == referred_table
                ),
                None,
            )
            if pragma_match is not None:
                actual_ondelete = str(pragma_match[6]).upper()
        if (
            fk.get("referred_table") != referred_table
            or fk.get("referred_columns") != [referred_column]
            or actual_ondelete != ondelete
        ):
            raise AgentScanFpMemorySchemaError(
                f"migration 078 preflight: invalid FK {table_name}.{column_name}"
            )


_HOT_PERFORMANCE_INDEXES = (
    ("idx_scan_findings_scan_task_id", "scan_findings", "scan_task_id"),
    ("idx_scan_findings_task_sev_fp", "scan_findings", "scan_task_id, severity, is_fp"),
    ("idx_scan_tasks_project_created", "scan_tasks", "project_id, created_at"),
    ("idx_scan_tasks_project_status", "scan_tasks", "project_id, status"),
    ("idx_project_members_user_id", "project_members", "user_id"),
    ("idx_project_members_project_user", "project_members", "project_id, user_id"),
    ("idx_sbom_components_sbom_id", "sbom_components", "sbom_id"),
    ("idx_dependency_edges_parent_id", "dependency_edges", "parent_id"),
    ("idx_dependency_edges_child_id", "dependency_edges", "child_id"),
    ("idx_src_reports_project_id", "src_reports", "project_id"),
    ("idx_src_report_findings_report_id", "src_report_findings", "report_id"),
    ("idx_src_periodic_exec_task_created", "src_periodic_executions", "task_id, created_at"),
    ("idx_audit_logs_action_res", "audit_logs", "action, resource_type, resource_id"),
)


def _ensure_hot_performance_indexes(engine):
    """Idempotently create missing hot FK/query indexes across existing tables."""
    existing_tables = set(inspect(engine).get_table_names())
    with engine.begin() as conn:
        for idx_name, table_name, cols in _HOT_PERFORMANCE_INDEXES:
            if table_name not in existing_tables:
                continue
            try:
                conn.execute(text(f"CREATE INDEX IF NOT EXISTS {idx_name} ON {table_name} ({cols})"))
            except Exception as exc:
                logger.debug("Skipping index %s on %s: %s", idx_name, table_name, exc)


def _run_versioned_migrations(engine):
    """Discover and run source or legacy-layout bytecode migrations with advisory locking.

    Tracks applied revisions in ``applied_startup_migrations`` so already-applied
    scripts are skipped on subsequent restarts and concurrent container starts
    do not race on DDL/backfills.
    """
    versions_dir = (
        Path(__file__).parent.parent.parent / "migrations" / "versions"
    )
    if not versions_dir.is_dir():
        _ensure_hot_performance_indexes(engine)
        return

    migrations_by_stem = {}
    for suffix in (".pyc", ".py"):
        for migration_file in versions_dir.glob("*" + suffix):
            if (
                migration_file.stem == "__init__"
                or migration_file.stem.startswith("_")
                or migration_file.name.startswith(".")
                or migration_file.name.startswith("._")
            ):
                continue
            migrations_by_stem[migration_file.stem] = migration_file
    migration_files = [
        migrations_by_stem[stem]
        for stem in sorted(migrations_by_stem)
    ]

    lock_conn = None
    is_pg = engine.dialect.name == "postgresql"
    try:
        if is_pg:
            lock_conn = engine.connect()
            lock_conn.execute(text("SELECT pg_advisory_lock(72819401)"))

        with engine.begin() as conn:
            conn.execute(text(
                "CREATE TABLE IF NOT EXISTS applied_startup_migrations ("
                "name VARCHAR(255) PRIMARY KEY, "
                "applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
            ))
            applied = {
                row[0]
                for row in conn.execute(text("SELECT name FROM applied_startup_migrations")).fetchall()
            }

        for mf in migration_files:
            if mf.stem in applied:
                continue
            try:
                spec = importlib.util.spec_from_file_location(f"migration_{mf.stem}", str(mf))
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                if hasattr(mod, "upgrade"):
                    if hasattr(mod, "engine"):
                        mod.engine = engine
                    mod.upgrade()
                    logger.info(f"Migration {mf.stem}: OK")
                with engine.begin() as conn:
                    conn.execute(
                        text("INSERT INTO applied_startup_migrations (name) VALUES (:name) ON CONFLICT (name) DO NOTHING"),
                        {"name": mf.stem},
                    )
            except Exception as e:
                error_message = str(e)
                is_missing_alembic_context = (
                    isinstance(e, NameError)
                    and error_message.startswith("Can't invoke function '")
                    and (
                        "proxy object has not yet been established for the Alembic "
                        "'Operations' class"
                    ) in error_message
                )
                if is_missing_alembic_context:
                    logger.debug(
                        "Migration %s: Alembic-only migration skipped "
                        "by startup runner",
                        mf.stem,
                    )
                    with engine.begin() as conn:
                        conn.execute(
                            text("INSERT INTO applied_startup_migrations (name) VALUES (:name) ON CONFLICT (name) DO NOTHING"),
                            {"name": mf.stem},
                        )
                    continue
                if "already exists" in str(e).lower() or "duplicate column" in str(e).lower():
                    logger.debug(f"Migration {mf.stem}: already applied")
                    with engine.begin() as conn:
                        conn.execute(
                            text("INSERT INTO applied_startup_migrations (name) VALUES (:name) ON CONFLICT (name) DO NOTHING"),
                            {"name": mf.stem},
                        )
                else:
                    logger.warning(f"Migration {mf.stem}: {e}")

        _ensure_hot_performance_indexes(engine)
    finally:
        if lock_conn is not None:
            try:
                lock_conn.execute(text("SELECT pg_advisory_unlock(72819401)"))
            except Exception:
                pass
            lock_conn.close()
