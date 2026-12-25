"""Add bounty scoring schema.

Revision ID: 072_bounty_scoring
Revises: 071_project_runtime_profiles
Create Date: 2026-06-17
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None

logger = logging.getLogger(__name__)

revision = "072_bounty_scoring"
down_revision = "071_project_runtime_profiles"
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


def _columns(conn, table_name: str) -> set[str]:
    inspector = inspect(conn)
    if not inspector.has_table(table_name):
        return set()
    return {column["name"] for column in inspector.get_columns(table_name)}


def _add_column(
    conn,
    table_name: str,
    column_name: str,
    column_sql: str,
) -> None:
    if column_name not in _columns(conn, table_name):
        conn.execute(text(
            f"ALTER TABLE {table_name} "
            f"ADD COLUMN {column_name} {column_sql}"
        ))


def _id_column_sql(dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "SERIAL PRIMARY KEY"
    if dialect_name == "sqlite":
        return "INTEGER PRIMARY KEY AUTOINCREMENT"
    return "INTEGER PRIMARY KEY"


def _bool_default(value: bool, dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "TRUE" if value else "FALSE"
    return "1" if value else "0"


def _now_default(dialect_name: str) -> str:
    if dialect_name == "postgresql":
        return "NOW()"
    return "CURRENT_TIMESTAMP"


def upgrade() -> None:
    with _migration_connection() as conn:
        dialect_name = conn.dialect.name
        now_default = _now_default(dialect_name)
        default_ai_enabled = _bool_default(True, dialect_name)
        tables = set(inspect(conn).get_table_names())

        if "bounty_scoring_rule_sets" not in tables:
            conn.execute(text(f"""
                CREATE TABLE bounty_scoring_rule_sets (
                    id {_id_column_sql(dialect_name)},
                    name VARCHAR(200) NOT NULL,
                    description TEXT,
                    status VARCHAR(20) DEFAULT 'draft',
                    created_by INTEGER REFERENCES users(id),
                    created_at TIMESTAMP DEFAULT {now_default},
                    updated_at TIMESTAMP DEFAULT {now_default}
                )
            """))
            tables.add("bounty_scoring_rule_sets")

        if "bounty_scoring_rule_versions" not in tables:
            conn.execute(text(f"""
                CREATE TABLE bounty_scoring_rule_versions (
                    id {_id_column_sql(dialect_name)},
                    rule_set_id INTEGER NOT NULL
                        REFERENCES bounty_scoring_rule_sets(id),
                    version_number INTEGER NOT NULL,
                    source_text TEXT NOT NULL,
                    parsed_draft_json TEXT,
                    structured_rules_json TEXT NOT NULL,
                    default_dedup_candidate_limit INTEGER DEFAULT 10,
                    default_dedup_ai_enabled BOOLEAN
                        DEFAULT {default_ai_enabled},
                    default_similarity_thresholds JSON,
                    status VARCHAR(20) DEFAULT 'draft',
                    created_by INTEGER REFERENCES users(id),
                    published_by INTEGER REFERENCES users(id),
                    created_at TIMESTAMP DEFAULT {now_default},
                    published_at TIMESTAMP
                )
            """))
            tables.add("bounty_scoring_rule_versions")

        if "bounty_scoring_rule_sets" in tables:
            _add_column(
                conn,
                "bounty_scoring_rule_sets",
                "current_version_id",
                "INTEGER REFERENCES bounty_scoring_rule_versions(id)",
            )

        if "bounty_evaluations" not in tables:
            conn.execute(text(f"""
                CREATE TABLE bounty_evaluations (
                    id {_id_column_sql(dialect_name)},
                    finding_id INTEGER NOT NULL
                        REFERENCES src_report_findings(id),
                    rule_version_id INTEGER NOT NULL
                        REFERENCES bounty_scoring_rule_versions(id),
                    status VARCHAR(20) DEFAULT 'pending',
                    eligibility_result VARCHAR(40),
                    recommended_severity VARCHAR(20),
                    severity_reason TEXT,
                    bounty_range_min NUMERIC(12, 2),
                    bounty_range_max NUMERIC(12, 2),
                    bounty_currency VARCHAR(10),
                    bounty_position VARCHAR(10),
                    recommended_bounty_amount NUMERIC(12, 2),
                    bounty_reason TEXT,
                    duplicate_result VARCHAR(40),
                    duplicate_confidence VARCHAR(20),
                    duplicate_of_finding_id INTEGER
                        REFERENCES src_report_findings(id),
                    duplicate_reason TEXT,
                    operator_reply TEXT,
                    evaluation_confidence VARCHAR(20),
                    prompt_version VARCHAR(40),
                    input_hash VARCHAR(64),
                    final_eligibility_result VARCHAR(40),
                    final_severity VARCHAR(20),
                    final_bounty_amount NUMERIC(12, 2),
                    final_operator_reply TEXT,
                    override_reason TEXT,
                    overridden_by INTEGER REFERENCES users(id),
                    overridden_at TIMESTAMP,
                    created_at TIMESTAMP DEFAULT {now_default},
                    evaluated_at TIMESTAMP
                )
            """))
            tables.add("bounty_evaluations")

        if "src_finding_dedup_profiles" not in tables:
            conn.execute(text(f"""
                CREATE TABLE src_finding_dedup_profiles (
                    id {_id_column_sql(dialect_name)},
                    finding_id INTEGER NOT NULL UNIQUE
                        REFERENCES src_report_findings(id),
                    project_id INTEGER REFERENCES projects(id),
                    rule_scope_key VARCHAR(300),
                    asset_host VARCHAR(300),
                    normalized_path TEXT,
                    normalized_endpoint TEXT,
                    method VARCHAR(20),
                    parameter_names JSON,
                    vuln_type VARCHAR(100),
                    business_object VARCHAR(200),
                    evidence_markers JSON,
                    payload_markers JSON,
                    root_cause_hint TEXT,
                    dedup_summary TEXT,
                    deterministic_fingerprint VARCHAR(64),
                    instance_key TEXT,
                    embedding_model VARCHAR(100),
                    embedding_vector JSON,
                    profile_hash VARCHAR(64) NOT NULL,
                    created_at TIMESTAMP DEFAULT {now_default},
                    updated_at TIMESTAMP DEFAULT {now_default}
                )
            """))
            tables.add("src_finding_dedup_profiles")

        if "projects" in tables:
            _add_column(
                conn,
                "projects",
                "bounty_rule_version_id",
                "INTEGER REFERENCES bounty_scoring_rule_versions(id)",
            )

        if "src_reports" in tables:
            _add_column(conn, "src_reports", "external_title", "VARCHAR(500)")
            _add_column(conn, "src_reports", "external_url", "TEXT")
            _add_column(
                conn,
                "src_reports",
                "submitter_handle",
                "VARCHAR(200)",
            )
            _add_column(conn, "src_reports", "submitted_at", "TIMESTAMP")
            _add_column(
                conn,
                "src_reports",
                "bounty_rule_version_id",
                "INTEGER REFERENCES bounty_scoring_rule_versions(id)",
            )

        if "src_report_findings" in tables:
            _add_column(
                conn,
                "src_report_findings",
                "external_finding_id",
                "VARCHAR(300)",
            )
            _add_column(
                conn,
                "src_report_findings",
                "external_finding_url",
                "TEXT",
            )
            _add_column(
                conn,
                "src_report_findings",
                "bounty_rule_version_id",
                "INTEGER REFERENCES bounty_scoring_rule_versions(id)",
            )
            _add_column(
                conn,
                "src_report_findings",
                "latest_bounty_evaluation_id",
                "INTEGER REFERENCES bounty_evaluations(id)",
            )

        if "src_periodic_tasks" in tables:
            _add_column(
                conn,
                "src_periodic_tasks",
                "bounty_rule_version_id",
                "INTEGER REFERENCES bounty_scoring_rule_versions(id)",
            )
            _add_column(
                conn,
                "src_periodic_tasks",
                "dedup_candidate_limit_override",
                "INTEGER",
            )

        _create_indexes(conn)

    logger.info("Migration 072: added bounty scoring schema")


def _create_indexes(conn) -> None:
    for statement in (
        "CREATE INDEX IF NOT EXISTS "
        "ix_bounty_scoring_rule_versions_rule_set_id "
        "ON bounty_scoring_rule_versions (rule_set_id)",
        "CREATE INDEX IF NOT EXISTS ix_bounty_evaluations_finding_id "
        "ON bounty_evaluations (finding_id)",
        "CREATE INDEX IF NOT EXISTS ix_bounty_evaluations_rule_version_id "
        "ON bounty_evaluations (rule_version_id)",
        "CREATE INDEX IF NOT EXISTS ix_bounty_evaluations_input_hash "
        "ON bounty_evaluations (input_hash)",
        "CREATE INDEX IF NOT EXISTS "
        "ix_src_finding_dedup_profiles_finding_id "
        "ON src_finding_dedup_profiles (finding_id)",
        "CREATE INDEX IF NOT EXISTS "
        "ix_src_finding_dedup_profiles_project_id "
        "ON src_finding_dedup_profiles (project_id)",
        "CREATE INDEX IF NOT EXISTS "
        "ix_src_finding_dedup_profiles_rule_scope_key "
        "ON src_finding_dedup_profiles (rule_scope_key)",
        "CREATE INDEX IF NOT EXISTS "
        "ix_src_finding_dedup_profiles_asset_host "
        "ON src_finding_dedup_profiles (asset_host)",
        "CREATE INDEX IF NOT EXISTS "
        "ix_src_finding_dedup_profiles_vuln_type "
        "ON src_finding_dedup_profiles (vuln_type)",
        "CREATE INDEX IF NOT EXISTS "
        "ix_src_finding_dedup_profiles_deterministic_fingerprint "
        "ON src_finding_dedup_profiles (deterministic_fingerprint)",
        "CREATE INDEX IF NOT EXISTS "
        "ix_src_finding_dedup_profiles_profile_hash "
        "ON src_finding_dedup_profiles (profile_hash)",
    ):
        conn.execute(text(statement))


def downgrade() -> None:
    with _migration_connection() as conn:
        for table_name in (
            "src_finding_dedup_profiles",
            "bounty_evaluations",
            "bounty_scoring_rule_versions",
            "bounty_scoring_rule_sets",
        ):
            try:
                conn.execute(text(f"DROP TABLE IF EXISTS {table_name}"))
            except Exception as exc:  # pragma: no cover
                logger.warning("Could not drop %s: %s", table_name, exc)

    logger.info("Migration 072: removed bounty scoring tables")
