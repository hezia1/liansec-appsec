"""Converge ambiguous legacy revisions and add group-level GRC delivery.

Revision ID: 112_grc_integration
Revises: 045_finding_fp_source, 062_src_periodic_task_id,
         111_sast_pr_webhook_retest_anchor, 110_vulnmaster_sso_codes
Create Date: 2026-08-26
"""

from contextlib import contextmanager

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

try:
    from alembic import op
except Exception:  # pragma: no cover - direct startup runner fallback
    op = None

try:
    from backend.core.database import engine as _database_engine
except Exception:  # pragma: no cover - isolated Alembic import fallback
    _database_engine = None

from backend.db.migrations import (
    GRC_NON_NULL_COLUMNS,
    GRC_REQUIRED_COLUMNS,
    GRC_SERVER_DEFAULT_COLUMNS,
)


engine = _database_engine

revision = "112_grc_integration"
down_revision = (
    "045_finding_fp_source",
    "062_src_periodic_task_id",
    "111_sast_pr_webhook_retest_anchor",
    "110_vulnmaster_sso_codes",
)
branch_labels = None
depends_on = None


DIAGNOSTIC_INDEXES = (
    ("ix_scan_diagnostic_events_project_id", "project_id"),
    ("ix_scan_diagnostic_events_owner_user_id", "owner_user_id"),
    ("ix_scan_diagnostic_events_task_type", "task_type"),
    ("ix_scan_diagnostic_events_task_id", "task_id"),
    ("ix_scan_diagnostic_events_stage", "stage"),
    ("ix_scan_diagnostic_events_level", "level"),
    ("ix_scan_diagnostic_events_created_at", "created_at"),
    (
        "ix_scan_diag_project_task_created",
        "project_id, task_type, task_id, created_at",
    ),
    (
        "ix_scan_diag_owner_task_created",
        "owner_user_id, task_type, task_id, created_at",
    ),
    ("ix_scan_diag_task_stage", "task_type, task_id, stage"),
    ("ix_scan_diag_level_created", "level, created_at"),
)

LICENSE_INDEXES = (
    ("licenses", "ix_licenses_license_id", "license_id", True),
    (
        "license_entitlements",
        "ux_license_entitlements_row_module",
        "license_row_id, module",
        True,
    ),
    (
        "license_entitlements",
        "ix_license_entitlements_license_row_id",
        "license_row_id",
        False,
    ),
    (
        "license_entitlements",
        "ix_license_entitlements_external_license_id",
        "external_license_id",
        False,
    ),
    (
        "license_entitlements",
        "ix_license_entitlements_module",
        "module",
        False,
    ),
    (
        "license_usage_ledger",
        "ix_license_usage_ledger_license_row_id",
        "license_row_id",
        False,
    ),
    (
        "license_usage_ledger",
        "ix_license_usage_ledger_external_license_id",
        "external_license_id",
        False,
    ),
    (
        "license_usage_ledger",
        "ix_license_usage_ledger_module",
        "module",
        False,
    ),
    (
        "license_usage_ledger",
        "ix_license_usage_ledger_reason",
        "reason",
        False,
    ),
    (
        "license_usage_ledger",
        "ix_license_usage_ledger_task_type",
        "task_type",
        False,
    ),
    (
        "license_usage_ledger",
        "ix_license_usage_ledger_task_id",
        "task_id",
        False,
    ),
    (
        "license_usage_ledger",
        "ix_license_usage_ledger_project_id",
        "project_id",
        False,
    ),
    (
        "license_usage_ledger",
        "ix_license_usage_ledger_group_id",
        "group_id",
        False,
    ),
    (
        "license_usage_ledger",
        "ix_license_usage_ledger_request_id",
        "request_id",
        False,
    ),
    (
        "license_usage_ledger",
        "ix_license_usage_ledger_created_at",
        "created_at",
        False,
    ),
)


def _migration_bind():
    if op is not None:
        try:
            context = op.get_context()
        except (AttributeError, NameError, RuntimeError):
            # The startup direct runner imports this module without installing
            # Alembic's operations proxy and injects ``engine`` below.
            context = None
        if context is not None:
            if bool(getattr(context, "as_sql", False)):
                raise RuntimeError(
                    "migration 112 requires an online Alembic bind"
                )
            bind = op.get_bind()
            if bind is None:
                raise RuntimeError(
                    "migration 112 has no Alembic database bind"
                )
            return bind
    if engine is not None:
        return engine
    raise RuntimeError("migration 112 has no database bind")


@contextmanager
def _connection(bind):
    if isinstance(bind, Engine):
        with bind.begin() as connection:
            yield connection
    else:
        yield bind


def _pk_sql(dialect_name):
    if dialect_name == "sqlite":
        return "INTEGER PRIMARY KEY AUTOINCREMENT"
    return "SERIAL PRIMARY KEY"


def _bool_default(dialect_name):
    return "0" if dialect_name == "sqlite" else "false"


def _now_default(dialect_name):
    return "CURRENT_TIMESTAMP" if dialect_name == "sqlite" else "now()"


def _columns(bind, table_name):
    inspector = inspect(bind)
    if not inspector.has_table(table_name):
        return set()
    return {column["name"] for column in inspector.get_columns(table_name)}


def _add_columns(bind, table_name, definitions):
    if not inspect(bind).has_table(table_name):
        return
    with _connection(bind) as connection:
        existing = _columns(connection, table_name)
        for column_name, column_sql in definitions:
            if column_name not in existing:
                connection.execute(
                    text(
                        f"ALTER TABLE {table_name} ADD COLUMN "
                        f"{column_name} {column_sql}"
                    )
                )
                existing.add(column_name)


def _create_index(bind, table_name, index_name, columns, unique=False):
    inspector = inspect(bind)
    if not inspector.has_table(table_name):
        return
    if index_name in {
        index["name"] for index in inspector.get_indexes(table_name)
    }:
        return
    unique_sql = "UNIQUE " if unique else ""
    with _connection(bind) as connection:
        connection.execute(
            text(
                f"CREATE {unique_sql}INDEX {index_name} "
                f"ON {table_name} ({columns})"
            )
        )


def _create_legacy_tables(bind):
    dialect_name = bind.dialect.name
    pk_sql = _pk_sql(dialect_name)
    bool_default = _bool_default(dialect_name)
    now_default = _now_default(dialect_name)
    inspector = inspect(bind)
    with _connection(bind) as connection:
        if not inspector.has_table("scan_diagnostic_events"):
            connection.execute(text(f"""
                CREATE TABLE scan_diagnostic_events (
                    id {pk_sql},
                    project_id INTEGER REFERENCES projects(id),
                    owner_user_id INTEGER REFERENCES users(id),
                    task_type VARCHAR(30) NOT NULL,
                    task_id INTEGER NOT NULL,
                    stage VARCHAR(80) NOT NULL,
                    tool VARCHAR(80) NOT NULL,
                    level VARCHAR(20) NOT NULL DEFAULT 'info',
                    message VARCHAR(500) NOT NULL,
                    data_json TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT {now_default}
                )
            """))
        if not inspector.has_table("src_periodic_tasks"):
            connection.execute(text(f"""
                CREATE TABLE src_periodic_tasks (
                    id {pk_sql},
                    project_id INTEGER REFERENCES projects(id),
                    name VARCHAR(200) NOT NULL,
                    description TEXT,
                    skill_md_path VARCHAR(500),
                    skill_md_raw TEXT,
                    schedule_type VARCHAR(20) DEFAULT 'daily',
                    cron_expression VARCHAR(100),
                    time_window_start VARCHAR(5),
                    time_window_end VARCHAR(5),
                    auto_verify BOOLEAN DEFAULT {
                        "1" if dialect_name == "sqlite" else "true"
                    },
                    webhook_type VARCHAR(20),
                    webhook_url VARCHAR(500),
                    status VARCHAR(20) DEFAULT 'active',
                    locked BOOLEAN DEFAULT {bool_default},
                    created_by INTEGER REFERENCES users(id),
                    created_at TIMESTAMP DEFAULT {now_default},
                    updated_at TIMESTAMP DEFAULT {now_default}
                )
            """))
        if not inspect(connection).has_table("src_periodic_executions"):
            connection.execute(text(f"""
                CREATE TABLE src_periodic_executions (
                    id {pk_sql},
                    task_id INTEGER NOT NULL REFERENCES src_periodic_tasks(id),
                    status VARCHAR(30) DEFAULT 'pending',
                    phase VARCHAR(30),
                    reports_fetched INTEGER DEFAULT 0,
                    findings_parsed INTEGER DEFAULT 0,
                    findings_verified INTEGER DEFAULT 0,
                    findings_valid INTEGER DEFAULT 0,
                    findings_false_positive INTEGER DEFAULT 0,
                    findings_unsupported INTEGER DEFAULT 0,
                    findings_submitted INTEGER DEFAULT 0,
                    notification_sent BOOLEAN DEFAULT {bool_default},
                    notification_status VARCHAR(20),
                    error_message TEXT,
                    started_at TIMESTAMP DEFAULT {now_default},
                    completed_at TIMESTAMP,
                    created_at TIMESTAMP DEFAULT {now_default}
                )
            """))
        if not inspector.has_table("license_entitlements"):
            connection.execute(text(f"""
                CREATE TABLE license_entitlements (
                    id {pk_sql},
                    license_row_id INTEGER NOT NULL REFERENCES licenses(id),
                    external_license_id VARCHAR(120) NOT NULL,
                    module VARCHAR(40) NOT NULL,
                    enabled BOOLEAN NOT NULL DEFAULT {bool_default},
                    quota_limit INTEGER,
                    period_starts_at TIMESTAMP NOT NULL,
                    period_ends_at TIMESTAMP NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT {now_default}
                )
            """))
        if not inspector.has_table("license_usage_ledger"):
            connection.execute(text(f"""
                CREATE TABLE license_usage_ledger (
                    id {pk_sql},
                    license_row_id INTEGER NOT NULL REFERENCES licenses(id),
                    external_license_id VARCHAR(120) NOT NULL,
                    module VARCHAR(40) NOT NULL,
                    delta INTEGER NOT NULL,
                    reason VARCHAR(40) NOT NULL,
                    task_type VARCHAR(40),
                    task_id INTEGER,
                    project_id INTEGER REFERENCES projects(id),
                    group_id INTEGER REFERENCES project_groups(id),
                    request_id VARCHAR(120),
                    metadata_json TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT {now_default},
                    created_by INTEGER REFERENCES users(id)
                )
            """))


def _reconcile_ambiguous_legacy_revisions(bind):
    """Idempotently enforce both physical schemas behind each old ID."""
    dialect_name = bind.dialect.name
    bool_default = _bool_default(dialect_name)
    now_default = _now_default(dialect_name)
    _create_legacy_tables(bind)

    column_contracts = {
        "projects": (
            ("deploy_verified_commit", "TEXT"),
            ("deploy_method", "TEXT"),
        ),
        "scan_findings": (("fp_source", "VARCHAR(20)"),),
        "project_vulnerabilities": (("fp_source", "VARCHAR(20)"),),
        "scan_diagnostic_events": (
            ("project_id", "INTEGER REFERENCES projects(id)"),
            ("owner_user_id", "INTEGER REFERENCES users(id)"),
            ("task_type", "VARCHAR(30)"),
            ("task_id", "INTEGER"),
            ("stage", "VARCHAR(80)"),
            ("tool", "VARCHAR(80)"),
            ("level", "VARCHAR(20) DEFAULT 'info'"),
            ("message", "VARCHAR(500)"),
            ("data_json", "TEXT"),
            ("created_at", f"TIMESTAMP DEFAULT {now_default}"),
        ),
        "src_periodic_tasks": (
            ("project_id", "INTEGER REFERENCES projects(id)"),
            ("name", "VARCHAR(200)"),
            ("description", "TEXT"),
            ("skill_md_path", "VARCHAR(500)"),
            ("skill_md_raw", "TEXT"),
            ("schedule_type", "VARCHAR(20) DEFAULT 'daily'"),
            ("cron_expression", "VARCHAR(100)"),
            ("time_window_start", "VARCHAR(5)"),
            ("time_window_end", "VARCHAR(5)"),
            (
                "auto_verify",
                "BOOLEAN DEFAULT "
                f"{'1' if dialect_name == 'sqlite' else 'true'}",
            ),
            ("webhook_type", "VARCHAR(20)"),
            ("webhook_url", "VARCHAR(500)"),
            ("status", "VARCHAR(20) DEFAULT 'active'"),
            ("locked", f"BOOLEAN DEFAULT {bool_default}"),
            ("created_by", "INTEGER REFERENCES users(id)"),
            ("created_at", f"TIMESTAMP DEFAULT {now_default}"),
            ("updated_at", f"TIMESTAMP DEFAULT {now_default}"),
            ("last_fetched_at", "TIMESTAMP"),
            ("total_reports_processed", "INTEGER DEFAULT 0"),
        ),
        "src_periodic_executions": (
            (
                "task_id",
                "INTEGER NOT NULL REFERENCES src_periodic_tasks(id)",
            ),
            ("status", "VARCHAR(30) DEFAULT 'pending'"),
            ("phase", "VARCHAR(30)"),
            ("reports_fetched", "INTEGER DEFAULT 0"),
            ("findings_parsed", "INTEGER DEFAULT 0"),
            ("findings_verified", "INTEGER DEFAULT 0"),
            ("findings_valid", "INTEGER DEFAULT 0"),
            ("findings_false_positive", "INTEGER DEFAULT 0"),
            ("findings_unsupported", "INTEGER DEFAULT 0"),
            ("findings_submitted", "INTEGER DEFAULT 0"),
            ("notification_sent", f"BOOLEAN DEFAULT {bool_default}"),
            ("notification_status", "VARCHAR(20)"),
            ("error_message", "TEXT"),
            ("started_at", f"TIMESTAMP DEFAULT {now_default}"),
            ("completed_at", "TIMESTAMP"),
            ("created_at", f"TIMESTAMP DEFAULT {now_default}"),
            ("execution_number", "INTEGER DEFAULT 0"),
        ),
        "src_report_findings": (
            (
                "periodic_execution_id",
                "INTEGER REFERENCES src_periodic_executions(id)",
            ),
            ("periodic_status", "VARCHAR(30)"),
            ("periodic_result", "VARCHAR(30)"),
            ("needs_credential", f"BOOLEAN DEFAULT {bool_default}"),
            ("credential_data", "JSON"),
        ),
        "licenses": (
            ("license_id", "VARCHAR(120)"),
            ("license_mode", "VARCHAR(20) NOT NULL DEFAULT 'reset'"),
            ("payload_json", "TEXT"),
            ("activated_by", "INTEGER"),
            ("replaces_license_id", "VARCHAR(120)"),
        ),
        "license_entitlements": (
            ("license_row_id", "INTEGER REFERENCES licenses(id)"),
            ("external_license_id", "VARCHAR(120)"),
            ("module", "VARCHAR(40)"),
            ("enabled", f"BOOLEAN DEFAULT {bool_default}"),
            ("quota_limit", "INTEGER"),
            ("period_starts_at", "TIMESTAMP"),
            ("period_ends_at", "TIMESTAMP"),
            ("created_at", f"TIMESTAMP DEFAULT {now_default}"),
        ),
        "license_usage_ledger": (
            ("license_row_id", "INTEGER REFERENCES licenses(id)"),
            ("external_license_id", "VARCHAR(120)"),
            ("module", "VARCHAR(40)"),
            ("delta", "INTEGER"),
            ("reason", "VARCHAR(40)"),
            ("task_type", "VARCHAR(40)"),
            ("task_id", "INTEGER"),
            ("project_id", "INTEGER REFERENCES projects(id)"),
            ("group_id", "INTEGER REFERENCES project_groups(id)"),
            ("request_id", "VARCHAR(120)"),
            ("metadata_json", "TEXT"),
            ("created_at", f"TIMESTAMP DEFAULT {now_default}"),
            ("created_by", "INTEGER REFERENCES users(id)"),
        ),
        "sbom_components": (
            ("resolved_by", "VARCHAR(40)"),
            ("metadata_confidence", "VARCHAR(20)"),
            ("version_source", "VARCHAR(40)"),
            ("version_is_dynamic", f"BOOLEAN DEFAULT {bool_default}"),
            ("resolver_warnings", "TEXT"),
        ),
        "dependency_edges": (
            ("relation_source", "VARCHAR(40)"),
            ("resolver_warnings", "TEXT"),
        ),
        "src_reports": (
            (
                "periodic_task_id",
                "INTEGER REFERENCES src_periodic_tasks(id)",
            ),
        ),
    }
    for table_name, definitions in column_contracts.items():
        _add_columns(bind, table_name, definitions)

    for index_name, columns in DIAGNOSTIC_INDEXES:
        _create_index(bind, "scan_diagnostic_events", index_name, columns)
    for table_name, index_name, columns, unique in LICENSE_INDEXES:
        _create_index(bind, table_name, index_name, columns, unique)

    with _connection(bind) as connection:
        if "dockerfile_content" in _columns(connection, "projects"):
            connection.execute(text(
                "UPDATE projects SET deploy_method = 'ai_generated' "
                "WHERE dockerfile_content IS NOT NULL "
                "AND deploy_method IS NULL"
            ))
        for table_name in ("scan_findings", "project_vulnerabilities"):
            if inspect(connection).has_table(table_name):
                connection.execute(text(
                    f"UPDATE {table_name} SET fp_source = 'unknown' "
                    "WHERE is_fp = true AND fp_source IS NULL"
                ))


def _create_grc_tables(bind):
    from backend.db.models import (
        GRCCallbackAttempt,
        GRCCallbackDelivery,
        ProjectGRCIntegration,
    )

    tables = (
        ProjectGRCIntegration.__table__,
        GRCCallbackDelivery.__table__,
        GRCCallbackAttempt.__table__,
    )
    if isinstance(bind, Engine):
        ProjectGRCIntegration.metadata.create_all(bind, tables=tables)
    else:
        ProjectGRCIntegration.metadata.create_all(bind, tables=tables)


def _reconcile_grc_defaults(bind):
    if bind.dialect.name != "postgresql":
        return
    defaults = {
        "project_grc_integrations": {
            "enabled": "false",
            "allow_private_network": "false",
            "created_at": "now()",
            "updated_at": "now()",
        },
        "grc_callback_deliveries": {
            "allow_private_network": "false",
            "status": "'waiting'",
            "attempt_count": "0",
            "created_at": "now()",
            "updated_at": "now()",
        },
        "grc_callback_attempts": {"success": "false"},
    }
    with _connection(bind) as connection:
        inspector = inspect(connection)
        for table_name, expected in defaults.items():
            if not inspector.has_table(table_name):
                continue
            columns = {
                column["name"]: column
                for column in inspector.get_columns(table_name)
            }
            for column_name, default_sql in expected.items():
                if columns[column_name].get("default") is None:
                    connection.execute(text(
                        f"ALTER TABLE {table_name} ALTER COLUMN {column_name} "
                        f"SET DEFAULT {default_sql}"
                    ))


def upgrade():
    bind = _migration_bind()
    _reconcile_ambiguous_legacy_revisions(bind)
    _create_grc_tables(bind)
    _reconcile_grc_defaults(bind)


def downgrade():
    bind = _migration_bind()
    with _connection(bind) as connection:
        connection.execute(text("DROP TABLE IF EXISTS grc_callback_attempts"))
        connection.execute(
            text("DROP TABLE IF EXISTS grc_callback_deliveries")
        )
        connection.execute(
            text("DROP TABLE IF EXISTS project_grc_integrations")
        )


__all__ = (
    "GRC_NON_NULL_COLUMNS",
    "GRC_REQUIRED_COLUMNS",
    "GRC_SERVER_DEFAULT_COLUMNS",
    "_reconcile_ambiguous_legacy_revisions",
    "upgrade",
)
