"""Add SRC report integration fact schema and action guards.

Revision ID: 077_src_report_feature_integration
Revises: 076_agent_scan_risk_profile
Create Date: 2026-07-17
"""

import logging
from contextlib import contextmanager

from sqlalchemy import inspect, text

try:
    from alembic import op
except Exception:  # pragma: no cover - used by legacy startup runner
    op = None


revision = "077_src_report_feature_integration"
down_revision = "076_agent_scan_risk_profile"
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


def _row_count(conn, table_name: str) -> int:
    allowed_tables = {"project_facts", "project_fact_edges"}
    if table_name not in allowed_tables:
        raise ValueError("Unsupported migration table")
    count = conn.execute(text("SELECT COUNT(*) FROM " + table_name)).scalar()
    return int(count or 0)


def _bool_false(dialect_name: str) -> str:
    return "FALSE" if dialect_name == "postgresql" else "0"


def _now_default(dialect_name: str) -> str:
    return "NOW()" if dialect_name == "postgresql" else "CURRENT_TIMESTAMP"


def _create_project_facts(conn) -> None:
    false_sql = _bool_false(conn.dialect.name)
    now_sql = _now_default(conn.dialect.name)
    conn.execute(
        text(
            "CREATE TABLE project_facts ("
            "id VARCHAR(36) PRIMARY KEY, "
            "project_id INTEGER NOT NULL, "
            "fact_key VARCHAR(255) NOT NULL, "
            "category VARCHAR(32) NOT NULL DEFAULT 'note', "
            "summary VARCHAR(500), "
            "body TEXT, "
            "confidence VARCHAR(32) NOT NULL DEFAULT 'tentative', "
            "pinned BOOLEAN NOT NULL DEFAULT "
            + false_sql
            + ", related_vulnerability_id INTEGER, "
            "created_at TIMESTAMP NOT NULL DEFAULT "
            + now_sql
            + ", updated_at TIMESTAMP NOT NULL DEFAULT "
            + now_sql
            + ", CONSTRAINT uq_project_facts_project_key "
            "UNIQUE (project_id, fact_key), "
            "CONSTRAINT fk_project_facts_project FOREIGN KEY (project_id) "
            "REFERENCES projects(id) ON DELETE CASCADE, "
            "CONSTRAINT fk_project_facts_related_vulnerability "
            "FOREIGN KEY (project_id, related_vulnerability_id) "
            "REFERENCES project_vulnerabilities(project_id, id) "
            "ON DELETE CASCADE)"
        )
    )


def _create_project_fact_edges(conn) -> None:
    now_sql = _now_default(conn.dialect.name)
    conn.execute(
        text(
            "CREATE TABLE project_fact_edges ("
            "id VARCHAR(36) PRIMARY KEY, "
            "project_id INTEGER NOT NULL, "
            "source_fact_key VARCHAR(255) NOT NULL, "
            "target_fact_key VARCHAR(255) NOT NULL, "
            "edge_type VARCHAR(32) NOT NULL DEFAULT 'leads_to', "
            "confidence VARCHAR(32) NOT NULL DEFAULT 'confirmed', "
            "created_at TIMESTAMP NOT NULL DEFAULT "
            + now_sql
            + ", updated_at TIMESTAMP NOT NULL DEFAULT "
            + now_sql
            + ", CONSTRAINT uq_project_fact_edges_identity UNIQUE "
            "(project_id, source_fact_key, target_fact_key, edge_type), "
            "CONSTRAINT fk_project_fact_edges_project "
            "FOREIGN KEY (project_id) "
            "REFERENCES projects(id) ON DELETE CASCADE, "
            "CONSTRAINT fk_project_fact_edges_source "
            "FOREIGN KEY (project_id, source_fact_key) "
            "REFERENCES project_facts(project_id, fact_key) "
            "ON DELETE CASCADE, "
            "CONSTRAINT fk_project_fact_edges_target "
            "FOREIGN KEY (project_id, target_fact_key) "
            "REFERENCES project_facts(project_id, fact_key) ON DELETE CASCADE)"
        )
    )


def _has_unique_columns(conn, table_name: str, columns: list[str]) -> bool:
    expected = tuple(columns)
    inspector = inspect(conn)
    constraints = inspector.get_unique_constraints(table_name)
    indexes = inspector.get_indexes(table_name)
    return any(
        tuple(item.get("column_names") or ()) == expected
        for item in constraints
    ) or any(
        item.get("unique")
        and tuple(item.get("column_names") or ()) == expected
        for item in indexes
    )


def _has_foreign_key(
    conn,
    table_name: str,
    constrained_columns: list[str],
    referred_table: str,
    referred_columns: list[str],
    ondelete: str,
) -> bool:
    expected_columns = tuple(constrained_columns)
    expected_referred = tuple(referred_columns)
    for foreign_key in inspect(conn).get_foreign_keys(table_name):
        options = foreign_key.get("options") or {}
        if (
            tuple(foreign_key.get("constrained_columns") or ())
            == expected_columns
            and foreign_key.get("referred_table") == referred_table
            and tuple(foreign_key.get("referred_columns") or ())
            == expected_referred
            and str(options.get("ondelete") or "").upper() == ondelete
        ):
            return True
    return False


def _ensure_vulnerability_composite_identity(conn) -> None:
    if not _has_table(conn, "project_vulnerabilities"):
        raise RuntimeError(
            "Migration 077 requires the project_vulnerabilities ancestor table"
        )
    if not _has_unique_columns(
        conn,
        "project_vulnerabilities",
        ["project_id", "id"],
    ):
        conn.execute(text(
            "CREATE UNIQUE INDEX uq_project_vulnerabilities_project_id_id "
            "ON project_vulnerabilities (project_id, id)"
        ))


def _fact_schema_is_complete(conn) -> bool:
    required = {
        "id",
        "project_id",
        "fact_key",
        "category",
        "summary",
        "body",
        "confidence",
        "pinned",
        "related_vulnerability_id",
        "created_at",
        "updated_at",
    }
    return (
        required <= _columns(conn, "project_facts")
        and _has_unique_columns(
            conn,
            "project_facts",
            ["project_id", "fact_key"],
        )
        and _has_foreign_key(
            conn,
            "project_facts",
            ["project_id"],
            "projects",
            ["id"],
            "CASCADE",
        )
        and _has_foreign_key(
            conn,
            "project_facts",
            ["project_id", "related_vulnerability_id"],
            "project_vulnerabilities",
            ["project_id", "id"],
            "CASCADE",
        )
    )


def _edge_schema_is_complete(conn) -> bool:
    required = {
        "id",
        "project_id",
        "source_fact_key",
        "target_fact_key",
        "edge_type",
        "confidence",
        "created_at",
        "updated_at",
    }
    return (
        required <= _columns(conn, "project_fact_edges")
        and _has_unique_columns(
            conn,
            "project_fact_edges",
            ["project_id", "source_fact_key", "target_fact_key", "edge_type"],
        )
        and _has_foreign_key(
            conn,
            "project_fact_edges",
            ["project_id"],
            "projects",
            ["id"],
            "CASCADE",
        )
        and _has_foreign_key(
            conn,
            "project_fact_edges",
            ["project_id", "source_fact_key"],
            "project_facts",
            ["project_id", "fact_key"],
            "CASCADE",
        )
        and _has_foreign_key(
            conn,
            "project_fact_edges",
            ["project_id", "target_fact_key"],
            "project_facts",
            ["project_id", "fact_key"],
            "CASCADE",
        )
    )


def _drop_empty_partial_fact_schema(conn) -> None:
    edge_partial = (
        _has_table(conn, "project_fact_edges")
        and not _edge_schema_is_complete(conn)
    )
    fact_partial = (
        _has_table(conn, "project_facts")
        and not _fact_schema_is_complete(conn)
    )
    if not edge_partial and not fact_partial:
        return

    for table_name in ("project_fact_edges", "project_facts"):
        if _has_table(conn, table_name) and _row_count(conn, table_name):
            raise RuntimeError(
                "Migration 077 found a non-empty partial ProjectFacts schema; "
                "manual reconciliation is required"
            )
    if _has_table(conn, "project_fact_edges"):
        conn.execute(text("DROP TABLE project_fact_edges"))
    if _has_table(conn, "project_facts"):
        conn.execute(text("DROP TABLE project_facts"))


def _create_index(
    conn,
    table_name: str,
    index_name: str,
    columns: str,
) -> None:
    if not _has_table(conn, table_name):
        return
    indexes = {item["name"] for item in inspect(conn).get_indexes(table_name)}
    if index_name not in indexes:
        conn.execute(
            text(
                "CREATE INDEX "
                + index_name
                + " ON "
                + table_name
                + " ("
                + columns
                + ")"
            )
        )


def _ensure_fact_schema(conn) -> None:
    _ensure_vulnerability_composite_identity(conn)
    _drop_empty_partial_fact_schema(conn)
    if not _has_table(conn, "project_facts"):
        _create_project_facts(conn)
    if not _has_table(conn, "project_fact_edges"):
        _create_project_fact_edges(conn)

    _create_index(
        conn,
        "project_facts",
        "ix_project_facts_project_id",
        "project_id",
    )
    _create_index(
        conn,
        "project_facts",
        "ix_project_facts_category",
        "category",
    )
    _create_index(
        conn,
        "project_facts",
        "ix_project_facts_confidence",
        "confidence",
    )
    _create_index(
        conn,
        "project_facts",
        "ix_project_facts_related_vulnerability_id",
        "related_vulnerability_id",
    )
    _create_index(
        conn,
        "project_facts",
        "ix_project_facts_project_category",
        "project_id, category",
    )
    _create_index(
        conn,
        "project_fact_edges",
        "ix_project_fact_edges_project_id",
        "project_id",
    )
    _create_index(
        conn,
        "project_fact_edges",
        "ix_project_fact_edges_edge_type",
        "edge_type",
    )
    _create_index(
        conn,
        "project_fact_edges",
        "ix_project_fact_edges_project_path",
        "project_id, source_fact_key, target_fact_key",
    )


def _ensure_external_action_guards(conn) -> None:
    if not _has_table(conn, "src_external_actions"):
        raise RuntimeError(
            "Migration 077 requires migration 073's src_external_actions table"
        )

    columns = _columns(conn, "src_external_actions")
    if "status" not in columns:
        conn.execute(
            text(
                "ALTER TABLE src_external_actions ADD COLUMN status "
                "VARCHAR(30) NOT NULL DEFAULT 'draft'"
            )
        )
    if "idempotency_key" not in columns:
        column_sql = "VARCHAR(200)"
        if conn.dialect.name == "sqlite":
            column_sql += " NOT NULL DEFAULT ''"
        conn.execute(
            text(
                "ALTER TABLE src_external_actions ADD COLUMN "
                "idempotency_key "
                + column_sql
            )
        )

    conn.execute(
        text(
            "UPDATE src_external_actions SET status = 'draft' "
            "WHERE status IS NULL"
        )
    )
    conn.execute(
        text(
            "UPDATE src_external_actions SET idempotency_key = "
            "'legacy-src-action-' || CAST(id AS VARCHAR(100)) "
            "WHERE idempotency_key IS NULL OR idempotency_key = ''"
        )
    )
    refreshed_columns = {
        column["name"]: column
        for column in inspect(conn).get_columns("src_external_actions")
    }
    nullable_guards = [
        column_name
        for column_name in ("status", "idempotency_key")
        if refreshed_columns[column_name].get("nullable", True)
    ]
    if nullable_guards and conn.dialect.name == "postgresql":
        for column_name in nullable_guards:
            conn.execute(text(
                "ALTER TABLE src_external_actions ALTER COLUMN "
                + column_name
                + " SET NOT NULL"
            ))
    elif nullable_guards:
        raise RuntimeError(
            "Migration 077 cannot safely repair nullable external-action "
            "guards on this database"
        )
    if not _has_unique_columns(
        conn,
        "src_external_actions",
        ["idempotency_key"],
    ):
        conn.execute(
            text(
                "CREATE UNIQUE INDEX ux_src_external_actions_idempotency_key "
                "ON src_external_actions (idempotency_key)"
            )
        )
    _create_index(
        conn,
        "src_external_actions",
        "ix_src_external_actions_status",
        "status",
    )


def upgrade() -> None:
    with _migration_connection() as conn:
        _ensure_external_action_guards(conn)
        _ensure_fact_schema(conn)


def downgrade() -> None:
    with _migration_connection() as conn:
        for table_name in ("project_fact_edges", "project_facts"):
            if not _has_table(conn, table_name):
                continue
            if _row_count(conn, table_name):
                raise RuntimeError(
                    "Migration 077 downgrade refused to delete "
                    "ProjectFacts data"
                )
            conn.execute(text("DROP TABLE " + table_name))

        # The external-action table and its guards are shared with migration
        # 073. They remain additive so an older application can safely run.
