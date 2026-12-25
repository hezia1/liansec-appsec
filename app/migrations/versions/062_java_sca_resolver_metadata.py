"""add Java SCA resolver metadata fields

Revision ID: 062
Revises: 061
Create Date: 2026-05-19
"""

import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "062"
down_revision = "061"
branch_labels = None
depends_on = None


def _columns(conn, table_name: str) -> set[str]:
    if table_name not in inspect(conn).get_table_names():
        return set()
    return {column["name"] for column in inspect(conn).get_columns(table_name)}


def _add_column_if_missing(
    conn,
    table_name: str,
    column_name: str,
    column_sql: str,
) -> None:
    if column_name in _columns(conn, table_name):
        return
    conn.execute(text(
        f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_sql}"
    ))


def _drop_column_if_exists(conn, table_name: str, column_name: str) -> None:
    if column_name not in _columns(conn, table_name):
        return
    conn.execute(text(f"ALTER TABLE {table_name} DROP COLUMN {column_name}"))


def upgrade():
    with _get_engine().begin() as conn:
        boolean_default = "0" if conn.dialect.name == "sqlite" else "false"

        _add_column_if_missing(
            conn,
            "sbom_components",
            "resolved_by",
            "VARCHAR(40)",
        )
        _add_column_if_missing(
            conn,
            "sbom_components",
            "metadata_confidence",
            "VARCHAR(20)",
        )
        _add_column_if_missing(
            conn,
            "sbom_components",
            "version_source",
            "VARCHAR(40)",
        )
        _add_column_if_missing(
            conn,
            "sbom_components",
            "version_is_dynamic",
            f"BOOLEAN DEFAULT {boolean_default}",
        )
        _add_column_if_missing(
            conn,
            "sbom_components",
            "resolver_warnings",
            "TEXT",
        )
        _add_column_if_missing(
            conn,
            "dependency_edges",
            "relation_source",
            "VARCHAR(40)",
        )
        _add_column_if_missing(
            conn,
            "dependency_edges",
            "resolver_warnings",
            "TEXT",
        )

    logger.info("Migration 062: added Java SCA resolver metadata fields")


def downgrade():
    with _get_engine().begin() as conn:
        _drop_column_if_exists(conn, "dependency_edges", "resolver_warnings")
        _drop_column_if_exists(conn, "dependency_edges", "relation_source")
        _drop_column_if_exists(conn, "sbom_components", "resolver_warnings")
        _drop_column_if_exists(conn, "sbom_components", "version_is_dynamic")
        _drop_column_if_exists(conn, "sbom_components", "version_source")
        _drop_column_if_exists(conn, "sbom_components", "metadata_confidence")
        _drop_column_if_exists(conn, "sbom_components", "resolved_by")

    logger.info("Migration 062: removed Java SCA resolver metadata fields")
