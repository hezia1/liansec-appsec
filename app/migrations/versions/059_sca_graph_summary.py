"""add SCA dependency graph summary fields

Revision ID: 059
Revises: 058
Create Date: 2026-05-08
"""

import logging
import re

from sqlalchemy import inspect, text

logger = logging.getLogger(__name__)

revision = "059"
down_revision = "058"
branch_labels = None
depends_on = None


def _columns(conn, table_name: str) -> set[str]:
    if table_name not in inspect(conn).get_table_names():
        return set()
    return {c["name"] for c in inspect(conn).get_columns(table_name)}


def _sqlite_is_direct_default(conn):
    for row in conn.execute(text("PRAGMA table_info('sbom_components')")):
        if row[1] == "is_direct":
            return row[4]
    return None


def _is_false_default(default) -> bool:
    normalized = str(default).strip().strip("'\"()").lower()
    return normalized in {"0", "false"}


def _is_true_default(default) -> bool:
    normalized = str(default).strip().strip("'\"()").lower()
    return normalized in {"1", "true"}


def _sqlite_rebuild_sbom_components_is_direct_default(conn, default_sql: str):
    if "is_direct" not in _columns(conn, "sbom_components"):
        return

    foreign_keys_were_enabled = conn.execute(text(
        "PRAGMA foreign_keys"
    )).scalar()
    conn.execute(text("PRAGMA foreign_keys = OFF"))
    if conn.execute(text("PRAGMA foreign_keys")).scalar() != 0:
        raise RuntimeError(
            "Migration 059: SQLite foreign_keys could not be disabled for "
            "sbom_components rebuild"
        )

    try:
        _sqlite_rebuild_sbom_components_table(conn, default_sql)
    finally:
        conn.execute(text(
            f"PRAGMA foreign_keys = {int(bool(foreign_keys_were_enabled))}"
        ))

    violations = conn.execute(text("PRAGMA foreign_key_check")).fetchall()
    if violations:
        raise RuntimeError(
            "Migration 059: SQLite foreign key violations after "
            f"sbom_components rebuild: {violations}"
        )


def _sqlite_rebuild_sbom_components_table(conn, default_sql: str):
    create_sql = conn.execute(text("""
        SELECT sql
        FROM sqlite_master
        WHERE type = 'table' AND name = 'sbom_components'
    """)).scalar()
    if not create_sql:
        return

    rebuilt_sql = _rewrite_is_direct_default(create_sql, default_sql)
    rebuilt_sql = re.sub(
        r'CREATE\s+TABLE\s+(?:"sbom_components"|sbom_components)',
        'CREATE TABLE "sbom_components__059"',
        rebuilt_sql,
        count=1,
        flags=re.IGNORECASE,
    )

    column_names = [
        c["name"] for c in inspect(conn).get_columns("sbom_components")
    ]
    quoted_columns = ", ".join(f'"{name}"' for name in column_names)
    index_sql = [
        row[0]
        for row in conn.execute(text("""
            SELECT sql
            FROM sqlite_master
            WHERE type = 'index'
              AND tbl_name = 'sbom_components'
              AND sql IS NOT NULL
        """))
    ]

    conn.execute(text('DROP TABLE IF EXISTS "sbom_components__059"'))
    conn.execute(text(rebuilt_sql))
    conn.execute(text(
        f'INSERT INTO "sbom_components__059" ({quoted_columns}) '
        f'SELECT {quoted_columns} FROM "sbom_components"'
    ))
    conn.execute(text('DROP TABLE "sbom_components"'))
    conn.execute(text(
        'ALTER TABLE "sbom_components__059" RENAME TO "sbom_components"'
    ))
    for sql in index_sql:
        conn.execute(text(sql))


def _rewrite_is_direct_default(create_sql: str, default_sql: str) -> str:
    start, end = _table_column_bounds(create_sql)
    definitions = _split_sql_definitions(create_sql[start + 1:end])

    rewritten = []
    for definition in definitions:
        if _sqlite_column_name(definition) == "is_direct":
            definition = _replace_default_clause(definition, default_sql)
        rewritten.append(definition)

    return create_sql[:start + 1] + ",".join(rewritten) + create_sql[end:]


def _table_column_bounds(sql: str) -> tuple[int, int]:
    start = sql.find("(")
    if start == -1:
        raise RuntimeError("Migration 059: invalid CREATE TABLE SQL")

    depth = 0
    quote = None
    index = start
    while index < len(sql):
        char = sql[index]
        if quote:
            if char == quote:
                if index + 1 < len(sql) and sql[index + 1] == quote:
                    index += 1
                else:
                    quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return start, index
        index += 1

    raise RuntimeError("Migration 059: unmatched CREATE TABLE parentheses")


def _split_sql_definitions(sql: str) -> list[str]:
    definitions = []
    depth = 0
    quote = None
    start = 0

    index = 0
    while index < len(sql):
        char = sql[index]
        if quote:
            if char == quote:
                if index + 1 < len(sql) and sql[index + 1] == quote:
                    index += 1
                else:
                    quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            definitions.append(sql[start:index])
            start = index + 1
        index += 1

    definitions.append(sql[start:])
    return definitions


def _sqlite_column_name(definition: str) -> str | None:
    stripped = definition.lstrip()
    if not stripped:
        return None
    if stripped[0] == '"':
        end = stripped.find('"', 1)
        if end == -1:
            return None
        return stripped[1:end]
    return stripped.split(None, 1)[0].strip("`[]").lower()


def _replace_default_clause(column_sql: str, default_sql: str) -> str:
    match = re.search(r"\bDEFAULT\b", column_sql, flags=re.IGNORECASE)
    if not match:
        return f"{column_sql} DEFAULT {default_sql}"

    value_start = match.end()
    while value_start < len(column_sql) and column_sql[value_start].isspace():
        value_start += 1
    value_end = _default_value_end(column_sql, value_start)
    return (
        column_sql[:match.start()]
        + f"DEFAULT {default_sql}"
        + column_sql[value_end:]
    )


def _default_value_end(sql: str, start: int) -> int:
    if start >= len(sql):
        return start
    if sql[start] == "(":
        return _balanced_expression_end(sql, start)
    if sql[start] in ("'", '"'):
        return _quoted_expression_end(sql, start)

    end = start
    while end < len(sql) and not sql[end].isspace():
        end += 1
    return end


def _balanced_expression_end(sql: str, start: int) -> int:
    depth = 0
    quote = None
    index = start
    while index < len(sql):
        char = sql[index]
        if quote:
            if char == quote:
                if index + 1 < len(sql) and sql[index + 1] == quote:
                    index += 1
                else:
                    quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return len(sql)


def _quoted_expression_end(sql: str, start: int) -> int:
    quote = sql[start]
    index = start + 1
    while index < len(sql):
        if sql[index] == quote:
            if index + 1 < len(sql) and sql[index + 1] == quote:
                index += 2
                continue
            return index + 1
        index += 1
    return len(sql)


def _drop_project_sbom_column_if_exists(conn, column_name: str):
    if column_name not in _columns(conn, "project_sboms"):
        return
    if conn.dialect.name == "sqlite":
        # SQLite support for DROP COLUMN varies by runtime version and cannot
        # use IF EXISTS. Keep downgrade safe/idempotent for local SQLite DBs.
        return
    conn.execute(text(f"ALTER TABLE project_sboms DROP COLUMN {column_name}"))


def upgrade():
    from backend.core.database import engine

    if engine.dialect.name == "sqlite":
        with engine.connect().execution_options(
            isolation_level="AUTOCOMMIT",
        ) as conn:
            _upgrade_with_connection(conn)
    else:
        with engine.begin() as conn:
            _upgrade_with_connection(conn)

    logger.info(
        "Migration 059: added SCA graph summary fields and is_direct default"
    )


def _upgrade_with_connection(conn):
    sbom_cols = _columns(conn, "project_sboms")
    comp_cols = _columns(conn, "sbom_components")

    if "dependency_graph_status" not in sbom_cols:
        conn.execute(text(
            "ALTER TABLE project_sboms "
            "ADD COLUMN dependency_graph_status VARCHAR(20)"
        ))
    if "dependency_graph_coverage" not in sbom_cols:
        conn.execute(text(
            "ALTER TABLE project_sboms "
            "ADD COLUMN dependency_graph_coverage FLOAT"
        ))
    if "dependency_graph_summary" not in sbom_cols:
        conn.execute(text(
            "ALTER TABLE project_sboms "
            "ADD COLUMN dependency_graph_summary TEXT"
        ))
    if "sca_diagnostics" not in sbom_cols:
        conn.execute(text(
            "ALTER TABLE project_sboms ADD COLUMN sca_diagnostics TEXT"
        ))
    if conn.dialect.name == "sqlite" and "is_direct" in comp_cols:
        if not _is_false_default(_sqlite_is_direct_default(conn)):
            _sqlite_rebuild_sbom_components_is_direct_default(conn, "0")
    elif "is_direct" in comp_cols:
        conn.execute(text(
            "ALTER TABLE sbom_components "
            "ALTER COLUMN is_direct SET DEFAULT false"
        ))


def downgrade():
    from backend.core.database import engine

    if engine.dialect.name == "sqlite":
        with engine.connect().execution_options(
            isolation_level="AUTOCOMMIT",
        ) as conn:
            _downgrade_with_connection(conn)
    else:
        with engine.begin() as conn:
            _downgrade_with_connection(conn)
    logger.info("Migration 059: removed SCA graph summary fields")


def _downgrade_with_connection(conn):
    _drop_project_sbom_column_if_exists(conn, "sca_diagnostics")
    _drop_project_sbom_column_if_exists(conn, "dependency_graph_summary")
    _drop_project_sbom_column_if_exists(conn, "dependency_graph_coverage")
    _drop_project_sbom_column_if_exists(conn, "dependency_graph_status")
    if conn.dialect.name == "sqlite":
        if not _is_true_default(_sqlite_is_direct_default(conn)):
            _sqlite_rebuild_sbom_components_is_direct_default(conn, "1")
    elif "is_direct" in _columns(conn, "sbom_components"):
        conn.execute(text(
            "ALTER TABLE sbom_components "
            "ALTER COLUMN is_direct SET DEFAULT true"
        ))
