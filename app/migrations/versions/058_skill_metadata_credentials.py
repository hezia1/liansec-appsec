"""Add skill metadata and credential profiles.

Revision ID: 058
Revises: 057
"""

from alembic import op
from sqlalchemy import inspect, text


revision = "058"
down_revision = "057"
branch_labels = None
depends_on = None


def _table_names(conn):
    return set(inspect(conn).get_table_names())


def _column_names(conn, table_name):
    return {c["name"] for c in inspect(conn).get_columns(table_name)}


def _add_column_if_missing(conn, table_name, column_name, statement):
    if table_name not in _table_names(conn):
        return
    if column_name not in _column_names(conn, table_name):
        conn.execute(text(statement))


def _credential_profiles_sql(dialect_name):
    if dialect_name == "sqlite":
        return """
        CREATE TABLE credential_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name VARCHAR(200) NOT NULL,
            kind VARCHAR(50) NOT NULL,
            secret_refs JSON,
            config JSON,
            allowed_hosts JSON,
            created_by INTEGER REFERENCES users(id),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """
    return """
        CREATE TABLE credential_profiles (
            id SERIAL PRIMARY KEY,
            name VARCHAR(200) NOT NULL,
            kind VARCHAR(50) NOT NULL,
            secret_refs JSON,
            config JSON,
            allowed_hosts JSON,
            created_by INTEGER REFERENCES users(id),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """


def upgrade():
    from backend.core.database import engine

    with engine.begin() as conn:
        _add_column_if_missing(
            conn,
            "skill_mappings",
            "purposes",
            "ALTER TABLE skill_mappings ADD COLUMN purposes TEXT",
        )
        _add_column_if_missing(
            conn,
            "skill_mappings",
            "categories",
            "ALTER TABLE skill_mappings ADD COLUMN categories TEXT",
        )
        _add_column_if_missing(
            conn,
            "skill_mappings",
            "agent_target_types",
            "ALTER TABLE skill_mappings ADD COLUMN agent_target_types TEXT",
        )
        _add_column_if_missing(
            conn,
            "skill_mappings",
            "tags",
            "ALTER TABLE skill_mappings ADD COLUMN tags TEXT",
        )
        _add_column_if_missing(
            conn,
            "skill_mappings",
            "default_for",
            "ALTER TABLE skill_mappings ADD COLUMN default_for TEXT",
        )
        _add_column_if_missing(
            conn,
            "skill_mappings",
            "priority",
            "ALTER TABLE skill_mappings "
            "ADD COLUMN priority INTEGER DEFAULT 0",
        )

        _add_column_if_missing(
            conn,
            "skill_creation_tasks",
            "requested_purposes",
            "ALTER TABLE skill_creation_tasks "
            "ADD COLUMN requested_purposes TEXT",
        )
        _add_column_if_missing(
            conn,
            "skill_creation_tasks",
            "requested_categories",
            "ALTER TABLE skill_creation_tasks "
            "ADD COLUMN requested_categories TEXT",
        )
        _add_column_if_missing(
            conn,
            "skill_creation_tasks",
            "requested_agent_target_types",
            "ALTER TABLE skill_creation_tasks "
            "ADD COLUMN requested_agent_target_types TEXT",
        )
        _add_column_if_missing(
            conn,
            "skill_creation_tasks",
            "requested_tags",
            "ALTER TABLE skill_creation_tasks ADD COLUMN requested_tags TEXT",
        )

        if "credential_profiles" not in _table_names(conn):
            conn.execute(text(_credential_profiles_sql(conn.dialect.name)))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_credential_profiles_name "
            "ON credential_profiles (name)"
        ))


def downgrade():
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = inspector.get_table_names()

    if "credential_profiles" in tables:
        op.drop_index(
            "ix_credential_profiles_name",
            table_name="credential_profiles",
        )
        op.drop_table("credential_profiles")

    if "skill_creation_tasks" in tables:
        cols = [
            c["name"]
            for c in inspector.get_columns("skill_creation_tasks")
        ]
        for col in (
            "requested_tags",
            "requested_agent_target_types",
            "requested_categories",
            "requested_purposes",
        ):
            if col in cols:
                op.drop_column("skill_creation_tasks", col)

    if "skill_mappings" in tables:
        cols = [c["name"] for c in inspector.get_columns("skill_mappings")]
        for col in (
            "priority",
            "default_for",
            "tags",
            "agent_target_types",
            "categories",
            "purposes",
        ):
            if col in cols:
                op.drop_column("skill_mappings", col)
