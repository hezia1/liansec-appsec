"""Add explicit global/project/personal API-key types.

Revision ID: 113_api_key_types
Revises: 112_grc_integration
Create Date: 2026-09-01
"""

from contextlib import contextmanager

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

try:
    from alembic import op
except Exception:  # pragma: no cover - startup runner fallback
    op = None


revision = "113_api_key_types"
down_revision = "112_grc_integration"
branch_labels = None
depends_on = None
engine = None


def _bind():
    if op is not None:
        try:
            context = op.get_context()
        except (AttributeError, NameError, RuntimeError):
            context = None
        if context is not None:
            return op.get_bind()
    if engine is not None:
        return engine
    raise RuntimeError("migration 113 has no database bind")


@contextmanager
def _connection(bind):
    if isinstance(bind, Engine):
        with bind.begin() as connection:
            yield connection
    else:
        yield bind


def upgrade():
    bind = _bind()
    if not inspect(bind).has_table("project_api_keys"):
        return
    columns = {
        column["name"]
        for column in inspect(bind).get_columns("project_api_keys")
    }
    with _connection(bind) as connection:
        if "key_type" not in columns:
            connection.execute(text(
                "ALTER TABLE project_api_keys ADD COLUMN key_type VARCHAR(20)"
            ))
        connection.execute(text("""
            UPDATE project_api_keys
            SET key_type = CASE
                WHEN project_id IS NULL THEN 'global'
                ELSE 'project'
            END
            WHERE key_type IS NULL OR key_type = ''
        """))


def downgrade():
    if op is not None:
        op.drop_column("project_api_keys", "key_type")
