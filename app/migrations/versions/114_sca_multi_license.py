"""Persist structured SCA component licenses without truncation.

Revision ID: 114_sca_multi_license
Revises: 113_api_key_types
Create Date: 2026-09-03
"""

from contextlib import contextmanager

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

try:
    from alembic import op
except Exception:  # pragma: no cover - startup runner fallback
    op = None


revision = "114_sca_multi_license"
down_revision = "113_api_key_types"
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
    raise RuntimeError("migration 114 has no database bind")


@contextmanager
def _connection(bind):
    if isinstance(bind, Engine):
        with bind.begin() as connection:
            yield connection
    else:
        yield bind


def upgrade():
    bind = _bind()
    inspector = inspect(bind)
    if not inspector.has_table("sbom_components"):
        return
    columns = {
        column["name"]: column
        for column in inspector.get_columns("sbom_components")
    }
    with _connection(bind) as connection:
        if "licenses_json" not in columns:
            connection.execute(text(
                "ALTER TABLE sbom_components ADD COLUMN licenses_json JSON"
            ))
        if (
            bind.dialect.name == "postgresql"
            and columns["license"]["type"].__class__.__name__.upper()
            != "TEXT"
        ):
            connection.execute(text(
                "ALTER TABLE sbom_components ALTER COLUMN license TYPE TEXT"
            ))


def downgrade():
    bind = _bind()
    inspector = inspect(bind)
    if not inspector.has_table("sbom_components"):
        return
    columns = {
        column["name"]: column
        for column in inspector.get_columns("sbom_components")
    }
    license_column = columns.get("license")
    should_narrow_license = (
        bind.dialect.name == "postgresql"
        and license_column is not None
        and (
            license_column["type"].__class__.__name__.upper() != "VARCHAR"
            or getattr(license_column["type"], "length", None) != 200
        )
    )
    with _connection(bind) as connection:
        if should_narrow_license:
            max_length = connection.execute(text(
                "SELECT MAX(char_length(license)) FROM sbom_components"
            )).scalar()
            if max_length is not None and max_length > 200:
                raise RuntimeError(
                    "migration 114 downgrade refused: sbom_components.license "
                    "contains a value that exceeds 200 characters"
                )
        if "licenses_json" in columns:
            connection.execute(text(
                "ALTER TABLE sbom_components DROP COLUMN licenses_json"
            ))
        if should_narrow_license:
            connection.execute(text(
                "ALTER TABLE sbom_components "
                "ALTER COLUMN license TYPE VARCHAR(200)"
            ))
