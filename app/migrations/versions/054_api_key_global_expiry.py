"""Add expires_at and created_by to project_api_keys, make project_id nullable.

Revision ID: 054
"""

from alembic import op
import sqlalchemy as sa


revision = "054"
down_revision = "053"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    columns = [c["name"] for c in inspector.get_columns("project_api_keys")]

    # Make project_id nullable (for global keys)
    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE project_api_keys ALTER COLUMN project_id DROP NOT NULL")
    else:
        # SQLite: no ALTER COLUMN support, skip
        pass

    if "expires_at" not in columns:
        op.add_column("project_api_keys", sa.Column("expires_at", sa.DateTime, nullable=True))

    if "created_by" not in columns:
        op.add_column("project_api_keys", sa.Column("created_by", sa.String(100), nullable=True))


def downgrade():
    op.drop_column("project_api_keys", "created_by")
    op.drop_column("project_api_keys", "expires_at")
