"""Add artifact_path to projects for artifact scanning support.

Revision ID: 029
"""
from alembic import op
import sqlalchemy as sa

revision = "029"
down_revision = "028"


def upgrade():
    op.add_column("projects", sa.Column("artifact_path", sa.String(500), nullable=True))


def downgrade():
    op.drop_column("projects", "artifact_path")
