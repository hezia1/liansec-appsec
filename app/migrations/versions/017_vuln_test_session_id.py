"""Add claude_session_id to vuln_tests for streaming event correlation.

Revision ID: 017
Revises: 016
Create Date: 2026-03-30
"""

from alembic import op
import sqlalchemy as sa

revision = "017"
down_revision = "016"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("vuln_tests", sa.Column("claude_session_id", sa.String(255), nullable=True))


def downgrade():
    op.drop_column("vuln_tests", "claude_session_id")
