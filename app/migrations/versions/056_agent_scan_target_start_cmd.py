"""Add start_cmd to agent_scan_targets.

Revision ID: 056
"""

from alembic import op
import sqlalchemy as sa


revision = "056"
down_revision = "055"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "agent_scan_targets" in inspector.get_table_names():
        cols = [c["name"] for c in inspector.get_columns("agent_scan_targets")]
        if "start_cmd" not in cols:
            op.add_column(
                "agent_scan_targets",
                sa.Column("start_cmd", sa.String(500), nullable=True),
            )


def downgrade():
    op.drop_column("agent_scan_targets", "start_cmd")
