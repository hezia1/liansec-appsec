"""Add sandbox columns to agent_scan_tasks, agent_scan_findings, scan_policies.

Revision ID: 055
"""

from alembic import op
import sqlalchemy as sa


revision = "055"
down_revision = "054"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    # --- agent_scan_tasks: add sandbox columns ---
    if "agent_scan_tasks" in inspector.get_table_names():
        cols = [c["name"] for c in inspector.get_columns("agent_scan_tasks")]

        if "sandbox_enabled" not in cols:
            op.add_column("agent_scan_tasks",
                          sa.Column("sandbox_enabled", sa.Boolean, nullable=True, server_default="false"))
        if "sandbox_agent" not in cols:
            op.add_column("agent_scan_tasks",
                          sa.Column("sandbox_agent", sa.String(30), nullable=True))
        # sandbox_status already exists (migration 053)
        # sandbox_result already exists (migration 053)
        if "sandbox_started_at" not in cols:
            op.add_column("agent_scan_tasks",
                          sa.Column("sandbox_started_at", sa.DateTime, nullable=True))
        if "sandbox_completed_at" not in cols:
            op.add_column("agent_scan_tasks",
                          sa.Column("sandbox_completed_at", sa.DateTime, nullable=True))
        if "sandbox_container_id" not in cols:
            op.add_column("agent_scan_tasks",
                          sa.Column("sandbox_container_id", sa.String(80), nullable=True))

    # --- agent_scan_findings: add sandbox verification columns ---
    if "agent_scan_findings" in inspector.get_table_names():
        cols = [c["name"] for c in inspector.get_columns("agent_scan_findings")]

        if "sandbox_verified" not in cols:
            op.add_column("agent_scan_findings",
                          sa.Column("sandbox_verified", sa.Boolean, nullable=True))
        if "sandbox_evidence" not in cols:
            op.add_column("agent_scan_findings",
                          sa.Column("sandbox_evidence", sa.JSON, nullable=True))

    # --- scan_policies: add sandbox_enabled ---
    if "scan_policies" in inspector.get_table_names():
        cols = [c["name"] for c in inspector.get_columns("scan_policies")]

        if "sandbox_enabled" not in cols:
            op.add_column("scan_policies",
                          sa.Column("sandbox_enabled", sa.Boolean, nullable=True, server_default="false"))


def downgrade():
    # agent_scan_tasks
    op.drop_column("agent_scan_tasks", "sandbox_container_id")
    op.drop_column("agent_scan_tasks", "sandbox_completed_at")
    op.drop_column("agent_scan_tasks", "sandbox_started_at")
    op.drop_column("agent_scan_tasks", "sandbox_agent")
    op.drop_column("agent_scan_tasks", "sandbox_enabled")
    # agent_scan_findings
    op.drop_column("agent_scan_findings", "sandbox_evidence")
    op.drop_column("agent_scan_findings", "sandbox_verified")
    # scan_policies
    op.drop_column("scan_policies", "sandbox_enabled")
