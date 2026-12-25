"""Add group dashboard + attack chain tables.

Revision ID: 052
Revises: 050, 051 (merge both heads)
"""
from alembic import op
import sqlalchemy as sa

revision = "052"
down_revision = ("050", "051")


def upgrade():
    conn = op.get_bind()
    insp = sa.inspect(conn)
    existing = insp.get_table_names()

    if "group_snapshots" not in existing:
        op.create_table(
            "group_snapshots",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("group_id", sa.Integer, sa.ForeignKey("project_groups.id", ondelete="CASCADE"), nullable=False),
            sa.Column("snapshot_type", sa.String(50), nullable=False),
            sa.Column("data", sa.JSON, nullable=False),
            sa.Column("computed_at", sa.DateTime, server_default=sa.func.now()),
        )
        op.create_index("ix_group_snapshot_type", "group_snapshots", ["group_id", "snapshot_type"])

    if "group_project_edges" not in existing:
        op.create_table(
            "group_project_edges",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("group_id", sa.Integer, sa.ForeignKey("project_groups.id", ondelete="CASCADE"), nullable=False),
            sa.Column("source_project_id", sa.Integer, sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("target_project_id", sa.Integer, sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("edge_type", sa.String(50), nullable=False),
            sa.Column("label", sa.String(200), nullable=True),
            sa.Column("confidence", sa.String(20), server_default="confirmed"),
            sa.Column("metadata_json", sa.JSON, nullable=True),
            sa.Column("created_at", sa.DateTime, server_default=sa.func.now()),
            sa.Column("created_by", sa.String(50), nullable=True),
            sa.UniqueConstraint("group_id", "source_project_id", "target_project_id", "edge_type", name="uq_group_edge"),
        )
        op.create_index("ix_group_project_edges_group", "group_project_edges", ["group_id"])

    if "attack_chains" not in existing:
        op.create_table(
            "attack_chains",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("group_id", sa.Integer, sa.ForeignKey("project_groups.id", ondelete="CASCADE"), nullable=False),
            sa.Column("name", sa.String(300), nullable=False),
            sa.Column("feasibility", sa.String(20), nullable=False),
            sa.Column("source", sa.String(20), nullable=False),
            sa.Column("template_name", sa.String(200), nullable=True),
            sa.Column("reasoning", sa.Text, nullable=True),
            sa.Column("created_at", sa.DateTime, server_default=sa.func.now()),
        )
        op.create_index("ix_attack_chains_group", "attack_chains", ["group_id"])

    if "attack_chain_steps" not in existing:
        op.create_table(
            "attack_chain_steps",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("chain_id", sa.Integer, sa.ForeignKey("attack_chains.id", ondelete="CASCADE"), nullable=False),
            sa.Column("step_order", sa.Integer, nullable=False),
            sa.Column("phase", sa.String(20), nullable=False),
            sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False),
            sa.Column("vuln_id", sa.Integer, sa.ForeignKey("project_vulnerabilities.id"), nullable=True),
            sa.Column("cwe_id", sa.String(20), nullable=True),
            sa.Column("cve_id", sa.String(50), nullable=True),
            sa.Column("description", sa.Text, nullable=True),
        )
        op.create_index("ix_attack_chain_steps_chain", "attack_chain_steps", ["chain_id"])


def downgrade():
    op.drop_table("attack_chain_steps")
    op.drop_table("attack_chains")
    op.drop_table("group_project_edges")
    op.drop_table("group_snapshots")
