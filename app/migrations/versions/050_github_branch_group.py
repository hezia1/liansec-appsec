"""050 — GitHub fields, branch policy, project groups.

Revision ID: 050
Revises: 049
"""

from alembic import op
import sqlalchemy as sa

revision = "050"
down_revision = "049"


def upgrade():
    conn = op.get_bind()
    insp = sa.inspect(conn)

    # --- Project: github fields ---
    proj_cols = {c["name"] for c in insp.get_columns("projects")}
    if "github_owner" not in proj_cols:
        op.add_column("projects", sa.Column("github_owner", sa.String(200), nullable=True))
    if "github_repo" not in proj_cols:
        op.add_column("projects", sa.Column("github_repo", sa.String(200), nullable=True))

    # --- ScanPolicy: branch strategy ---
    policy_cols = {c["name"] for c in insp.get_columns("scan_policies")}
    if "branch_include" not in policy_cols:
        op.add_column("scan_policies", sa.Column("branch_include", sa.Text(), nullable=True))
    if "branch_exclude" not in policy_cols:
        op.add_column("scan_policies", sa.Column("branch_exclude", sa.Text(), nullable=True))

    # --- ProjectGroup ---
    tables = insp.get_table_names()
    if "project_groups" not in tables:
        op.create_table(
            "project_groups",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("name", sa.String(200), unique=True, nullable=False),
            sa.Column("description", sa.Text, nullable=True),
            sa.Column("color", sa.String(20), nullable=True),
            sa.Column("created_at", sa.DateTime, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime, server_default=sa.func.now()),
        )
        op.create_index("ix_project_groups_name", "project_groups", ["name"])

    if "project_group_mappings" not in tables:
        op.create_table(
            "project_group_mappings",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("group_id", sa.Integer, sa.ForeignKey("project_groups.id", ondelete="CASCADE"), nullable=False),
            sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.UniqueConstraint("group_id", "project_id", name="uq_group_project"),
        )


def downgrade():
    op.drop_table("project_group_mappings")
    op.drop_table("project_groups")
    op.drop_column("scan_policies", "branch_exclude")
    op.drop_column("scan_policies", "branch_include")
    op.drop_column("projects", "github_repo")
    op.drop_column("projects", "github_owner")
