"""Initial schema — Phase 1 tables.

Revision ID: 001
Revises:
Create Date: 2026-03-13
"""

from alembic import op
import sqlalchemy as sa

revision = "001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "users",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("username", sa.String(200), unique=True, nullable=False, index=True),
        sa.Column("role", sa.String(50), server_default="viewer"),
        sa.Column("created_at", sa.DateTime),
    )

    op.create_table(
        "projects",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(100), unique=True, nullable=False, index=True),
        sa.Column("repo_url", sa.String(500)),
        sa.Column("language", sa.String(50)),
        sa.Column("framework", sa.String(100)),
        sa.Column("local_path", sa.String(500)),
        sa.Column("is_active", sa.Boolean, server_default="1"),
        sa.Column("git_platform", sa.String(20), server_default="bitbucket"),
        sa.Column("bitbucket_project", sa.String(100)),
        sa.Column("bitbucket_repo", sa.String(100)),
        sa.Column("gitlab_project_id", sa.Integer),
        sa.Column("gitlab_path", sa.String(200)),
        sa.Column("created_at", sa.DateTime),
        sa.Column("updated_at", sa.DateTime),
    )

    op.create_table(
        "skill_mappings",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("skill_name", sa.String(200), unique=True, nullable=False, index=True),
        sa.Column("display_name", sa.String(200)),
        sa.Column("description", sa.Text),
        sa.Column("languages", sa.String(500)),
        sa.Column("frameworks", sa.String(500)),
        sa.Column("skill_type", sa.String(50), server_default="generic"),
        sa.Column("is_active", sa.Boolean, server_default="1"),
        sa.Column("created_at", sa.DateTime),
        sa.Column("updated_at", sa.DateTime),
    )

    op.create_table(
        "project_skills",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("skill_id", sa.Integer, sa.ForeignKey("skill_mappings.id"), nullable=False),
        sa.Column("is_primary", sa.Boolean, server_default="0"),
        sa.Column("priority", sa.Integer, server_default="1"),
    )

    op.create_table(
        "scan_tasks",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("status", sa.String(20), server_default="pending", index=True),
        sa.Column("trigger_type", sa.String(20), server_default="api"),
        sa.Column("scan_type", sa.String(20), server_default="ai"),
        sa.Column("scan_mode", sa.String(20), server_default="full"),
        sa.Column("branch", sa.String(200)),
        sa.Column("base_branch", sa.String(200)),
        sa.Column("commit_sha", sa.String(64)),
        sa.Column("base_commit_sha", sa.String(64)),
        sa.Column("pr_id", sa.String(100)),
        sa.Column("pr_url", sa.String(500)),
        sa.Column("pr_source", sa.String(20)),
        sa.Column("ci_build_number", sa.String(100)),
        sa.Column("ci_job_name", sa.String(200)),
        sa.Column("ci_service_name", sa.String(200)),
        sa.Column("ci_repository_name", sa.String(200)),
        sa.Column("target_files", sa.Text),
        sa.Column("skill_used", sa.String(200)),
        sa.Column("triggered_by", sa.String(200)),
        sa.Column("callback_url", sa.String(500)),
        sa.Column("started_at", sa.DateTime),
        sa.Column("completed_at", sa.DateTime),
        sa.Column("duration_ms", sa.Integer),
        sa.Column("error_message", sa.Text),
        sa.Column("summary", sa.Text),
        sa.Column("created_at", sa.DateTime),
    )

    op.create_table(
        "scan_findings",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("scan_task_id", sa.Integer, sa.ForeignKey("scan_tasks.id"), nullable=False),
        sa.Column("source", sa.String(20), server_default="ai"),
        sa.Column("title", sa.String(500)),
        sa.Column("severity", sa.String(20)),
        sa.Column("file_path", sa.String(500)),
        sa.Column("line_number", sa.Integer),
        sa.Column("description", sa.Text),
        sa.Column("recommendation", sa.Text),
        sa.Column("cwe_id", sa.String(20)),
        sa.Column("cve_id", sa.String(50)),
        sa.Column("package_name", sa.String(200)),
        sa.Column("is_fp", sa.Boolean, server_default="0"),
        sa.Column("raw_json", sa.Text),
        sa.Column("created_at", sa.DateTime),
    )


def downgrade():
    op.drop_table("scan_findings")
    op.drop_table("scan_tasks")
    op.drop_table("project_skills")
    op.drop_table("skill_mappings")
    op.drop_table("projects")
    op.drop_table("users")
