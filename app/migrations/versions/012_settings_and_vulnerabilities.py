"""Add system_settings, project_vulnerabilities, and vuln_snapshots tables.

Revision ID: 012
Revises: 011
Create Date: 2026-03-19
"""

from alembic import op
import sqlalchemy as sa

revision = "012"
down_revision = "011"
branch_labels = None
depends_on = None


def upgrade():
    # SystemSetting
    op.create_table(
        "system_settings",
        sa.Column("key", sa.String(100), primary_key=True),
        sa.Column("value", sa.String(500), nullable=False),
        sa.Column("description", sa.String(500)),
        sa.Column("category", sa.String(50)),
        sa.Column("updated_at", sa.DateTime()),
        sa.Column("updated_by", sa.String(100)),
    )

    # ProjectVulnerability
    op.create_table(
        "project_vulnerabilities",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False, index=True),
        sa.Column("branch", sa.String(200), nullable=False, index=True),
        sa.Column("fingerprint", sa.String(64), nullable=False, index=True),
        sa.Column("status", sa.String(20), default="open", index=True),
        sa.Column("severity", sa.String(20)),
        sa.Column("title", sa.String(500)),
        sa.Column("file_path", sa.String(500)),
        sa.Column("cwe_id", sa.String(20)),
        sa.Column("cve_id", sa.String(50)),
        sa.Column("package_name", sa.String(200)),
        sa.Column("source", sa.String(20)),
        sa.Column("first_seen_scan_id", sa.Integer(), sa.ForeignKey("scan_tasks.id")),
        sa.Column("first_seen_at", sa.DateTime()),
        sa.Column("last_seen_scan_id", sa.Integer(), sa.ForeignKey("scan_tasks.id")),
        sa.Column("last_seen_at", sa.DateTime()),
        sa.Column("fixed_by_scan_id", sa.Integer(), sa.ForeignKey("scan_tasks.id"), nullable=True),
        sa.Column("fixed_at", sa.DateTime(), nullable=True),
        sa.Column("suppressed_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("suppressed_at", sa.DateTime(), nullable=True),
        sa.Column("suppressed_reason", sa.Text(), nullable=True),
        sa.Column("latest_finding_id", sa.Integer(), sa.ForeignKey("scan_findings.id"), nullable=True),
        sa.Column("created_at", sa.DateTime()),
        sa.Column("updated_at", sa.DateTime()),
        sa.UniqueConstraint("project_id", "branch", "fingerprint", name="uq_pv_project_branch_fp"),
        sa.Index("ix_pv_project_branch_status", "project_id", "branch", "status"),
    )

    # VulnSnapshot
    op.create_table(
        "vuln_snapshots",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), index=True),
        sa.Column("branch", sa.String(200), index=True),
        sa.Column("scan_task_id", sa.Integer(), sa.ForeignKey("scan_tasks.id")),
        sa.Column("scan_mode", sa.String(20)),
        sa.Column("open_total", sa.Integer()),
        sa.Column("new_count", sa.Integer()),
        sa.Column("fixed_count", sa.Integer()),
        sa.Column("critical_count", sa.Integer()),
        sa.Column("high_count", sa.Integer()),
        sa.Column("medium_count", sa.Integer()),
        sa.Column("low_count", sa.Integer()),
        sa.Column("created_at", sa.DateTime()),
    )

    # Seed default settings
    op.execute("""
        INSERT INTO system_settings (key, value, description, category) VALUES
        ('max_concurrent_scans', '4', 'Maximum concurrent scan tasks', 'scan'),
        ('scan_timeout_seconds', '1800', 'Single scan timeout in seconds', 'scan'),
        ('celery_soft_time_limit', '1800', 'Celery soft time limit (requires worker restart)', 'worker'),
        ('celery_hard_time_limit', '1860', 'Celery hard time limit (requires worker restart)', 'worker'),
        ('workspace_retention_days', '7', 'Days to keep scan workspaces', 'scan'),
        ('default_scan_type', 'ai', 'Default scan type for new scans', 'scan'),
        ('default_base_branch', 'main', 'Default base branch for PR/diff scans', 'scan')
    """)


def downgrade():
    op.drop_table("vuln_snapshots")
    op.drop_table("project_vulnerabilities")
    op.drop_table("system_settings")
