"""Phase 3A — Celery task tracking + skill creation tasks.

Revision ID: 003
Revises: 002
Create Date: 2026-03-16
"""

from alembic import op
import sqlalchemy as sa

revision = "003"
down_revision = "002"
branch_labels = None
depends_on = None


def upgrade():
    # ScanTask: add celery_task_id and progress
    op.add_column("scan_tasks", sa.Column("celery_task_id", sa.String(255), nullable=True))
    op.add_column("scan_tasks", sa.Column("progress", sa.Integer, server_default="0"))
    op.create_index("ix_scan_tasks_celery_task_id", "scan_tasks", ["celery_task_id"])

    # Skill creation tasks table
    op.create_table(
        "skill_creation_tasks",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("mode", sa.String(20), server_default="generic"),
        sa.Column("config_json", sa.Text),
        sa.Column("status", sa.String(20), server_default="pending"),
        sa.Column("celery_task_id", sa.String(255), nullable=True),
        sa.Column("result_skill_name", sa.String(200), nullable=True),
        sa.Column("error_message", sa.Text, nullable=True),
        sa.Column("created_by", sa.Integer, sa.ForeignKey("users.id"), nullable=True),
        sa.Column("created_at", sa.DateTime),
        sa.Column("completed_at", sa.DateTime, nullable=True),
    )
    op.create_index("ix_skill_creation_tasks_celery", "skill_creation_tasks", ["celery_task_id"])


def downgrade():
    op.drop_table("skill_creation_tasks")
    op.drop_index("ix_scan_tasks_celery_task_id", table_name="scan_tasks")
    op.drop_column("scan_tasks", "progress")
    op.drop_column("scan_tasks", "celery_task_id")
