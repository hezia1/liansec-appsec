"""Add batch_job table."""

revision = "057"
down_revision = "056"
branch_labels = None
depends_on = None


def upgrade():
    import sqlalchemy as sa
    from alembic import op

    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "batch_jobs" not in inspector.get_table_names():
        op.create_table(
            "batch_jobs",
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("job_type", sa.String(30), nullable=False),
            sa.Column("status", sa.String(20), server_default="pending"),
            sa.Column("total_count", sa.Integer, server_default="0"),
            sa.Column("success_count", sa.Integer, server_default="0"),
            sa.Column("failed_count", sa.Integer, server_default="0"),
            sa.Column("concurrency", sa.Integer, server_default="2"),
            sa.Column("items", sa.Text, nullable=True),
            sa.Column("validation_errors", sa.Text, nullable=True),
            sa.Column("options", sa.Text, nullable=True),
            sa.Column("created_by", sa.Integer, sa.ForeignKey("users.id"), nullable=True),
            sa.Column("created_at", sa.DateTime, server_default=sa.func.now()),
            sa.Column("completed_at", sa.DateTime, nullable=True),
        )


def downgrade():
    from alembic import op
    op.drop_table("batch_jobs")
