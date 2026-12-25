from alembic import op
import sqlalchemy as sa


revision = "060"
down_revision = "059"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "scan_diagnostic_events" not in inspector.get_table_names():
        op.create_table(
            "scan_diagnostic_events",
            sa.Column(
                "id",
                sa.Integer(),
                primary_key=True,
                autoincrement=True,
            ),
            sa.Column(
                "project_id",
                sa.Integer(),
                sa.ForeignKey("projects.id"),
                nullable=True,
            ),
            sa.Column(
                "owner_user_id",
                sa.Integer(),
                sa.ForeignKey("users.id"),
                nullable=True,
            ),
            sa.Column("task_type", sa.String(length=30), nullable=False),
            sa.Column("task_id", sa.Integer(), nullable=False),
            sa.Column("stage", sa.String(length=80), nullable=False),
            sa.Column("tool", sa.String(length=80), nullable=False),
            sa.Column(
                "level",
                sa.String(length=20),
                nullable=False,
                server_default="info",
            ),
            sa.Column("message", sa.String(length=500), nullable=False),
            sa.Column("data_json", sa.Text(), nullable=True),
            sa.Column(
                "created_at",
                sa.DateTime(),
                nullable=False,
                server_default=sa.func.now(),
            ),
        )

    existing_indexes = {
        idx["name"] for idx in inspector.get_indexes("scan_diagnostic_events")
    }
    indexes = [
        ("ix_scan_diagnostic_events_project_id", ["project_id"]),
        ("ix_scan_diagnostic_events_owner_user_id", ["owner_user_id"]),
        ("ix_scan_diagnostic_events_task_type", ["task_type"]),
        ("ix_scan_diagnostic_events_task_id", ["task_id"]),
        ("ix_scan_diagnostic_events_stage", ["stage"]),
        ("ix_scan_diagnostic_events_level", ["level"]),
        ("ix_scan_diagnostic_events_created_at", ["created_at"]),
        (
            "ix_scan_diag_project_task_created",
            ["project_id", "task_type", "task_id", "created_at"],
        ),
        (
            "ix_scan_diag_owner_task_created",
            ["owner_user_id", "task_type", "task_id", "created_at"],
        ),
        ("ix_scan_diag_task_stage", ["task_type", "task_id", "stage"]),
        ("ix_scan_diag_level_created", ["level", "created_at"]),
    ]
    for index_name, columns in indexes:
        if index_name not in existing_indexes:
            op.create_index(index_name, "scan_diagnostic_events", columns)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "scan_diagnostic_events" not in inspector.get_table_names():
        return
    existing_indexes = {
        idx["name"] for idx in inspector.get_indexes("scan_diagnostic_events")
    }
    for index_name in (
        "ix_scan_diag_level_created",
        "ix_scan_diag_task_stage",
        "ix_scan_diag_owner_task_created",
        "ix_scan_diag_project_task_created",
        "ix_scan_diagnostic_events_created_at",
        "ix_scan_diagnostic_events_level",
        "ix_scan_diagnostic_events_stage",
        "ix_scan_diagnostic_events_task_id",
        "ix_scan_diagnostic_events_task_type",
        "ix_scan_diagnostic_events_owner_user_id",
        "ix_scan_diagnostic_events_project_id",
    ):
        if index_name in existing_indexes:
            op.drop_index(index_name, table_name="scan_diagnostic_events")
    op.drop_table("scan_diagnostic_events")
