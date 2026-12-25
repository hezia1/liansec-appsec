"""Add Agent Scan risk profile severity fields.

Revision ID: 076_agent_scan_risk_profile
Revises: 071_report_share_filters, 075_src_report_status_boundary
Create Date: 2026-07-10
"""

import sqlalchemy as sa

try:
    from alembic import op
except Exception:  # pragma: no cover - Alembic is absent in some hot-patch runners
    op = None


revision = "076_agent_scan_risk_profile"
down_revision = ("071_report_share_filters", "075_src_report_status_boundary")
branch_labels = None
depends_on = None


def _get_bind():
    try:
        if op is not None:
            return op.get_bind()
    except Exception:
        pass
    from backend.core.database import engine

    return engine


def _execute(bind, sql: str) -> None:
    if hasattr(bind, "execute"):
        bind.execute(sa.text(sql))
        return
    with bind.begin() as conn:
        conn.execute(sa.text(sql))


def upgrade() -> None:
    bind = _get_bind()
    inspector = sa.inspect(bind)
    if "agent_scan_findings" not in inspector.get_table_names():
        return
    cols = {column["name"] for column in inspector.get_columns("agent_scan_findings")}
    if "original_severity" not in cols:
        _execute(
            bind,
            "ALTER TABLE agent_scan_findings ADD COLUMN original_severity VARCHAR(20)",
        )
    if "effective_severity" not in cols:
        _execute(
            bind,
            "ALTER TABLE agent_scan_findings ADD COLUMN effective_severity VARCHAR(20)",
        )
    if "severity_adjustment" not in cols:
        _execute(
            bind,
            "ALTER TABLE agent_scan_findings ADD COLUMN severity_adjustment JSON",
        )
    _execute(
        bind,
        "CREATE INDEX IF NOT EXISTS ix_agent_scan_findings_effective_severity "
        "ON agent_scan_findings (effective_severity)",
    )


def downgrade() -> None:
    bind = _get_bind()
    inspector = sa.inspect(bind)
    if "agent_scan_findings" not in inspector.get_table_names():
        return
    cols = {column["name"] for column in inspector.get_columns("agent_scan_findings")}
    if "severity_adjustment" in cols:
        _execute(bind, "ALTER TABLE agent_scan_findings DROP COLUMN severity_adjustment")
    if "effective_severity" in cols:
        _execute(bind, "ALTER TABLE agent_scan_findings DROP COLUMN effective_severity")
    if "original_severity" in cols:
        _execute(bind, "ALTER TABLE agent_scan_findings DROP COLUMN original_severity")
