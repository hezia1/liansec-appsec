"""Add ``trace_id`` column to ``audit_logs`` (Phase 2.5).

Phase 3's ``/api/admin/failures/{trace_id}`` detail endpoint joins
``audit_logs`` rows by ``trace_id`` to give an admin a single-pane view
of "what writes happened during this failed request". Without this
column the join is impossible.

Invariant #5 / F-P1-1: this project's migration runner
(``backend/db/migrations.py::_run_versioned_migrations``) calls
``upgrade()`` directly without an alembic ``MigrationContext`` — so
``alembic.op.*`` calls would raise ``op is not initialized`` and be
silently swallowed by the runner's bare-except. We therefore use the
raw ``engine + text()`` style (matching ``031_request_errors.py`` /
``025_scan_group_id.py``).

Idempotent: re-running this migration after the column already exists
is a no-op.

Revision ID: 032
"""
import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "032"
down_revision = "031"


def upgrade():
    insp = inspect(_get_engine())
    if not insp.has_table("audit_logs"):
        # The base schema creates audit_logs via Base.metadata.create_all
        # before migrations run, but be defensive — nothing to do.
        return

    existing_cols = {c["name"] for c in insp.get_columns("audit_logs")}
    if "trace_id" in existing_cols:
        return

    with _get_engine().begin() as conn:
        conn.execute(text(
            "ALTER TABLE audit_logs ADD COLUMN trace_id VARCHAR(64)"
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_audit_logs_trace_id "
            "ON audit_logs (trace_id)"
        ))
        logger.info("Migration 032: added audit_logs.trace_id column + index")


def downgrade():
    """Dead code — runner never invokes downgrade. Kept for archival."""
    with _get_engine().begin() as conn:
        conn.execute(text("DROP INDEX IF EXISTS ix_audit_logs_trace_id"))
        # SQLite cannot DROP COLUMN before 3.35; PostgreSQL can. Best-effort.
        try:
            conn.execute(text("ALTER TABLE audit_logs DROP COLUMN trace_id"))
        except Exception:
            pass
