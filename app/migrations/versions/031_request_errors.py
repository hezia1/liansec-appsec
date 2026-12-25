"""Create request_errors table — line A platform observability index.

Each row is one captured non-scan exception (HTTP handler / Celery task /
dispatcher fallback). The trace_id is the join key for ``audit_logs`` (Phase
2.5 will add ``audit_logs.trace_id``).

Invariant #5: this migration is run by ``backend/db/migrations.py`` on every
startup, so the upgrade body MUST be idempotent — guard with ``insp.has_table``.
The downgrade is dead code (the runner never invokes it) but kept for archival.

Invariant #1 / #9: ``details_json`` is ``Text`` (JSONB is not used in this
project and SQLite is the default backend).

Note: the project's migration runner calls ``upgrade()`` without any context,
so this module uses ``engine + text()`` directly — matching the style of the
other ``migrations/versions/*.py`` files (e.g. 025_scan_group_id.py). The
task-plan reference to ``alembic.op`` is not viable because ``op`` requires a
live alembic migration context, which the runner does not provide.

Revision ID: 031
"""
import logging

from sqlalchemy import inspect, text

def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)

revision = "031"
down_revision = "030"


def upgrade():
    insp = inspect(_get_engine())
    if insp.has_table("request_errors"):
        return

    with _get_engine().begin() as conn:
        conn.execute(text(
            """
            CREATE TABLE request_errors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                trace_id VARCHAR(64),
                created_at DATETIME NOT NULL,
                user_id INTEGER,
                route VARCHAR(500),
                method VARCHAR(10),
                status_code INTEGER,
                exception_class VARCHAR(200),
                brief_message VARCHAR(500),
                details_json TEXT,
                celery_task_id VARCHAR(100),
                source VARCHAR(30) NOT NULL
            )
            """
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_request_errors_trace_id "
            "ON request_errors (trace_id)"
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_request_errors_created_at "
            "ON request_errors (created_at)"
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_request_errors_user_id_created_at "
            "ON request_errors (user_id, created_at)"
        ))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_request_errors_status_code_created_at "
            "ON request_errors (status_code, created_at)"
        ))
        logger.info("Migration 031: created request_errors table + 4 indexes")


def downgrade():
    """Dead code — the project's migration runner never calls downgrade.

    Kept only for archival / manual rollback reference.
    """
    with _get_engine().begin() as conn:
        conn.execute(text("DROP INDEX IF EXISTS ix_request_errors_status_code_created_at"))
        conn.execute(text("DROP INDEX IF EXISTS ix_request_errors_user_id_created_at"))
        conn.execute(text("DROP INDEX IF EXISTS ix_request_errors_created_at"))
        conn.execute(text("DROP INDEX IF EXISTS ix_request_errors_trace_id"))
        conn.execute(text("DROP TABLE IF EXISTS request_errors"))
