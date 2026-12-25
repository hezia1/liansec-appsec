"""Add SRC periodic task tables and extend SRCReportFinding with periodic fields.

Revision ID: 060_src_periodic_task
Revises: 059
Create Date: 2026-05-24
"""

import logging

from sqlalchemy import inspect, text

logger = logging.getLogger(__name__)

revision = "060_src_periodic_task"
down_revision = "059"
branch_labels = None
depends_on = None


def upgrade():
    from backend.core.database import engine

    insp = inspect(engine)
    existing = insp.get_table_names()

    with engine.begin() as conn:
        # --- src_periodic_tasks ---
        if "src_periodic_tasks" not in existing:
            conn.execute(text("""
                CREATE TABLE src_periodic_tasks (
                    id SERIAL PRIMARY KEY,
                    project_id INTEGER REFERENCES projects(id),
                    name VARCHAR(200) NOT NULL,
                    description TEXT,
                    skill_md_path VARCHAR(500),
                    skill_md_raw TEXT,
                    schedule_type VARCHAR(20) DEFAULT 'daily',
                    cron_expression VARCHAR(100),
                    time_window_start VARCHAR(5),
                    time_window_end VARCHAR(5),
                    auto_verify BOOLEAN DEFAULT TRUE,
                    webhook_type VARCHAR(20),
                    webhook_url VARCHAR(500),
                    status VARCHAR(20) DEFAULT 'active',
                    locked BOOLEAN DEFAULT FALSE,
                    created_by INTEGER REFERENCES users(id),
                    created_at TIMESTAMP DEFAULT NOW(),
                    updated_at TIMESTAMP DEFAULT NOW()
                )
            """))

        # --- src_periodic_executions ---
        if "src_periodic_executions" not in existing:
            conn.execute(text("""
                CREATE TABLE src_periodic_executions (
                    id SERIAL PRIMARY KEY,
                    task_id INTEGER NOT NULL REFERENCES src_periodic_tasks(id),
                    status VARCHAR(30) DEFAULT 'pending',
                    phase VARCHAR(30),
                    reports_fetched INTEGER DEFAULT 0,
                    findings_parsed INTEGER DEFAULT 0,
                    findings_verified INTEGER DEFAULT 0,
                    findings_valid INTEGER DEFAULT 0,
                    findings_false_positive INTEGER DEFAULT 0,
                    findings_unsupported INTEGER DEFAULT 0,
                    findings_submitted INTEGER DEFAULT 0,
                    notification_sent BOOLEAN DEFAULT FALSE,
                    notification_status VARCHAR(20),
                    error_message TEXT,
                    started_at TIMESTAMP DEFAULT NOW(),
                    completed_at TIMESTAMP,
                    created_at TIMESTAMP DEFAULT NOW()
                )
            """))

        # --- Extend src_report_findings ---
        if "src_report_findings" in existing:
            cols = {c["name"] for c in insp.get_columns("src_report_findings")}
            if "periodic_execution_id" not in cols:
                conn.execute(text(
                    "ALTER TABLE src_report_findings ADD COLUMN periodic_execution_id INTEGER "
                    "REFERENCES src_periodic_executions(id)"
                ))
            if "periodic_status" not in cols:
                conn.execute(text(
                    "ALTER TABLE src_report_findings ADD COLUMN periodic_status VARCHAR(30)"
                ))
            if "periodic_result" not in cols:
                conn.execute(text(
                    "ALTER TABLE src_report_findings ADD COLUMN periodic_result VARCHAR(30)"
                ))
            if "needs_credential" not in cols:
                conn.execute(text(
                    "ALTER TABLE src_report_findings ADD COLUMN needs_credential BOOLEAN DEFAULT FALSE"
                ))
            if "credential_data" not in cols:
                conn.execute(text(
                    "ALTER TABLE src_report_findings ADD COLUMN credential_data JSON"
                ))

    logger.info("Migration 060: created periodic task tables and extended src_report_findings")


def downgrade():
    from backend.core.database import engine

    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE src_report_findings DROP COLUMN IF EXISTS credential_data"))
        conn.execute(text("ALTER TABLE src_report_findings DROP COLUMN IF EXISTS needs_credential"))
        conn.execute(text("ALTER TABLE src_report_findings DROP COLUMN IF EXISTS periodic_result"))
        conn.execute(text("ALTER TABLE src_report_findings DROP COLUMN IF EXISTS periodic_status"))
        conn.execute(text("ALTER TABLE src_report_findings DROP COLUMN IF EXISTS periodic_execution_id"))
        conn.execute(text("DROP TABLE IF EXISTS src_periodic_executions"))
        conn.execute(text("DROP TABLE IF EXISTS src_periodic_tasks"))

    logger.info("Migration 060: removed periodic task tables from src_report_findings")
