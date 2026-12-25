"""Add agent scan tables.

Revision ID: 053
Revises: 052b
"""
from sqlalchemy import inspect, text

revision = "053"
down_revision = "052b"


def upgrade():
    from backend.core.database import engine

    insp = inspect(engine)
    existing = insp.get_table_names()

    with engine.begin() as conn:
        if "agent_scan_targets" not in existing:
            conn.execute(text("""
                CREATE TABLE agent_scan_targets (
                    id SERIAL PRIMARY KEY,
                    name VARCHAR(255) NOT NULL,
                    target_type VARCHAR(20) NOT NULL,
                    source_type VARCHAR(20) NOT NULL,
                    source_value TEXT NOT NULL,
                    source_hash VARCHAR(64),
                    metadata_json JSON,
                    created_by INTEGER REFERENCES users(id),
                    created_at TIMESTAMP DEFAULT NOW(),
                    updated_at TIMESTAMP DEFAULT NOW()
                )
            """))
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_agent_scan_targets_type ON agent_scan_targets (target_type)"
            ))

        if "agent_scan_tasks" not in existing:
            conn.execute(text("""
                CREATE TABLE agent_scan_tasks (
                    id SERIAL PRIMARY KEY,
                    target_id INTEGER NOT NULL REFERENCES agent_scan_targets(id),
                    status VARCHAR(20) NOT NULL DEFAULT 'pending',
                    scan_mode VARCHAR(20) NOT NULL,
                    target_type VARCHAR(20) NOT NULL,
                    scan_config JSON,
                    celery_task_id VARCHAR(255),
                    progress INTEGER DEFAULT 0,
                    started_at TIMESTAMP,
                    completed_at TIMESTAMP,
                    duration_ms INTEGER,
                    error_message TEXT,
                    log_text TEXT,
                    summary JSON,
                    trust_score FLOAT,
                    checklist JSON,
                    sandbox_status VARCHAR(20),
                    sandbox_result JSON,
                    created_by INTEGER REFERENCES users(id),
                    created_at TIMESTAMP DEFAULT NOW()
                )
            """))
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_agent_scan_tasks_status ON agent_scan_tasks (status)"
            ))
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_agent_scan_tasks_target_type ON agent_scan_tasks (target_type)"
            ))
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_agent_scan_tasks_celery ON agent_scan_tasks (celery_task_id)"
            ))

        if "agent_scan_findings" not in existing:
            conn.execute(text("""
                CREATE TABLE agent_scan_findings (
                    id SERIAL PRIMARY KEY,
                    scan_task_id INTEGER NOT NULL REFERENCES agent_scan_tasks(id) ON DELETE CASCADE,
                    source VARCHAR(20) NOT NULL,
                    category VARCHAR(50) NOT NULL,
                    rule_id VARCHAR(50),
                    title VARCHAR(500) NOT NULL,
                    severity VARCHAR(20) NOT NULL,
                    risk_tag VARCHAR(50),
                    file_path VARCHAR(500),
                    line_number INTEGER,
                    matched_text TEXT,
                    context TEXT,
                    description TEXT,
                    recommendation TEXT,
                    cwe_id VARCHAR(20),
                    target_types JSON,
                    raw_json JSON,
                    ai_verdict VARCHAR(10),
                    ai_confidence INTEGER,
                    ai_reason VARCHAR(500),
                    status VARCHAR(20) DEFAULT 'open',
                    created_at TIMESTAMP DEFAULT NOW()
                )
            """))
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_agent_scan_findings_task ON agent_scan_findings (scan_task_id)"
            ))
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_agent_scan_findings_severity ON agent_scan_findings (severity)"
            ))

        # Idempotent column adds for existing tables
        if "agent_scan_findings" in existing:
            cols = [c["name"] for c in insp.get_columns("agent_scan_findings")]
            if "ai_verdict" not in cols:
                conn.execute(text("ALTER TABLE agent_scan_findings ADD COLUMN ai_verdict VARCHAR(10)"))
            if "ai_confidence" not in cols:
                conn.execute(text("ALTER TABLE agent_scan_findings ADD COLUMN ai_confidence INTEGER"))
            if "ai_reason" not in cols:
                conn.execute(text("ALTER TABLE agent_scan_findings ADD COLUMN ai_reason VARCHAR(500)"))


def downgrade():
    from backend.core.database import engine
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS agent_scan_findings"))
        conn.execute(text("DROP TABLE IF EXISTS agent_scan_tasks"))
        conn.execute(text("DROP TABLE IF EXISTS agent_scan_targets"))
