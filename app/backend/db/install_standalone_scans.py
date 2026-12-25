"""Install standalone scan and Agent project associations on an existing PostgreSQL schema."""
from sqlalchemy import text

from backend.core.database import engine


def install(db_engine):
    if db_engine.dialect.name != "postgresql":
        raise RuntimeError("This maintenance migration requires PostgreSQL.")
    with db_engine.begin() as connection:
        connection.execute(text("SELECT pg_advisory_xact_lock(192837465, 20261123)"))
        for statement in (
            "ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS standalone_owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL",
            "ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS standalone_source VARCHAR(36)",
            "ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS standalone_language VARCHAR(80)",
            "ALTER TABLE scan_tasks ALTER COLUMN project_id DROP NOT NULL",
            "ALTER TABLE project_sboms ALTER COLUMN project_id DROP NOT NULL",
            "ALTER TABLE agent_scan_tasks ADD COLUMN IF NOT EXISTS project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL",
            "CREATE INDEX IF NOT EXISTS ix_scan_tasks_standalone_owner_id ON scan_tasks (standalone_owner_id)",
            "CREATE INDEX IF NOT EXISTS ix_agent_scan_tasks_project_id ON agent_scan_tasks (project_id)",
        ):
            connection.execute(text(statement))


if __name__ == "__main__":
    install(engine)
