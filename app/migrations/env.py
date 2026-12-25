"""Alembic environment configuration.

Supports DATABASE_URL env var override for PostgreSQL (Docker deployments).
Falls back to alembic.ini sqlalchemy.url (SQLite for local dev).
"""

import os
from logging.config import fileConfig
from sqlalchemy import create_engine, pool
from alembic import context

# DATABASE_URL env var overrides alembic.ini (for Docker/PostgreSQL)
_db_url_override = os.environ.get("DATABASE_URL")

# Import models so Alembic can detect them.
# When DATABASE_URL points to PostgreSQL but psycopg2 isn't installed locally,
# backend.core.database import fails because it creates an engine at import time.
# In that case we run without target_metadata (raw SQL migrations still work).
try:
    from backend.core.database import Base
    from backend.db import models  # noqa: F401
    target_metadata = Base.metadata
except Exception:
    target_metadata = None

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

if _db_url_override:
    config.set_main_option("sqlalchemy.url", _db_url_override)


def run_migrations_offline():
    url = config.get_main_option("sqlalchemy.url")
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    url = config.get_main_option("sqlalchemy.url")
    connectable = create_engine(url, poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
