"""Add SSOProvider table, extend User with SSO columns, upgrade viewer->user role.

Idempotent: checks for existing tables/columns before altering.
"""

from alembic import op  # noqa: F401 — alembic compat

revision = "020"
down_revision = "019"
branch_labels = None
depends_on = None


import logging
from sqlalchemy import inspect, text
def _get_engine():
    from backend.core.database import engine
    return engine


logger = logging.getLogger(__name__)


def upgrade():
    insp = inspect(_get_engine())

    with _get_engine().begin() as conn:
        # 1. Create sso_providers table
        if not insp.has_table("sso_providers"):
            conn.execute(text("""
                CREATE TABLE sso_providers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name VARCHAR(100) NOT NULL,
                    provider_type VARCHAR(20) DEFAULT 'oidc',
                    is_active BOOLEAN DEFAULT 1,
                    issuer_url VARCHAR(500) NOT NULL,
                    client_id VARCHAR(200) NOT NULL,
                    client_secret VARCHAR(500),
                    scopes VARCHAR(500) DEFAULT 'openid profile email',
                    authorization_endpoint VARCHAR(500),
                    token_endpoint VARCHAR(500),
                    jwks_uri VARCHAR(500),
                    userinfo_endpoint VARCHAR(500),
                    jwks_static TEXT,
                    username_claim VARCHAR(100) DEFAULT 'preferred_username',
                    email_claim VARCHAR(100) DEFAULT 'email',
                    groups_claim VARCHAR(100) DEFAULT 'groups',
                    role_mapping TEXT,
                    project_role_mapping TEXT,
                    created_at DATETIME,
                    updated_at DATETIME
                )
            """))
            logger.info("Migration 020: created sso_providers table")

        # 2. Add SSO columns to users table
        existing_cols = {c["name"] for c in insp.get_columns("users")}
        sso_columns = [
            ("sso_provider_id", "INTEGER REFERENCES sso_providers(id)"),
            ("sso_subject", "VARCHAR(500)"),
            ("sso_email", "VARCHAR(300)"),
            ("sso_groups", "TEXT"),
            ("last_sso_login", "DATETIME"),
        ]
        for col_name, col_type in sso_columns:
            if col_name not in existing_cols:
                conn.execute(text(f"ALTER TABLE users ADD COLUMN {col_name} {col_type}"))
                logger.info(f"Migration 020: added users.{col_name}")

        # 3. Upgrade existing non-admin users from 'viewer' to 'user'
        # (they previously had full operational access, viewer is now read-only)
        result = conn.execute(text(
            "UPDATE users SET role = 'user' WHERE role = 'viewer'"
        ))
        if result.rowcount:
            logger.info(f"Migration 020: upgraded {result.rowcount} viewer(s) to user role")
