"""Add is_bundled flag to skill_mappings.

Revision: 019
Revises: 018
"""

def _get_engine():
    from backend.core.database import engine
    return engine

from sqlalchemy import inspect, text

revision = "019"
down_revision = "018"

# Skills that ship with the platform — not downloadable
BUNDLED_SKILLS = [
    "security-review-skill-creator",
    "sca-ai-denoise",
    "web-vuln-analyzer",
]


def upgrade():
    insp = inspect(_get_engine())
    columns = [c["name"] for c in insp.get_columns("skill_mappings")]
    if "is_bundled" not in columns:
        with _get_engine().begin() as conn:
            conn.execute(text("ALTER TABLE skill_mappings ADD COLUMN is_bundled BOOLEAN DEFAULT 0"))
            # Mark existing bundled skills
            for name in BUNDLED_SKILLS:
                conn.execute(
                    text("UPDATE skill_mappings SET is_bundled = 1 WHERE skill_name = :name"),
                    {"name": name},
                )


def downgrade():
    pass  # SQLite doesn't support DROP COLUMN easily
