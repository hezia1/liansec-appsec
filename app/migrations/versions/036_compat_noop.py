"""Compatibility no-op revision for historical Alembic chain.

Revision ID: 036
Revises: 034

Some older deployments still invoke ``alembic upgrade head`` during manual
recovery. Revision 037 references 036, but the historical repository no longer
contains that file, so Alembic fails while building the revision graph before
any migration code runs. The platform startup migration runner is authoritative
for hot patches; this no-op exists only to keep Alembic graph loading stable.
"""

revision = "036"
down_revision = "034"
branch_labels = None
depends_on = None


def upgrade():
    pass


def downgrade():
    pass
