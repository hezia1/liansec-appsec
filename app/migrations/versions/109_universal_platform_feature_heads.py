"""Merge Agent Scan FP memory and webhook/IaC feature heads.

Revision ID: 109_universal_platform_feature_heads
Revises: 078_agent_scan_target_fp_memory, 107_pr_webhook_throttle_default_windows
"""

revision = "109_universal_platform_feature_heads"
down_revision = (
    "078_agent_scan_target_fp_memory",
    "107_pr_webhook_throttle_default_windows",
)
branch_labels = None
depends_on = None


def upgrade():
    pass


def downgrade():
    pass
