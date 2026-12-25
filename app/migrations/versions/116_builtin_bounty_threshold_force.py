"""部署时强制把赏金规则集升级为内置阈值模板（三层策略）。

老模板（无 business_levels）不适配"基础赏金 x 业务系数"新逻辑：
对每一个规则集，若其任何版本的结构化内容都不等于当前内置模板，
则追加新版本（version_number = max+1，内容=内置模板）并发布为
current_version。历史版本保留，任务已绑定的 bounty_rule_version_id
不变（与迁移 114 语义一致）；内容已等于内置的集合幂等跳过。

Revision ID: 116_builtin_bounty_threshold_force
Revises: 115_merge_sca_bounty_heads
Create Date: 2026-09-08
"""

from __future__ import annotations

from contextlib import contextmanager

from sqlalchemy import text

try:
    from alembic import op
except Exception:  # pragma: no cover - direct startup runner fallback
    op = None


revision = "116_builtin_bounty_threshold_force"
down_revision = "115_merge_sca_bounty_heads"
branch_labels = None
depends_on = None


@contextmanager
def _migration_connection():
    if op is not None:
        try:
            bind = op.get_bind()
        except Exception:
            bind = None
        if bind is not None:
            yield bind
            return
    from backend.core.database import engine

    with engine.begin() as connection:
        yield connection


def upgrade() -> None:
    import json as _json

    from backend.db.builtin_bounty_template import (
        BUILTIN_SOURCE_TEXT,
        BUILTIN_STRUCTURED_RULES,
        structured_rules_match,
    )

    builtin_json = _json.dumps(BUILTIN_STRUCTURED_RULES, ensure_ascii=False)

    with _migration_connection() as conn:
        rule_sets = conn.execute(
            text("SELECT id FROM bounty_scoring_rule_sets")
        ).fetchall()
        for (rule_set_id,) in rule_sets:
            existing_versions = conn.execute(
                text(
                    "SELECT structured_rules_json FROM bounty_scoring_rule_versions "
                    "WHERE rule_set_id = :rid"
                ),
                {"rid": rule_set_id},
            ).fetchall()
            for (payload,) in existing_versions:
                if structured_rules_match(payload):
                    break  # 已存在当前内置内容，幂等跳过
            else:
                max_row = conn.execute(
                    text(
                        "SELECT COALESCE(MAX(version_number), 0) FROM "
                        "bounty_scoring_rule_versions WHERE rule_set_id = :rid"
                    ),
                    {"rid": rule_set_id},
                ).first()
                next_number = int(max_row[0]) + 1
                conn.execute(
                    text(
                        "INSERT INTO bounty_scoring_rule_versions "
                        "(rule_set_id, version_number, source_text, "
                        "structured_rules_json, status, published_at, "
                        "created_at) "
                        "VALUES (:rid, :num, :src, :structured, :status, "
                        "CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                    ),
                    {
                        "rid": rule_set_id,
                        "num": next_number,
                        "src": BUILTIN_SOURCE_TEXT,
                        "structured": builtin_json,
                        "status": "active",
                    },
                )
                new_version_row = conn.execute(
                    text(
                        "SELECT id FROM bounty_scoring_rule_versions "
                        "WHERE rule_set_id = :rid AND version_number = :num"
                    ),
                    {"rid": rule_set_id, "num": next_number},
                ).first()
                if new_version_row is not None:
                    conn.execute(
                        text(
                            "UPDATE bounty_scoring_rule_sets "
                            "SET current_version_id = :vid WHERE id = :rid"
                        ),
                        {"vid": new_version_row[0], "rid": rule_set_id},
                    )


def downgrade() -> None:
    """无法自动回退内容级覆盖；如需回退请人工发布上一版本为 current。"""
