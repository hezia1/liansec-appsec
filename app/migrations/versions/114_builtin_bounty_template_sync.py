"""存量库幂等同步内置标准赏金模板到已有规则集。

若内置规则集已存在但没有任何版本的结构化内容等于标准模板，
则追加一个新版本（version_number = max+1）并发布为 current，
不改动任务已有的 bounty_rule_version_id 绑定。

Revision ID: 114_builtin_bounty_template_sync
Revises: 113_periodic_task_notify_config
Create Date: 2026-09-03
"""

from __future__ import annotations

from contextlib import contextmanager

from sqlalchemy import text

try:
    from alembic import op
except Exception:  # pragma: no cover - direct startup runner fallback
    op = None

try:
    from backend.core.database import engine as _database_engine
except Exception:  # pragma: no cover - direct migration import fallback
    _database_engine = None

engine = _database_engine

revision = "114_builtin_bounty_template_sync"
down_revision = "113_periodic_task_notify_config"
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
    global engine
    if engine is None:
        from backend.core.database import engine as _database_engine

        engine = _database_engine
    with engine.begin() as connection:
        yield connection


def upgrade() -> None:
    from backend.db.builtin_bounty_template import (
        BUILTIN_RULE_SET_NAME,
        BUILTIN_SOURCE_TEXT,
        BUILTIN_STRUCTURED_RULES,
        structured_rules_match,
    )

    with _migration_connection() as conn:
        row = conn.execute(
            text("SELECT id, current_version_id FROM bounty_scoring_rule_sets "
                 "WHERE name = :name"),
            {"name": BUILTIN_RULE_SET_NAME},
        ).first()
        if row is None:
            # 新库由 seed 创建；存量没有该集则不动
            return
        rule_set_id = row[0]

        existing_versions = conn.execute(
            text("SELECT structured_rules_json FROM bounty_scoring_rule_versions "
                 "WHERE rule_set_id = :rid"),
            {"rid": rule_set_id},
        ).fetchall()
        for (payload,) in existing_versions:
            if structured_rules_match(payload):
                return  # 已存在标准版内容，幂等跳过

        max_row = conn.execute(
            text("SELECT COALESCE(MAX(version_number), 0) FROM "
                 "bounty_scoring_rule_versions WHERE rule_set_id = :rid"),
            {"rid": rule_set_id},
        ).first()
        next_number = int(max_row[0]) + 1

        import json as _json

        conn.execute(
            text(
                "INSERT INTO bounty_scoring_rule_versions "
                "(rule_set_id, version_number, source_text, structured_rules_json, "
                "status, published_at, created_at) "
                "VALUES (:rid, :num, :src, :structured, :status, "
                "CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            ),
            {
                "rid": rule_set_id,
                "num": next_number,
                "src": BUILTIN_SOURCE_TEXT,
                "structured": _json.dumps(BUILTIN_STRUCTURED_RULES, ensure_ascii=False),
                "status": "active",
            },
        )
        new_version_row = conn.execute(
            text("SELECT id FROM bounty_scoring_rule_versions WHERE rule_set_id = :rid "
                 "AND version_number = :num"),
            {"rid": rule_set_id, "num": next_number},
        ).first()
        if new_version_row is not None:
            conn.execute(
                text("UPDATE bounty_scoring_rule_sets SET current_version_id = :vid "
                     "WHERE id = :rid"),
                {"vid": new_version_row[0], "rid": rule_set_id},
            )


def downgrade() -> None:
    pass
