"""Bounded system prompt fragments for plan/execute workflows."""

from __future__ import annotations

import json
from typing import Any

from backend.core.redact import redact_text


SYSTEM_PROMPT = """You are LianSec plan/execute orchestration.
Use only project-scoped blackboard facts supplied by the backend.
Do not include credentials, tokens, cookies, or raw private payloads.
Prefer deterministic next steps and request more evidence when facts are weak.
"""


def build_plan_execute_prompt(
    *,
    goal: str,
    blackboard: dict[str, Any],
    max_chars: int = 4000,
) -> str:
    safe_goal = redact_text(goal or "")[:500]
    safe_blackboard = redact_text(
        json.dumps(blackboard, ensure_ascii=False, sort_keys=True),
    )
    prompt = (
        f"{SYSTEM_PROMPT}\nGoal: {safe_goal}\n"
        f"Project blackboard JSON:\n{safe_blackboard}"
    )
    return prompt[:max_chars]
