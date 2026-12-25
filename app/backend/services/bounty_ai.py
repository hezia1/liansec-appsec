from __future__ import annotations

import json
import logging
import subprocess
from typing import Any

from backend.core.config import get_claude_env, get_setting

logger = logging.getLogger(__name__)
MAX_AI_STDOUT_CHARS = 1_000_000


def run_bounty_ai_json(
    prompt: str,
    *,
    timeout: int,
    purpose: str,
) -> dict[str, Any] | None:
    """Run the CLI AI parser and return a JSON object, or None on failure."""
    output_format = get_setting("claude_output_format", "json")
    max_turns = get_setting("claude_bounty_max_turns", "30")
    cmd = [
        "claude",
        "--print",
        "--output-format",
        str(output_format),
        "--max-turns",
        str(max_turns),
        "-p",
        prompt,
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=get_claude_env(),
        )
    except subprocess.TimeoutExpired:
        logger.warning("Bounty AI %s timed out after %ss", purpose, timeout)
        return None
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("Bounty AI %s failed before output: %s", purpose, exc)
        return None

    if result.returncode != 0:
        logger.warning(
            "Bounty AI %s exited %s: %s",
            purpose,
            result.returncode,
            (result.stderr or "")[:500],
        )
        return None

    return _parse_json_object((result.stdout or "")[:MAX_AI_STDOUT_CHARS])


def _parse_json_object(stdout: str) -> dict[str, Any] | None:
    direct = _loads_json_object(stdout)
    if direct is not None:
        return direct

    start = stdout.find("{")
    end = stdout.rfind("}")
    if start >= 0 and end > start:
        return _loads_json_object(stdout[start: end + 1])
    return None


def _loads_json_object(text: str) -> dict[str, Any] | None:
    try:
        obj = json.loads(text)
    except (TypeError, ValueError):
        return None

    if not isinstance(obj, dict):
        return None

    result = obj.get("result")
    if isinstance(result, str):
        nested = _loads_json_object(result)
        if nested is not None:
            return nested
    if isinstance(result, dict):
        return result
    return obj
