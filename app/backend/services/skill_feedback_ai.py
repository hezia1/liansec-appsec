"""AI helper for controlled Skill patch proposal generation."""

import json
import logging
import re
import subprocess

from backend.core.config import get_claude_env, get_claude_model_args, get_setting

logger = logging.getLogger(__name__)


def build_skill_patch_prompt(context: dict, original_content: str) -> str:
    """Build a prompt that asks for a proposal, not a direct file edit."""
    if context.get("proposal_scope") == "target":
        return (
            "You are refining target-scoped Agent Scan false-positive memory.\n\n"
            "Return exactly one JSON object with these keys:\n"
            "- patch_kind: string, exactly false_positive_memory\n"
            "- memory_title: string\n"
            "- applies_when: array of narrow, evidence-based conditions\n"
            "- still_report_when: array of conditions where a real "
            "vulnerability must still be reported\n"
            "- rationale: string\n"
            "- risk_summary: string\n"
            "- confidence: string, one of low, medium, high\n\n"
            "Rules:\n"
            "- Refine only this target memory's guidance.\n"
            "- Do not propose or write Skill files.\n"
            "- Keep every condition bounded to the supplied exact evidence.\n"
            "- Do not include secrets, raw matched text, shell commands, or network callbacks.\n"
            "- Include at least one concrete still_report_when item.\n\n"
            "Redacted target-memory context:\n"
            f"{json.dumps(context, ensure_ascii=False, indent=2)}\n\n"
            "Canonical current target-memory JSON:\n"
            f"{original_content}\n"
        )
    return (
        "You are generating a conservative Skill patch proposal for LianSec.\n\n"
        "Return exactly one JSON object with these keys:\n"
        "- patch_kind: string, exactly false_positive_memory\n"
        "- memory_title: string\n"
        "- applies_when: array of narrow, evidence-based conditions\n"
        "- still_report_when: array of conditions where a real "
        "vulnerability must still be reported\n"
        "- rationale: string\n"
        "- risk_summary: string\n"
        "- confidence: string, one of low, medium, high\n\n"
        "Rules:\n"
        "- Produce a narrow proposal only; do not claim the patch was applied.\n"
        "- Do not rewrite SKILL.md and do not return proposed_content.\n"
        "- Do not add filesystem writes, shell commands, network callbacks, "
        "tokens, credentials, or path traversal targets.\n"
        "- Ground the false-positive rule in the supplied evidence.\n"
        "- Include at least one concrete still_report_when item.\n\n"
        "False-positive context:\n"
        f"{json.dumps(context, ensure_ascii=False, indent=2)}\n\n"
        "Current SKILL.md:\n"
        "```markdown\n"
        f"{original_content}\n"
        "```\n"
    )


def _extract_json_object(text: str) -> dict:
    """Extract and parse the first JSON object from CLI output."""
    stripped = text.strip()
    if stripped.startswith("{"):
        return json.loads(stripped)

    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", stripped, re.DOTALL)
    if fenced:
        return json.loads(fenced.group(1))

    start = stripped.find("{")
    if start < 0:
        raise ValueError("AI response did not contain a JSON object")

    decoder = json.JSONDecoder()
    obj, _ = decoder.raw_decode(stripped[start:])
    if not isinstance(obj, dict):
        raise ValueError("AI response JSON was not an object")
    return obj


def deterministic_fallback_proposal(context: dict, original_content: str) -> dict:
    """Return a safe proposal when the CLI is unavailable or unparseable."""
    reason = (
        str(context.get("false_positive_reason") or "").strip()
        or "Confirmed false-positive feedback"
    )
    file_path = str(context.get("file_path") or "").strip()
    target = f" for `{file_path}`" if file_path else ""
    return {
        "patch_kind": "false_positive_memory",
        "memory_title": f"False-positive calibration{target}",
        "applies_when": [
            "A legitimate business purpose is documented.",
            "Owner-only, HR-only, or role-scoped authorization is enforced server-side.",
            "No external reachability, export, logging, or third-party disclosure path exists.",
            f"Reviewer reason: {reason}",
        ],
        "still_report_when": [
            "Report when access control is missing, bypassable, frontend-only, or too broad.",
            "Report when internal PII is externally reachable or exported without authorization.",
            "Report when logs, reports, backups, or APIs expose sensitive employee data.",
            "Report when attacker-controlled input reaches a sensitive sink.",
            "Report when runtime configuration loads the file.",
            "Report when valid non-placeholder credentials are present.",
        ],
        "rationale": (
            "Claude proposal was unavailable; generated a conservative "
            "false-positive memory with explicit true-positive conditions."
        ),
        "risk_summary": (
            "Low risk because this records a narrow memory entry and keeps "
            "true-positive conditions explicit."
        ),
        "confidence": "medium",
    }


def _timeout_seconds() -> int:
    raw = get_setting("skill_feedback_claude_timeout", "180") or "180"
    try:
        return max(1, int(raw))
    except (TypeError, ValueError):
        return 180


def _valid_proposal(proposal: dict) -> bool:
    return (
        isinstance(proposal, dict)
        and proposal.get("patch_kind") == "false_positive_memory"
        and isinstance(proposal.get("memory_title"), str)
        and bool(proposal.get("memory_title", "").strip())
        and isinstance(proposal.get("applies_when"), list)
        and isinstance(proposal.get("still_report_when"), list)
        and any(str(item).strip() for item in proposal.get("still_report_when", []))
    )


def generate_skill_patch_proposal(context: dict, original_content: str) -> dict:
    """Generate a structured Skill patch proposal through Claude CLI."""
    prompt = build_skill_patch_prompt(context, original_content)
    cmd = ["claude", "--print", *get_claude_model_args(), "-p", prompt]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_timeout_seconds(),
            env=get_claude_env(),
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        logger.warning("skill_feedback_ai unavailable: %s", exc)
        return deterministic_fallback_proposal(context, original_content)

    if result.returncode != 0 or not (result.stdout or "").strip():
        logger.warning(
            "skill_feedback_ai failed rc=%s stderr=%s",
            result.returncode,
            (result.stderr or "")[-300:],
        )
        return deterministic_fallback_proposal(context, original_content)

    try:
        proposal = _extract_json_object(result.stdout)
    except (json.JSONDecodeError, ValueError) as exc:
        logger.warning("skill_feedback_ai parse failed: %s", exc)
        return deterministic_fallback_proposal(context, original_content)

    if not _valid_proposal(proposal):
        return deterministic_fallback_proposal(context, original_content)
    return proposal
