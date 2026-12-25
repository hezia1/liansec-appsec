"""Target-scoped false-positive memory for Agent Scan findings.

The deterministic matcher intentionally fails open: incomplete, unsupported,
or changed evidence remains reportable. Raw matched source text is reduced to a
SHA-256 digest before any memory is persisted or projected into an AI prompt.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any, Iterable, Mapping, Sequence

from sqlalchemy.orm import Session

from backend.agent_scan.ai.ai_scanner import BUILTIN_SKILL_FILES, SKILL_MAP
from backend.agent_scan.models import (
    AgentScanFalsePositiveMemory,
    AgentScanFinding,
    AgentScanTarget,
    AgentScanTask,
)
from backend.agent_scan.retest import agent_scan_finding_fingerprint
from backend.core.config import get_setting
from backend.core.redact import redact_json_leaves, redact_text
from backend.db.models import SkillMapping
from backend.services.skill_registry import (
    normalize_agent_skill_id,
    resolve_agent_scan_skill,
)


FP_MEMORY_SIGNATURE_VERSION = 1
_PROMPT_LIMIT_SETTING = "agent_scan_fp_memory_prompt_limit"
_PROMPT_MAX_CHARS_SETTING = "agent_scan_fp_memory_prompt_max_chars"
_PROMPT_LIMIT_DEFAULT = 50
_PROMPT_MAX_CHARS_DEFAULT = 12000
_PROMPT_INSTRUCTION = (
    "exact history is advisory for AI; report whenever mandatory evidence differs."
)


@dataclass(frozen=True)
class FindingMemorySignature:
    source: str
    category: str
    rule_id: str | None
    normalized_file_path: str
    finding_fingerprint: str | None
    matched_text_hash: str | None
    signature_hash: str
    signature_version: int
    is_matchable: bool


@dataclass(frozen=True)
class FpMemoryMatchContext:
    target_id: int
    skill_key: str
    memories: tuple[AgentScanFalsePositiveMemory, ...]


TARGET_FP_MEMORY_SUPPRESSION_TYPE = "target_fp_memory"
_SUPPRESSION_SNAPSHOT_FIELDS = (
    "memory_id",
    "signature_version",
    "signature_hash",
    "source",
    "category",
    "rule_id",
    "normalized_file_path",
    "finding_fingerprint",
    "matched_text_hash",
    "reason",
    "source_task_id",
    "source_run_id",
    "source_finding_id",
)
def is_target_fp_memory_suppressed(finding: AgentScanFinding) -> bool:
    return (
        getattr(finding, "suppression_type", None)
        == TARGET_FP_MEMORY_SUPPRESSION_TYPE
    )


def reportable_agent_scan_findings(
    findings: Iterable[AgentScanFinding],
) -> list[AgentScanFinding]:
    return [
        finding
        for finding in findings
        if not is_target_fp_memory_suppressed(finding)
    ]


def redacted_suppression_metadata(value: Any) -> dict[str, Any] | None:
    """Return only the immutable, non-evidence suppression snapshot fields."""
    if not isinstance(value, Mapping):
        return None
    redacted: dict[str, Any] = {}
    for key in _SUPPRESSION_SNAPSHOT_FIELDS:
        item = value.get(key)
        if item is None:
            continue
        if isinstance(item, str):
            item = redact_text(item)
        redacted[key] = item
    return redacted or None


def suppression_snapshot(
    memory: AgentScanFalsePositiveMemory,
) -> dict[str, Any]:
    """Build a redacted immutable snapshot without raw matched evidence."""
    snapshot = {
        "memory_id": memory.id,
        "signature_version": memory.signature_version,
        "signature_hash": memory.signature_hash,
        "source": memory.source,
        "category": memory.category,
        "rule_id": memory.rule_id,
        "normalized_file_path": memory.normalized_file_path,
        "finding_fingerprint": memory.finding_fingerprint,
        "matched_text_hash": memory.matched_text_hash,
        "reason": memory.reason,
        "source_task_id": memory.source_task_id,
        "source_run_id": memory.source_run_id,
        "source_finding_id": memory.source_finding_id,
    }
    return redacted_suppression_metadata(snapshot) or {}


def _finding_value(
    finding: Mapping[str, Any] | AgentScanFinding,
    key: str,
) -> Any:
    if isinstance(finding, Mapping):
        return finding.get(key)
    return getattr(finding, key, None)


def _normalized_string(value: object, *, lowercase: bool = False) -> str:
    try:
        normalized = str(value or "").strip()
    except Exception:
        return ""
    return normalized.lower() if lowercase else normalized


def _optional_string(value: object) -> str | None:
    return _normalized_string(value) or None


def _validated_sha256(value: object) -> str | None:
    candidate = _optional_string(value)
    if candidate is None or len(candidate) != 64:
        return None
    if any(character not in "0123456789abcdefABCDEF" for character in candidate):
        return None
    return candidate.lower()


def _normalized_skill_key(value: object) -> str:
    raw = _normalized_string(value)
    return normalize_agent_skill_id(raw) or ""


def normalize_matched_text(value: object) -> str:
    try:
        lines = (
            str(value or "")
            .replace("\r\n", "\n")
            .replace("\r", "\n")
            .split("\n")
        )
    except Exception:
        return ""
    return "\n".join(line.rstrip() for line in lines).strip("\n")


def normalize_finding_path(value: object) -> str:
    try:
        raw = str(value or "").replace("\\", "/").strip()
        path = PurePosixPath(raw)
    except (TypeError, ValueError):
        return ""
    windows_path = PureWindowsPath(raw)
    if windows_path.drive or windows_path.root:
        return ""
    if path.is_absolute() or ".." in path.parts:
        return ""
    parts = tuple(part for part in path.parts if part not in {"", "."})
    return str(PurePosixPath(*parts)) if parts else ""


def build_fp_memory_signature(
    finding: Mapping[str, Any] | AgentScanFinding,
) -> FindingMemorySignature:
    """Build the versioned exact-match signature without retaining raw text."""
    source = _normalized_string(_finding_value(finding, "source"), lowercase=True)
    category = _normalized_string(
        _finding_value(finding, "category"),
        lowercase=True,
    )
    rule_id = _optional_string(_finding_value(finding, "rule_id"))
    normalized_file_path = normalize_finding_path(
        _finding_value(finding, "file_path")
    )

    matched_text = normalize_matched_text(_finding_value(finding, "matched_text"))
    matched_text_hash = (
        hashlib.sha256(matched_text.encode("utf-8")).hexdigest()
        if matched_text
        else None
    )
    supplied_fingerprint = _optional_string(
        _finding_value(finding, "fingerprint")
    )
    if supplied_fingerprint is None:
        try:
            finding_fingerprint = _validated_sha256(
                agent_scan_finding_fingerprint(finding)
            )
        except Exception:
            finding_fingerprint = None
    else:
        finding_fingerprint = _validated_sha256(supplied_fingerprint)

    identity = {
        "category": category,
        "finding_fingerprint": finding_fingerprint,
        "matched_text_hash": matched_text_hash,
        "normalized_file_path": normalized_file_path,
        "rule_id": rule_id,
        "source": source,
    }
    encoded = json.dumps(
        identity,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    signature_hash = hashlib.sha256(encoded).hexdigest()
    is_matchable = bool(
        source
        and category
        and normalized_file_path
        and (finding_fingerprint or matched_text_hash)
    )
    return FindingMemorySignature(
        source=source,
        category=category,
        rule_id=rule_id,
        normalized_file_path=normalized_file_path,
        finding_fingerprint=finding_fingerprint,
        matched_text_hash=matched_text_hash,
        signature_hash=signature_hash,
        signature_version=FP_MEMORY_SIGNATURE_VERSION,
        is_matchable=is_matchable,
    )


def resolve_fp_memory_skill_key(
    db: Session,
    *,
    task: AgentScanTask,
) -> str:
    """Resolve a stable Skill identity independently from AI execution mode."""
    scan_config = task.scan_config if isinstance(task.scan_config, dict) else {}
    selected_skill_id = scan_config.get("ai_skill_id")
    skills = db.query(SkillMapping).all()
    try:
        resolved = resolve_agent_scan_skill(
            skills,
            task.target_type,
            selected_skill_id,
        )
    except ValueError:
        normalized_selected = _normalized_skill_key(selected_skill_id)
        if normalized_selected:
            db_mapping_exists = any(
                _normalized_skill_key(skill.skill_name) == normalized_selected
                for skill in skills
            )
            if db_mapping_exists or normalized_selected not in BUILTIN_SKILL_FILES:
                raise
            return normalized_selected
        fallback_name, _fallback_file = SKILL_MAP.get(
            task.target_type,
            SKILL_MAP["skill"],
        )
        resolved = fallback_name

    normalized = _normalized_skill_key(resolved)
    if not normalized:
        fallback_name, _fallback_file = SKILL_MAP.get(
            task.target_type,
            SKILL_MAP["skill"],
        )
        normalized = _normalized_skill_key(fallback_name)
    if not normalized:
        raise ValueError("Agent Scan false-positive memory Skill key is empty")
    return normalized


def _skill_mapping_for_key(
    db: Session,
    skill_key: str,
) -> SkillMapping | None:
    for skill in db.query(SkillMapping).all():
        if _normalized_skill_key(skill.skill_name) == skill_key:
            return skill
    return None


def upsert_target_fp_memory(
    db: Session,
    *,
    target: AgentScanTarget,
    task: AgentScanTask,
    finding: AgentScanFinding,
    skill_key: str,
    reason: str,
    created_by: int | None,
    applies_when: Any = None,
    still_report_when: Any = None,
    skill: SkillMapping | None = None,
) -> AgentScanFalsePositiveMemory:
    """Create or reactivate one logical memory, leaving commit to the caller."""
    if task.target_id != target.id or finding.scan_task_id != task.id:
        raise ValueError("FP memory provenance does not belong to the target task")
    normalized_skill_key = _normalized_skill_key(skill_key)
    if not normalized_skill_key:
        raise ValueError("Agent Scan false-positive memory Skill key is empty")

    signature = build_fp_memory_signature(finding)
    memory = (
        db.query(AgentScanFalsePositiveMemory)
        .filter(
            AgentScanFalsePositiveMemory.target_id == target.id,
            AgentScanFalsePositiveMemory.skill_key == normalized_skill_key,
            AgentScanFalsePositiveMemory.signature_version
            == signature.signature_version,
            AgentScanFalsePositiveMemory.signature_hash == signature.signature_hash,
        )
        .first()
    )
    resolved_skill = skill or _skill_mapping_for_key(db, normalized_skill_key)
    now = datetime.utcnow()
    title = _normalized_string(_finding_value(finding, "title"))
    if memory is None:
        memory = AgentScanFalsePositiveMemory(
            target_id=target.id,
            target_type=target.target_type,
            skill_id=resolved_skill.id if resolved_skill else None,
            skill_key=normalized_skill_key,
            source=signature.source,
            rule_id=signature.rule_id,
            category=signature.category,
            normalized_file_path=signature.normalized_file_path,
            finding_fingerprint=signature.finding_fingerprint,
            matched_text_hash=signature.matched_text_hash,
            signature_hash=signature.signature_hash,
            signature_version=signature.signature_version,
            title=title,
            reason=reason,
            applies_when=applies_when,
            still_report_when=still_report_when,
            source_task_id=task.id,
            source_run_id=finding.scan_run_id,
            source_finding_id=finding.id,
            created_by=created_by,
            status="active",
        )
        db.add(memory)
    else:
        memory.target_type = target.target_type
        memory.skill_id = resolved_skill.id if resolved_skill else memory.skill_id
        memory.source = signature.source
        memory.rule_id = signature.rule_id
        memory.category = signature.category
        memory.normalized_file_path = signature.normalized_file_path
        memory.finding_fingerprint = signature.finding_fingerprint
        memory.matched_text_hash = signature.matched_text_hash
        memory.title = title
        memory.reason = reason
        memory.applies_when = applies_when
        memory.still_report_when = still_report_when
        memory.source_task_id = task.id
        memory.source_run_id = finding.scan_run_id
        memory.source_finding_id = finding.id
        memory.status = "active"
        memory.deactivated_by = None
        memory.deactivated_reason = None
        memory.deactivated_at = None
        memory.updated_at = now

    db.flush()
    return memory


def deactivate_source_finding_memories(
    db: Session,
    *,
    source_finding_id: int,
    deactivated_by: int | None,
    reason: str | None,
) -> list[int]:
    """Deactivate only active memories whose provenance is this finding."""
    memories = (
        db.query(AgentScanFalsePositiveMemory)
        .filter(
            AgentScanFalsePositiveMemory.status == "active",
            AgentScanFalsePositiveMemory.source_finding_id == source_finding_id,
        )
        .order_by(AgentScanFalsePositiveMemory.id.asc())
        .all()
    )
    now = datetime.utcnow()
    for memory in memories:
        memory.status = "inactive"
        memory.deactivated_by = deactivated_by
        memory.deactivated_reason = reason
        memory.deactivated_at = now
        memory.updated_at = now
    db.flush()
    return [memory.id for memory in memories]


def load_active_target_memories(
    db: Session,
    *,
    target_id: int,
    skill_key: str,
) -> tuple[AgentScanFalsePositiveMemory, ...]:
    """Load the complete active exact-matcher set without prompt-size caps."""
    normalized_skill_key = _normalized_skill_key(skill_key)
    if not target_id or not normalized_skill_key:
        return ()
    memories = (
        db.query(AgentScanFalsePositiveMemory)
        .filter(
            AgentScanFalsePositiveMemory.target_id == target_id,
            AgentScanFalsePositiveMemory.skill_key == normalized_skill_key,
            AgentScanFalsePositiveMemory.status == "active",
        )
        .order_by(
            AgentScanFalsePositiveMemory.updated_at.desc(),
            AgentScanFalsePositiveMemory.id.desc(),
        )
        .all()
    )
    return tuple(memories)


def match_target_fp_memory(
    *,
    target_id: int,
    skill_key: str,
    finding_signature: FindingMemorySignature,
    memories: Sequence[AgentScanFalsePositiveMemory],
) -> AgentScanFalsePositiveMemory | None:
    """Return the first exact v1 memory match, or fail open with ``None``."""
    normalized_skill_key = _normalized_skill_key(skill_key)
    if (
        not target_id
        or not normalized_skill_key
        or finding_signature.signature_version != FP_MEMORY_SIGNATURE_VERSION
        or not finding_signature.is_matchable
    ):
        return None
    candidate_fingerprint = _validated_sha256(
        finding_signature.finding_fingerprint
    )
    candidate_matched_text_hash = _validated_sha256(
        finding_signature.matched_text_hash
    )
    if not candidate_fingerprint and not candidate_matched_text_hash:
        return None
    for memory in memories:
        try:
            if (
                memory.status != "active"
                or memory.signature_version != FP_MEMORY_SIGNATURE_VERSION
            ):
                continue
            if (
                memory.target_id != target_id
                or memory.skill_key != normalized_skill_key
            ):
                continue
            if (
                memory.source != finding_signature.source
                or memory.category != finding_signature.category
            ):
                continue
            if (
                memory.normalized_file_path
                != finding_signature.normalized_file_path
            ):
                continue
            if bool(memory.rule_id or finding_signature.rule_id) and (
                memory.rule_id != finding_signature.rule_id
            ):
                continue
            memory_fingerprint = _validated_sha256(
                memory.finding_fingerprint
            )
            memory_matched_text_hash = _validated_sha256(
                memory.matched_text_hash
            )
            strong_match = bool(
                memory_fingerprint
                and memory_fingerprint == candidate_fingerprint
            ) or bool(
                memory_matched_text_hash
                and memory_matched_text_hash == candidate_matched_text_hash
            )
        except Exception:
            continue
        if strong_match:
            return memory
    return None


def _setting_limit(key: str, default: int) -> int:
    try:
        return max(0, int(get_setting(key, str(default))))
    except (TypeError, ValueError):
        return default


def _redact_prompt_value(value: Any) -> Any:
    redacted = redact_json_leaves(value)
    if isinstance(redacted, dict):
        return {
            key: _redact_prompt_value(child)
            for key, child in redacted.items()
        }
    if isinstance(redacted, list):
        return [_redact_prompt_value(child) for child in redacted]
    if isinstance(redacted, str):
        return redact_text(redacted)
    return redacted


def _redacted_prompt_text(value: Any) -> str | None:
    if value is None:
        return None
    return redact_text(str(value))


def _prompt_memory_item(memory: AgentScanFalsePositiveMemory) -> dict[str, Any]:
    return {
        "id": memory.id,
        "signature_version": memory.signature_version,
        "signature_hash": _redacted_prompt_text(memory.signature_hash),
        "source": _redacted_prompt_text(memory.source),
        "category": _redacted_prompt_text(memory.category),
        "rule_id": _redacted_prompt_text(memory.rule_id),
        "normalized_file_path": _redacted_prompt_text(
            memory.normalized_file_path
        ),
        "finding_fingerprint": _redacted_prompt_text(
            _validated_sha256(memory.finding_fingerprint)
        ),
        "matched_text_hash": _redacted_prompt_text(
            _validated_sha256(memory.matched_text_hash)
        ),
        "title": _redacted_prompt_text(memory.title),
        "reason": _redacted_prompt_text(memory.reason),
        "applies_when": _redact_prompt_value(memory.applies_when),
        "still_report_when": _redact_prompt_value(memory.still_report_when),
    }


def _render_prompt(items: list[dict[str, Any]]) -> str:
    json_block = json.dumps(items, ensure_ascii=False, indent=2, sort_keys=True)
    return (
        "## Target False-Positive Memory\n"
        f"{_PROMPT_INSTRUCTION}\n"
        "```json\n"
        f"{json_block}\n"
        "```"
    )


def build_fp_memory_prompt_context(
    memories: Sequence[AgentScanFalsePositiveMemory],
) -> str:
    """Project active memory as a bounded, redacted advisory JSON block."""
    active = [memory for memory in memories if memory.status == "active"]
    if not active:
        return ""
    limit = _setting_limit(_PROMPT_LIMIT_SETTING, _PROMPT_LIMIT_DEFAULT)
    max_chars = _setting_limit(
        _PROMPT_MAX_CHARS_SETTING,
        _PROMPT_MAX_CHARS_DEFAULT,
    )
    if limit == 0 or max_chars == 0:
        return ""

    active.sort(
        key=lambda memory: (
            str(memory.updated_at or memory.created_at or ""),
            memory.id or 0,
        ),
        reverse=True,
    )
    selected: list[dict[str, Any]] = []
    for memory in active[:limit]:
        candidate = [*selected, _prompt_memory_item(memory)]
        if len(_render_prompt(candidate)) > max_chars:
            break
        selected = candidate

    context = _render_prompt(selected)
    return context if len(context) <= max_chars else ""
