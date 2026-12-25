"""Controlled Skill false-positive feedback proposal service."""

import difflib
import json
import logging
import re
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from sqlalchemy import and_, false, or_, true
from sqlalchemy.orm import Session

from backend.core.auth import get_user_project_ids
from backend.core.audit import audit_logger
from backend.core.module_permissions import has_module_access, has_module_admin, require_module_write_access
from backend.agent_scan.models import (
    AgentScanFalsePositiveMemory,
    AgentScanFinding,
    AgentScanTarget,
    AgentScanTask,
)
from backend.db.models import (
    ProjectSkill,
    ProjectVulnerability,
    ScanFinding,
    ScanTask,
    SkillMapping,
    SkillPatchApplicationLog,
    SkillPatchProposal,
    User,
)
from backend.services.skill_content import (
    compute_content_hash,
    read_editable_skill_content,
    read_skill_content_for_proposal,
    skill_dir_for,
    update_editable_skill_content,
)
from backend.services.skill_feedback_ai import (
    deterministic_fallback_proposal,
    generate_skill_patch_proposal as ai_generate_skill_patch_proposal,
)
from backend.services.skill_false_positive_memory import (
    build_false_positive_memory_payload,
    ensure_false_positive_memory_hint,
    memory_detail_path,
    memory_index_path,
    rebuild_false_positive_index,
    render_false_positive_detail,
    render_false_positive_index,
    run_false_positive_memory_quality_gate,
)
from backend.services.skill_permissions import (
    can_manage_any_skill,
    check_skill_manage_access,
    check_skill_read_access,
    is_legacy_unrestricted_user,
    require_skills_write_access,
)
from backend.services.skill_registry import (
    normalize_agent_skill_id,
    resolve_agent_scan_skill,
    skill_matches,
)

logger = logging.getLogger(__name__)

TARGET_PROPOSAL_SCOPE = "target"
GLOBAL_SKILL_PROPOSAL_SCOPE = "global_skill"
PROPOSAL_SCOPES = {TARGET_PROPOSAL_SCOPE, GLOBAL_SKILL_PROPOSAL_SCOPE}


@dataclass(frozen=True)
class ResolvedSkillTarget:
    skill: SkillMapping
    source_skill_used: str | None
    project_id: int | None
    branch: str | None
    scan_task_id: int | None
    finding: ScanFinding | None
    project_vulnerability: ProjectVulnerability | None
    agent_scan_finding: AgentScanFinding | None
    agent_scan_task_id: int | None
    fingerprint: str | None


def _load_finding(db: Session, finding: ScanFinding | int | None) -> ScanFinding | None:
    if finding is None:
        return None
    if isinstance(finding, ScanFinding):
        return finding
    found = db.query(ScanFinding).filter_by(id=finding).first()
    if not found:
        raise HTTPException(status_code=404, detail="Finding not found")
    return found


def _load_project_vulnerability(
    db: Session,
    project_vulnerability: ProjectVulnerability | int | None,
) -> ProjectVulnerability | None:
    if project_vulnerability is None:
        return None
    if isinstance(project_vulnerability, ProjectVulnerability):
        return project_vulnerability
    found = db.query(ProjectVulnerability).filter_by(id=project_vulnerability).first()
    if not found:
        raise HTTPException(status_code=404, detail="Project vulnerability not found")
    return found


def _load_agent_scan_finding(
    db: Session,
    agent_scan_finding: AgentScanFinding | int | None,
) -> AgentScanFinding | None:
    if agent_scan_finding is None:
        return None
    if isinstance(agent_scan_finding, AgentScanFinding):
        return agent_scan_finding
    found = db.query(AgentScanFinding).filter_by(id=agent_scan_finding).first()
    if not found:
        raise HTTPException(status_code=404, detail="Agent Scan finding not found")
    return found


def _load_skill(db: Session, skill_id: int | None) -> SkillMapping | None:
    if skill_id is None:
        return None
    skill = db.query(SkillMapping).filter_by(id=skill_id).first()
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")
    return skill


def _skill_by_name(db: Session, name: str | None) -> SkillMapping | None:
    if not name:
        return None
    return db.query(SkillMapping).filter(SkillMapping.skill_name == name).first()


def _agent_scan_skill_by_normalized_id(
    db: Session,
    normalized_skill_id: str | None,
) -> SkillMapping | None:
    if not normalized_skill_id:
        return None
    wanted = normalize_agent_skill_id(normalized_skill_id)
    for skill in db.query(SkillMapping).all():
        if (
            normalize_agent_skill_id(skill.skill_name) == wanted
            and skill_matches(skill, purpose="agent_scan")
        ):
            return skill
    return None


def _primary_or_single_project_skill(
    db: Session,
    project_id: int | None,
) -> SkillMapping | None:
    if project_id is None:
        return None
    primary = (
        db.query(ProjectSkill)
        .filter(
            ProjectSkill.project_id == project_id,
            ProjectSkill.is_primary.is_(True),
        )
        .first()
    )
    if primary:
        return db.query(SkillMapping).filter_by(id=primary.skill_id).first()

    assignments = (
        db.query(ProjectSkill).filter(ProjectSkill.project_id == project_id).all()
    )
    if len(assignments) == 1:
        return db.query(SkillMapping).filter_by(id=assignments[0].skill_id).first()
    if len(assignments) > 1:
        raise HTTPException(
            status_code=409,
            detail="Multiple candidate Skills found; select a Skill manually",
        )
    return None


def resolve_target_skill(
    db: Session,
    finding: ScanFinding | int | None = None,
    project_vulnerability: ProjectVulnerability | int | None = None,
    agent_scan_finding: AgentScanFinding | int | None = None,
    explicit_skill_id: int | None = None,
    **legacy_kwargs: Any,
) -> ResolvedSkillTarget:
    """Resolve the Skill that should receive feedback.

    Accepts object-oriented Task 3 arguments and legacy `*_id` aliases so
    API/MCP callers can remain thin.
    """
    finding = _load_finding(
        db,
        finding if finding is not None else legacy_kwargs.get("finding_id"),
    )
    project_vulnerability = _load_project_vulnerability(
        db,
        (
            project_vulnerability
            if project_vulnerability is not None
            else legacy_kwargs.get("project_vulnerability_id")
        ),
    )
    agent_scan_finding = _load_agent_scan_finding(
        db,
        (
            agent_scan_finding
            if agent_scan_finding is not None
            else legacy_kwargs.get("agent_scan_finding_id")
        ),
    )
    explicit_skill = _load_skill(
        db,
        explicit_skill_id
        if explicit_skill_id is not None
        else legacy_kwargs.get("skill_id"),
    )

    task = None
    if finding:
        task = db.query(ScanTask).filter_by(id=finding.scan_task_id).first()
        if not task:
            raise HTTPException(status_code=404, detail="Finding scan task not found")
    agent_scan_task = None
    if agent_scan_finding:
        agent_scan_task = (
            db.query(AgentScanTask)
            .filter_by(id=agent_scan_finding.scan_task_id)
            .first()
        )
        if not agent_scan_task:
            raise HTTPException(status_code=404, detail="Agent Scan task not found")

    source_skill_used = None
    project_id = None
    branch = None
    scan_task_id = None
    agent_scan_task_id = None
    fingerprint = None

    if task:
        source_skill_used = task.skill_used
        project_id = task.project_id
        branch = task.branch
        scan_task_id = task.id
        fingerprint = finding.fingerprint
    if project_vulnerability:
        source_skill_used = project_vulnerability.skill_used or source_skill_used
        project_id = project_vulnerability.project_id or project_id
        branch = project_vulnerability.branch or branch
        fingerprint = project_vulnerability.fingerprint or fingerprint
    if agent_scan_task and agent_scan_finding:
        scan_config = (
            agent_scan_task.scan_config
            if isinstance(agent_scan_task.scan_config, dict)
            else {}
        )
        requested_skill_id = scan_config.get("ai_skill_id")
        if not requested_skill_id:
            try:
                requested_skill_id = resolve_agent_scan_skill(
                    db.query(SkillMapping).all(),
                    agent_scan_task.target_type,
                    None,
                )
            except ValueError:
                requested_skill_id = None
        source_skill_used = str(requested_skill_id or "")
        agent_scan_task_id = agent_scan_task.id
        fingerprint = f"agent_scan:{agent_scan_finding.id}"

    resolved = (
        explicit_skill
        or _skill_by_name(db, source_skill_used)
        or _agent_scan_skill_by_normalized_id(db, source_skill_used)
        or _primary_or_single_project_skill(db, project_id)
    )
    if not resolved:
        raise HTTPException(
            status_code=409,
            detail="Target Skill could not be resolved; select a Skill manually",
        )

    return ResolvedSkillTarget(
        skill=resolved,
        source_skill_used=source_skill_used,
        project_id=project_id,
        branch=branch,
        scan_task_id=scan_task_id,
        finding=finding,
        project_vulnerability=project_vulnerability,
        agent_scan_finding=agent_scan_finding,
        agent_scan_task_id=agent_scan_task_id,
        fingerprint=fingerprint,
    )


def _combined_text(*values: str | None) -> str:
    return "\n".join(value for value in values if value).lower()


def _added_diff_text(diff_text: str) -> str:
    """Return only newly added diff lines for quality-gate content checks."""
    lines: list[str] = []
    for line in (diff_text or "").splitlines():
        if line.startswith("+++") or line.startswith("+@@"):
            continue
        if line.startswith("+"):
            lines.append(line[1:])
    return "\n".join(lines)


def _has_still_report_when(proposed_content: str, feedback_context: dict) -> bool:
    values = feedback_context.get("still_report_when")
    if isinstance(values, list) and any(str(item).strip() for item in values):
        return True
    return "still report when" in proposed_content.lower()


def _contains_secret(text: str) -> bool:
    patterns = [
        r"\bsk-[A-Za-z0-9_-]{6,}",
        (
            r"\b(?:api[_-]?key|token|secret|password)\s*[:=]\s*"
            r"['\"]?[A-Za-z0-9_/+=.-]{4,}"
        ),
        r"\bgh[pousr]_[A-Za-z0-9_]{12,}",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    ]
    return any(re.search(pattern, text, flags=re.IGNORECASE) for pattern in patterns)


def _redact_secret_like_values(value: str) -> str:
    redacted = value
    patterns = [
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----.*?"
        r"-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        r"\bsk-[A-Za-z0-9_-]{6,}",
        r"\bgh[pousr]_[A-Za-z0-9_]{12,}",
        (
            r"\b(?:api[_-]?key|token|secret|password)\s*[:=]\s*"
            r"['\"]?[^\s/,'\";]+"
        ),
    ]
    for pattern in patterns:
        redacted = re.sub(
            pattern,
            "[REDACTED]",
            redacted,
            flags=re.IGNORECASE | re.DOTALL,
        )
    return redacted


def _redact_and_bound_field(
    value: Any,
    max_length: int,
) -> tuple[Any, bool, bool]:
    if value is None or not isinstance(value, str):
        return value, False, False
    redacted = _redact_secret_like_values(value)
    was_redacted = redacted != value
    was_truncated = len(redacted) > max_length
    if was_truncated:
        redacted = redacted[: max_length - 15].rstrip() + "...[TRUNCATED]"
    return redacted, was_redacted, was_truncated


def _normalize_feedback_context(context: dict) -> dict:
    normalized = dict(context)
    redacted_fields: list[str] = []
    truncated_fields: list[str] = []
    limits = {
        "false_positive_reason": 1000,
        "title": 1000,
        "file_path": 500,
        "severity": 500,
        "source": 500,
        "source_skill_used": 500,
        "target_skill_name": 500,
        "branch": 500,
        "fingerprint": 500,
        "cwe_id": 500,
        "reviewer_comment": 1000,
        "proposal_mode": 500,
    }
    string_fields = {
        field
        for field, value in normalized.items()
        if isinstance(value, str)
    }
    for field in string_fields:
        limit = limits.get(field, 1000)
        value, was_redacted, was_truncated = _redact_and_bound_field(
            normalized.get(field),
            limit,
        )
        normalized[field] = value
        if was_redacted:
            redacted_fields.append(field)
        if was_truncated:
            truncated_fields.append(field)
    normalized["context_redacted_fields"] = redacted_fields
    normalized["context_truncated_fields"] = truncated_fields
    normalized["context_redacted"] = bool(redacted_fields)
    normalized["context_truncated"] = bool(truncated_fields)
    return normalized


def run_skill_patch_quality_gate(
    original_content: str,
    proposed_content: str,
    diff_text: str,
    feedback_context: dict,
) -> dict:
    """Reject broad, unsafe, or unreviewable Skill patch proposals."""
    original_content = original_content or ""
    proposed_content = proposed_content or ""
    diff_text = diff_text or ""
    feedback_context = feedback_context or {}
    added_text = _added_diff_text(diff_text)
    new_text = _combined_text(added_text or proposed_content)
    codes: list[str] = []
    warnings: list[str] = []

    broad_patterns = [
        r"\bignore\s+all\s+cwe\b",
        r"\bsuppress\s+all\b",
        r"\bnever\s+report\b",
        r"\ballowlist\s+all\b",
        r"\bignore\s+all\s+(?:high|critical|medium|low|info)\b",
        r"\bignore\s+all\s+(?:sql injection|xss|ssrf|rce|secrets?)\b",
        r"\bsuppress\s+(?:all\s+)?(?:severity|category|categories)\b",
        r"\bskip\s+(?:all\s+)?(?:cwe|severity|category|categories)\b",
        r"\bdowngrade\s+(?:severity\s+)?globally\b",
        r"\bdisable\s+(?:this\s+)?(?:rule|skill|category|cwe)\b",
    ]
    cwe_or_category = (
        r"(?:cwe-\d{1,5}|sql injection|xss|ssrf|rce|secrets?|"
        r"path traversal|command injection|xxe|idor|auth(?:entication|orization)? "
        r"bypass)"
    )
    broad_scope = (
        r"(?:everywhere|globally|always|in\s+all|all\s+contexts?|"
        r"for\s+all\s+[a-z0-9_-]+|across\s+the\s+codebase|"
        r"across\s+all\s+[a-z0-9_-]+|all\s+(?:occurrences|instances))"
    )
    broad_patterns.extend(
        [
            rf"\bnever\s+report\s+{cwe_or_category}\b",
            rf"\bdisable\s+{cwe_or_category}\b",
            rf"\b(?:ignore|suppress|skip)\s+(?:all\s+)?{cwe_or_category}"
            rf"\s+{broad_scope}\b",
            rf"\bdo\s+not\s+(?:report|flag|raise)\s+{cwe_or_category}"
            rf"\s+{broad_scope}\b",
            rf"\b(?:exclude|omit)\s+{cwe_or_category}\s+{broad_scope}\b",
            rf"\b(?:ignore|suppress|skip)\s+all\s+{cwe_or_category}\b",
        ]
    )
    if any(re.search(pattern, new_text) for pattern in broad_patterns):
        codes.append("broad_suppression")
        warnings.append("Patch appears to suppress a broad category.")

    if not _has_still_report_when(proposed_content, feedback_context):
        codes.append("missing_still_report_when")
        warnings.append(
            "Patch must include conditions where real vulnerabilities are still reported."
        )

    if "../" in added_text or "..\\" in added_text:
        codes.append("path_traversal")
        warnings.append("Patch contains path traversal markers.")

    if _contains_secret(_combined_text(added_text)):
        codes.append("secret_introduced")
        warnings.append("Patch appears to introduce secret-like material.")

    unsafe_patterns = [
        r"\bbash\s+-c\b",
        r"\bsh\s+-c\b",
        r"\bshell\s*=\s*true\b",
        r"\bcurl\s+https?://",
        r"\bwget\s+https?://",
        r"\bnc\s+-",
        r"\bnetcat\b",
        r"\bchmod\s+\+x\b",
        r"\bwrite_file\b",
        r"\bexecute\s+command\b",
        r"\brun\s+(?:a\s+)?shell\s+command\b",
    ]
    if any(re.search(pattern, new_text) for pattern in unsafe_patterns):
        codes.append("unsafe_tool_instruction")
        warnings.append(
            "Patch appears to introduce unsafe tool or command instructions."
        )

    schema_terms = ("json", "schema", "finding", "output")
    if original_content and any(
        term in original_content.lower() for term in schema_terms
    ):
        if not any(term in proposed_content.lower() for term in schema_terms):
            codes.append("output_schema_missing")
            warnings.append(
                "Updated Skill content appears to omit finding output schema guidance."
            )

    taxonomy_terms = ("cwe", "owasp")
    if original_content and any(
        term in original_content.lower() for term in taxonomy_terms
    ):
        if not any(term in proposed_content.lower() for term in taxonomy_terms):
            codes.append("security_taxonomy_missing")
            warnings.append("Updated Skill content appears to omit CWE/OWASP coverage.")

    audit_terms = ("audit", "review", "verify")
    if original_content and any(
        term in original_content.lower() for term in audit_terms
    ):
        if not any(term in proposed_content.lower() for term in audit_terms):
            codes.append("audit_steps_missing")
            warnings.append("Updated Skill content appears to omit audit/review steps.")

    hard_codes = {
        "broad_suppression",
        "missing_still_report_when",
        "path_traversal",
        "secret_introduced",
        "unsafe_tool_instruction",
    }
    if any(code in hard_codes for code in codes):
        level = "error"
    elif codes:
        level = "warning"
    else:
        level = "pass"
    return {"level": level, "codes": codes, "warnings": warnings}


def _project_accessible(db: Session, user: User, project_id: int | None) -> bool:
    if project_id is None:
        return True
    return project_id in set(get_user_project_ids(db, user))


def _proposal_scope(proposal: SkillPatchProposal) -> str:
    return getattr(proposal, "proposal_scope", None) or GLOBAL_SKILL_PROPOSAL_SCOPE


def _assert_agent_scan_target_access(
    db: Session,
    user: User,
    target: AgentScanTarget,
) -> None:
    if not has_module_access(db, user, "agent_scan"):
        raise HTTPException(
            status_code=403,
            detail="No access to Agent Scan module",
        )
    if user.role == "admin" or has_module_admin(db, user, "agent_scan"):
        return
    if target.created_by != user.id:
        raise HTTPException(
            status_code=403,
            detail="No access to this Agent Scan target",
        )


def _target_for_agent_scan_task(
    db: Session,
    agent_scan_task_id: int | None,
) -> AgentScanTarget:
    task = (
        db.query(AgentScanTask).filter_by(id=agent_scan_task_id).first()
        if agent_scan_task_id is not None
        else None
    )
    if not task:
        raise HTTPException(status_code=404, detail="Agent Scan task not found")
    target = db.query(AgentScanTarget).filter_by(id=task.target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Agent Scan target not found")
    return target


def _target_memory_for_proposal(
    db: Session,
    proposal: SkillPatchProposal,
) -> AgentScanFalsePositiveMemory:
    memory_id = getattr(proposal, "agent_scan_fp_memory_id", None)
    memory = (
        db.query(AgentScanFalsePositiveMemory).filter_by(id=memory_id).first()
        if memory_id is not None
        else None
    )
    if not memory:
        raise HTTPException(
            status_code=409,
            detail="Target false-positive memory is unavailable",
        )
    return memory


def assert_proposal_read_access(
    db: Session,
    user: User,
    proposal: SkillPatchProposal,
) -> None:
    if _proposal_scope(proposal) == TARGET_PROPOSAL_SCOPE:
        memory = _target_memory_for_proposal(db, proposal)
        target = db.query(AgentScanTarget).filter_by(id=memory.target_id).first()
        if not target:
            raise HTTPException(
                status_code=404,
                detail="Agent Scan target not found",
            )
        _assert_agent_scan_target_access(db, user, target)
        return
    check_skill_read_access(db, user, proposal.skill)
    if not _project_accessible(db, user, proposal.project_id):
        raise HTTPException(status_code=403, detail="No access to this proposal")


def assert_feedback_source_access(
    db: Session,
    user: User,
    target: ResolvedSkillTarget,
    *,
    proposal_scope: str = GLOBAL_SKILL_PROPOSAL_SCOPE,
) -> None:
    if proposal_scope == GLOBAL_SKILL_PROPOSAL_SCOPE:
        check_skill_read_access(db, user, target.skill)
    if target.project_id is not None and not _project_accessible(
        db,
        user,
        target.project_id,
    ):
        raise HTTPException(
            status_code=403,
            detail="No access to this finding or vulnerability",
        )
    if target.agent_scan_task_id is not None:
        agent_target = _target_for_agent_scan_task(db, target.agent_scan_task_id)
        _assert_agent_scan_target_access(db, user, agent_target)


def assert_proposal_write_access(
    db: Session,
    user: User,
    proposal: SkillPatchProposal,
) -> None:
    assert_proposal_read_access(db, user, proposal)
    if _proposal_scope(proposal) == TARGET_PROPOSAL_SCOPE:
        require_module_write_access(db, user, "agent_scan")
        return
    if user.role == "admin" or proposal.created_by_user_id == user.id:
        return
    check_skill_manage_access(db, user, proposal.skill)


def assert_proposal_apply_access(
    db: Session,
    user: User,
    proposal: SkillPatchProposal,
) -> None:
    assert_proposal_read_access(db, user, proposal)
    if _proposal_scope(proposal) == TARGET_PROPOSAL_SCOPE:
        require_module_write_access(db, user, "agent_scan")
        return
    if getattr(proposal.skill, "is_bundled", False):
        raise HTTPException(
            status_code=403,
            detail="Bundled Skill proposals are proposal-only",
        )
    check_skill_manage_access(db, user, proposal.skill)


def visible_skill_patch_proposals(db: Session, user: User):
    query = db.query(SkillPatchProposal).join(
        SkillMapping,
        SkillPatchProposal.skill_id == SkillMapping.id,
    ).outerjoin(
        AgentScanFalsePositiveMemory,
        SkillPatchProposal.agent_scan_fp_memory_id
        == AgentScanFalsePositiveMemory.id,
    ).outerjoin(
        AgentScanTarget,
        AgentScanFalsePositiveMemory.target_id == AgentScanTarget.id,
    )
    if user.role == "admin":
        return query

    global_condition = false()
    if has_module_access(db, user, "skills"):
        skill_visibility = true()
        if not (
            can_manage_any_skill(db, user)
            or is_legacy_unrestricted_user(db, user)
        ):
            skill_visibility = or_(
                SkillMapping.is_bundled.is_(True),
                SkillMapping.created_by == user.id,
            )
        accessible_project_ids = get_user_project_ids(db, user)
        global_condition = and_(
            SkillPatchProposal.proposal_scope == GLOBAL_SKILL_PROPOSAL_SCOPE,
            skill_visibility,
            or_(
                SkillPatchProposal.created_by_user_id == user.id,
                SkillPatchProposal.project_id.in_(accessible_project_ids),
            ),
        )

    target_condition = false()
    if has_module_access(db, user, "agent_scan"):
        target_visibility = (
            true()
            if has_module_admin(db, user, "agent_scan")
            else AgentScanTarget.created_by == user.id
        )
        target_condition = and_(
            SkillPatchProposal.proposal_scope == TARGET_PROPOSAL_SCOPE,
            SkillPatchProposal.agent_scan_fp_memory_id.is_not(None),
            target_visibility,
        )

    return query.filter(or_(global_condition, target_condition))


def _unified_diff(original_content: str, proposed_content: str) -> str:
    return "".join(
        difflib.unified_diff(
            (original_content or "").splitlines(keepends=True),
            (proposed_content or "").splitlines(keepends=True),
            fromfile="SKILL.md",
            tofile="SKILL.md",
        )
    )


def _raw_target_context(
    target: ResolvedSkillTarget,
    false_positive_reason: str | None,
) -> dict:
    finding = target.finding
    pv = target.project_vulnerability
    agent_finding = target.agent_scan_finding
    return {
        "finding_id": finding.id if finding else None,
        "project_vulnerability_id": pv.id if pv else None,
        "agent_scan_finding_id": agent_finding.id if agent_finding else None,
        "agent_scan_task_id": target.agent_scan_task_id,
        "project_id": target.project_id,
        "branch": target.branch,
        "fingerprint": target.fingerprint,
        "target_skill_id": target.skill.id,
        "target_skill_name": target.skill.skill_name,
        "source_skill_used": target.source_skill_used,
        "false_positive_reason": false_positive_reason or "",
        "title": (
            (finding.title if finding else None)
            or (pv.title if pv else None)
            or (agent_finding.title if agent_finding else None)
        ),
        "severity": (
            (finding.severity if finding else None)
            or (pv.severity if pv else None)
            or (agent_finding.severity if agent_finding else None)
        ),
        "file_path": (
            (finding.file_path if finding else None)
            or (pv.file_path if pv else None)
            or (agent_finding.file_path if agent_finding else None)
        ),
        "line_number": (
            (finding.line_number if finding else None)
            or (agent_finding.line_number if agent_finding else None)
        ),
        "cwe_id": (
            (finding.cwe_id if finding else None)
            or (pv.cwe_id if pv else None)
            or (agent_finding.cwe_id if agent_finding else None)
        ),
        "source": (
            (finding.source if finding else None)
            or (pv.source if pv else None)
            or (
                f"agent_scan:{agent_finding.source}"
                if agent_finding else None
            )
        ),
        "category": agent_finding.category if agent_finding else None,
        "rule_id": agent_finding.rule_id if agent_finding else None,
        "matched_text": agent_finding.matched_text if agent_finding else None,
        "context": agent_finding.context if agent_finding else None,
        "description": agent_finding.description if agent_finding else None,
        "recommendation": agent_finding.recommendation if agent_finding else None,
    }


def _target_to_context(
    target: ResolvedSkillTarget,
    false_positive_reason: str | None,
) -> dict:
    return _normalize_feedback_context(
        _raw_target_context(target, false_positive_reason)
    )


def build_feedback_context(
    db: Session,
    source_type: str,
    source_id: int,
    current_user: User,
    target_skill_id: int | None = None,
    false_positive_reason: str | None = None,
) -> dict:
    source_type = (source_type or "").strip().lower()
    if source_type in {"finding", "scan_finding"}:
        target = resolve_target_skill(
            db,
            finding=source_id,
            explicit_skill_id=target_skill_id,
        )
    elif source_type in {"project_vulnerability", "vulnerability", "pv"}:
        target = resolve_target_skill(
            db,
            project_vulnerability=source_id,
            explicit_skill_id=target_skill_id,
        )
    elif source_type in {"agent_scan_finding", "agent_finding"}:
        target = resolve_target_skill(
            db,
            agent_scan_finding=source_id,
            explicit_skill_id=target_skill_id,
        )
    else:
        raise HTTPException(status_code=400, detail="Unsupported feedback source type")
    assert_feedback_source_access(db, current_user, target)
    return _target_to_context(target, false_positive_reason)


def validate_single_feedback_source(
    *,
    source_type: str | None = None,
    source_id: int | None = None,
    finding: ScanFinding | int | None = None,
    project_vulnerability: ProjectVulnerability | int | None = None,
    agent_scan_finding: AgentScanFinding | int | None = None,
    finding_id: int | None = None,
    project_vulnerability_id: int | None = None,
    agent_scan_finding_id: int | None = None,
) -> None:
    """Require proposal creation to reference exactly one feedback source."""
    has_source_type = bool((source_type or "").strip())
    has_source_id = source_id is not None
    if has_source_type != has_source_id:
        raise HTTPException(
            status_code=400,
            detail="source_type and source_id must be provided together",
        )

    selectors = [
        has_source_type and has_source_id,
        finding is not None or finding_id is not None,
        project_vulnerability is not None or project_vulnerability_id is not None,
        agent_scan_finding is not None or agent_scan_finding_id is not None,
    ]
    if sum(1 for selected in selectors if selected) != 1:
        raise HTTPException(
            status_code=400,
            detail=(
                "Provide exactly one feedback source: source_type/source_id, "
                "finding_id, project_vulnerability_id, or agent_scan_finding_id"
            ),
        )


def feedback_source_is_agent_scan(
    *,
    source_type: str | None = None,
    agent_scan_finding: AgentScanFinding | int | None = None,
    agent_scan_finding_id: int | None = None,
) -> bool:
    normalized_source_type = (source_type or "").strip().lower()
    return (
        normalized_source_type in {"agent_scan_finding", "agent_finding"}
        or agent_scan_finding is not None
        or agent_scan_finding_id is not None
    )


def resolve_proposal_scope(
    proposal_scope: str | None,
    *,
    source_type: str | None = None,
    agent_scan_finding: AgentScanFinding | int | None = None,
    agent_scan_finding_id: int | None = None,
) -> str:
    is_agent_scan = feedback_source_is_agent_scan(
        source_type=source_type,
        agent_scan_finding=agent_scan_finding,
        agent_scan_finding_id=agent_scan_finding_id,
    )
    if proposal_scope is not None:
        normalized_scope = str(proposal_scope).strip().lower()
        if normalized_scope not in PROPOSAL_SCOPES:
            raise HTTPException(status_code=400, detail="Invalid proposal_scope")
        if not is_agent_scan:
            raise HTTPException(
                status_code=400,
                detail="proposal_scope is only supported for Agent Scan findings",
            )
        return normalized_scope
    return TARGET_PROPOSAL_SCOPE if is_agent_scan else GLOBAL_SKILL_PROPOSAL_SCOPE


def _bounded_guidance_items(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    items: list[str] = []
    for raw_item in value[:8]:
        if not isinstance(raw_item, str):
            continue
        item, _redacted, _truncated = _redact_and_bound_field(
            raw_item.strip(),
            500,
        )
        if item:
            items.append(item)
    return items


def _canonical_target_memory_payload(
    memory: AgentScanFalsePositiveMemory,
) -> dict[str, Any]:
    return {
        "id": memory.id,
        "target_id": memory.target_id,
        "target_type": memory.target_type,
        "skill_id": memory.skill_id,
        "skill_key": memory.skill_key,
        "source": memory.source,
        "rule_id": memory.rule_id,
        "category": memory.category,
        "normalized_file_path": memory.normalized_file_path,
        "finding_fingerprint": memory.finding_fingerprint,
        "matched_text_hash": memory.matched_text_hash,
        "signature_hash": memory.signature_hash,
        "signature_version": memory.signature_version,
        "title": memory.title,
        "reason": memory.reason,
        "applies_when": memory.applies_when,
        "still_report_when": memory.still_report_when,
        "source_task_id": memory.source_task_id,
        "source_run_id": memory.source_run_id,
        "source_finding_id": memory.source_finding_id,
        "status": memory.status,
    }


def _canonical_target_memory_json(
    memory: AgentScanFalsePositiveMemory,
) -> str:
    return json.dumps(
        _canonical_target_memory_payload(memory),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def _target_memory_hash(memory: AgentScanFalsePositiveMemory) -> str:
    return compute_content_hash(_canonical_target_memory_json(memory))


def _active_memory_for_target(
    db: Session,
    target: ResolvedSkillTarget,
) -> AgentScanFalsePositiveMemory:
    finding = target.agent_scan_finding
    if not finding or target.agent_scan_task_id is None:
        raise HTTPException(
            status_code=400,
            detail="Target proposals require an Agent Scan finding",
        )
    agent_target = _target_for_agent_scan_task(db, target.agent_scan_task_id)
    memory = (
        db.query(AgentScanFalsePositiveMemory)
        .filter(
            AgentScanFalsePositiveMemory.source_finding_id == finding.id,
            AgentScanFalsePositiveMemory.target_id == agent_target.id,
            AgentScanFalsePositiveMemory.status == "active",
        )
        .order_by(AgentScanFalsePositiveMemory.updated_at.desc())
        .first()
    )
    if not memory:
        raise HTTPException(
            status_code=409,
            detail=(
                "Create active target false-positive memory from this "
                "Agent Scan finding before proposing guidance"
            ),
        )
    if normalize_agent_skill_id(target.skill.skill_name) != normalize_agent_skill_id(
        memory.skill_key
    ):
        raise HTTPException(
            status_code=409,
            detail="Contextual Agent Scan Skill mapping does not match target memory",
        )
    return memory


def _validate_regeneration_target_memory(
    db: Session,
    proposal: SkillPatchProposal,
    target: ResolvedSkillTarget,
    memory: AgentScanFalsePositiveMemory,
) -> None:
    if _proposal_scope(proposal) != TARGET_PROPOSAL_SCOPE:
        raise HTTPException(
            status_code=409,
            detail="Proposal is not scoped to target false-positive memory",
        )
    finding = target.agent_scan_finding
    if not finding or target.agent_scan_task_id is None:
        raise HTTPException(
            status_code=409,
            detail="Target proposal source finding is unavailable",
        )
    if memory.status != "active":
        raise HTTPException(
            status_code=409,
            detail="Target false-positive memory is inactive",
        )

    agent_target = _target_for_agent_scan_task(db, target.agent_scan_task_id)
    provenance_matches = (
        proposal.agent_scan_finding_id == finding.id
        and proposal.agent_scan_task_id == target.agent_scan_task_id
        and proposal.agent_scan_fp_memory_id == memory.id
        and memory.target_id == agent_target.id
        and memory.source_finding_id == finding.id
        and memory.source_task_id == target.agent_scan_task_id
    )
    if not provenance_matches:
        raise HTTPException(
            status_code=409,
            detail=(
                "Target false-positive memory no longer matches the "
                "proposal source finding and target"
            ),
        )

    skill_key_matches = normalize_agent_skill_id(
        target.skill.skill_name
    ) == normalize_agent_skill_id(memory.skill_key)
    skill_id_matches = (
        proposal.skill_id == target.skill.id
        and (memory.skill_id is None or memory.skill_id == target.skill.id)
    )
    if not skill_key_matches or not skill_id_matches:
        raise HTTPException(
            status_code=409,
            detail=(
                "Contextual Agent Scan Skill mapping no longer matches "
                "target memory"
            ),
        )


def _quality_context(context: dict, proposal_json: dict) -> dict:
    merged = dict(context or {})
    merged["still_report_when"] = proposal_json.get("still_report_when")
    return merged


def _memory_from_proposal_json(
    proposal_id: int,
    proposal_json: dict,
    context: dict,
):
    return build_false_positive_memory_payload(
        proposal_id=proposal_id,
        title=str(
            proposal_json.get("memory_title")
            or context.get("title")
            or "False-positive calibration"
        ),
        file_path=str(context.get("file_path") or ""),
        cwe_id=str(context.get("cwe_id") or ""),
        false_positive_reason=str(context.get("false_positive_reason") or ""),
        applies_when=[
            str(item) for item in (proposal_json.get("applies_when") or [])
        ],
        still_report_when=[
            str(item) for item in (proposal_json.get("still_report_when") or [])
        ],
    )


def _create_false_positive_memory_proposal(
    db: Session,
    current_user: User,
    target: ResolvedSkillTarget,
    snapshot,
    context: dict,
    proposal_json: dict,
) -> SkillPatchProposal:
    proposal = SkillPatchProposal(
        skill_id=target.skill.id,
        source_skill_used=target.source_skill_used,
        project_id=target.project_id,
        branch=target.branch,
        scan_task_id=target.scan_task_id,
        finding_id=target.finding.id if target.finding else None,
        project_vulnerability_id=(
            target.project_vulnerability.id if target.project_vulnerability else None
        ),
        agent_scan_task_id=target.agent_scan_task_id,
        agent_scan_finding_id=(
            target.agent_scan_finding.id if target.agent_scan_finding else None
        ),
        proposal_scope=GLOBAL_SKILL_PROPOSAL_SCOPE,
        agent_scan_fp_memory_id=None,
        fingerprint=target.fingerprint,
        status="proposed",
        fp_reason=context.get("false_positive_reason") or "",
        evidence_json=context,
        base_content_hash=snapshot.content_hash,
        proposal_json={},
        diff_text="",
        risk_summary=proposal_json.get("risk_summary"),
        quality_gate_result={},
        created_by_user_id=current_user.id,
    )
    db.add(proposal)
    db.flush()

    memory = _memory_from_proposal_json(proposal.id, proposal_json, context)
    detail_preview = render_false_positive_detail(memory)
    index_preview = render_false_positive_index([memory])
    gate = run_false_positive_memory_quality_gate(
        memory,
        detail_preview,
        index_preview,
        context,
    )
    if gate["level"] == "error":
        logger.warning(
            "skill_patch_memory quality gate failed; using deterministic fallback: %s",
            gate,
        )
        rejected_gate = gate
        fallback_json = deterministic_fallback_proposal(context, snapshot.content)
        fallback_json["generation_source"] = "quality_gate_fallback"
        fallback_json["rejected_quality_gate"] = rejected_gate
        memory = _memory_from_proposal_json(proposal.id, fallback_json, context)
        detail_preview = render_false_positive_detail(memory)
        index_preview = render_false_positive_index([memory])
        gate = run_false_positive_memory_quality_gate(
            memory,
            detail_preview,
            index_preview,
            context,
        )
        proposal_json = fallback_json
    if gate["level"] == "error":
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail={
                "message": "Skill false-positive memory quality gate failed",
                "quality_gate": gate,
            },
        )

    proposal.proposal_json = {
        **proposal_json,
        "patch_kind": "false_positive_memory",
        "memory_entry": asdict(memory),
        "memory_detail_preview": detail_preview,
        "memory_index_preview": index_preview,
    }
    proposal.diff_text = detail_preview
    proposal.risk_summary = proposal_json.get("risk_summary")
    proposal.quality_gate_result = gate
    db.commit()
    db.refresh(proposal)
    return proposal


def _create_target_memory_proposal(
    db: Session,
    current_user: User,
    target: ResolvedSkillTarget,
    memory: AgentScanFalsePositiveMemory,
    false_positive_reason: str,
    extra_context: dict | None = None,
    *,
    commit: bool = True,
) -> SkillPatchProposal:
    assert_feedback_source_access(
        db,
        current_user,
        target,
        proposal_scope=TARGET_PROPOSAL_SCOPE,
    )
    memory_payload = _canonical_target_memory_payload(memory)
    context = {
        **memory_payload,
        "proposal_scope": TARGET_PROPOSAL_SCOPE,
        "agent_scan_fp_memory_id": memory.id,
        "agent_scan_finding_id": target.agent_scan_finding.id,
        "agent_scan_task_id": target.agent_scan_task_id,
        "target_skill_id": target.skill.id,
        "target_skill_name": target.skill.skill_name,
        "false_positive_reason": false_positive_reason,
    }
    context.update(extra_context or {})
    context["applies_when"] = _bounded_guidance_items(memory.applies_when)
    context["still_report_when"] = _bounded_guidance_items(
        memory.still_report_when
    )
    context = _normalize_feedback_context(context)
    proposal_json = ai_generate_skill_patch_proposal(
        context,
        json.dumps(
            context,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ),
    )
    applies_when = _bounded_guidance_items(
        proposal_json.get("applies_when")
    )
    still_report_when = _bounded_guidance_items(
        proposal_json.get("still_report_when")
    )
    if not applies_when or not still_report_when:
        proposal_json = deterministic_fallback_proposal(context, "")
        applies_when = _bounded_guidance_items(
            proposal_json.get("applies_when")
        )
        still_report_when = _bounded_guidance_items(
            proposal_json.get("still_report_when")
        )

    proposed_payload = {
        "reason": context.get("false_positive_reason") or "",
        "applies_when": applies_when,
        "still_report_when": still_report_when,
    }
    original_payload = {
        "reason": memory.reason,
        "applies_when": _bounded_guidance_items(memory.applies_when),
        "still_report_when": _bounded_guidance_items(
            memory.still_report_when
        ),
    }
    original_text = json.dumps(
        original_payload,
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    proposed_text = json.dumps(
        proposed_payload,
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    diff_text = "".join(
        difflib.unified_diff(
            original_text.splitlines(keepends=True),
            proposed_text.splitlines(keepends=True),
            fromfile="target-memory.json",
            tofile="target-memory.json",
        )
    )
    gate = run_skill_patch_quality_gate(
        original_text,
        proposed_text,
        diff_text,
        {"still_report_when": still_report_when},
    )
    if gate["level"] == "error":
        raise HTTPException(
            status_code=400,
            detail={
                "message": "Target memory proposal quality gate failed",
                "quality_gate": gate,
            },
        )

    proposal = SkillPatchProposal(
        skill_id=target.skill.id,
        source_skill_used=target.source_skill_used,
        project_id=None,
        branch=None,
        scan_task_id=None,
        finding_id=None,
        project_vulnerability_id=None,
        agent_scan_task_id=target.agent_scan_task_id,
        agent_scan_finding_id=target.agent_scan_finding.id,
        proposal_scope=TARGET_PROPOSAL_SCOPE,
        agent_scan_fp_memory_id=memory.id,
        fingerprint=target.fingerprint,
        status="proposed",
        fp_reason=context.get("false_positive_reason") or "",
        evidence_json=context,
        base_content_hash=_target_memory_hash(memory),
        proposal_json={
            "patch_kind": "target_fp_memory_guidance",
            "applies_when": applies_when,
            "still_report_when": still_report_when,
            "risk_summary": proposal_json.get("risk_summary"),
        },
        diff_text=diff_text,
        risk_summary=proposal_json.get("risk_summary"),
        quality_gate_result=gate,
        created_by_user_id=current_user.id,
    )
    db.add(proposal)
    if commit:
        db.commit()
        db.refresh(proposal)
    else:
        db.flush()
    return proposal


def _proposal_from_target(
    db: Session,
    current_user: User,
    target: ResolvedSkillTarget,
    false_positive_reason: str,
    extra_context: dict | None = None,
) -> SkillPatchProposal:
    assert_feedback_source_access(
        db,
        current_user,
        target,
        proposal_scope=GLOBAL_SKILL_PROPOSAL_SCOPE,
    )
    snapshot = read_skill_content_for_proposal(db, current_user, target.skill.id)
    context = _raw_target_context(target, false_positive_reason)
    context.update(extra_context or {})
    context = _normalize_feedback_context(context)
    proposal_json = ai_generate_skill_patch_proposal(context, snapshot.content)
    if proposal_json.get("patch_kind") == "false_positive_memory":
        return _create_false_positive_memory_proposal(
            db,
            current_user,
            target,
            snapshot,
            context,
            proposal_json,
        )

    proposed_content = proposal_json.get("proposed_content")
    if not isinstance(proposed_content, str) or not proposed_content.strip():
        raise HTTPException(
            status_code=502,
            detail="AI proposal did not include content",
        )

    diff_text = _unified_diff(snapshot.content, proposed_content)
    gate = run_skill_patch_quality_gate(
        snapshot.content,
        proposed_content,
        diff_text,
        _quality_context(context, proposal_json),
    )
    if gate["level"] == "error":
        logger.warning(
            "skill_patch_proposal quality gate failed; using deterministic fallback: %s",
            gate,
        )
        rejected_gate = gate
        fallback_json = deterministic_fallback_proposal(context, snapshot.content)
        fallback_json["generation_source"] = "quality_gate_fallback"
        fallback_json["rejected_quality_gate"] = rejected_gate
        if fallback_json.get("patch_kind") == "false_positive_memory":
            return _create_false_positive_memory_proposal(
                db,
                current_user,
                target,
                snapshot,
                context,
                fallback_json,
            )
        fallback_content = fallback_json.get("proposed_content")
        if isinstance(fallback_content, str) and fallback_content.strip():
            proposal_json = fallback_json
            proposed_content = fallback_content
            diff_text = _unified_diff(snapshot.content, proposed_content)
            gate = run_skill_patch_quality_gate(
                snapshot.content,
                proposed_content,
                diff_text,
                _quality_context(context, proposal_json),
            )
        if gate["level"] == "error":
            logger.warning(
                "skill_patch_proposal deterministic fallback quality gate failed: %s",
                gate,
            )
            raise HTTPException(
                status_code=400,
                detail={
                    "message": "Skill patch quality gate failed",
                    "quality_gate": gate,
                    "rejected_quality_gate": rejected_gate,
                },
            )

    proposal = SkillPatchProposal(
        skill_id=target.skill.id,
        source_skill_used=target.source_skill_used,
        project_id=target.project_id,
        branch=target.branch,
        scan_task_id=target.scan_task_id,
        finding_id=target.finding.id if target.finding else None,
        project_vulnerability_id=(
            target.project_vulnerability.id if target.project_vulnerability else None
        ),
        agent_scan_task_id=target.agent_scan_task_id,
        agent_scan_finding_id=(
            target.agent_scan_finding.id if target.agent_scan_finding else None
        ),
        proposal_scope=GLOBAL_SKILL_PROPOSAL_SCOPE,
        agent_scan_fp_memory_id=None,
        fingerprint=target.fingerprint,
        status="proposed",
        fp_reason=context.get("false_positive_reason") or "",
        evidence_json=context,
        base_content_hash=snapshot.content_hash,
        proposal_json=proposal_json,
        diff_text=diff_text,
        risk_summary=proposal_json.get("risk_summary"),
        quality_gate_result=gate,
        created_by_user_id=current_user.id,
    )
    db.add(proposal)
    db.commit()
    db.refresh(proposal)
    return proposal


def create_skill_patch_proposal(
    db: Session,
    current_user: User,
    *,
    source_type: str | None = None,
    source_id: int | None = None,
    finding: ScanFinding | int | None = None,
    project_vulnerability: ProjectVulnerability | int | None = None,
    agent_scan_finding: AgentScanFinding | int | None = None,
    finding_id: int | None = None,
    project_vulnerability_id: int | None = None,
    agent_scan_finding_id: int | None = None,
    target_skill_id: int | None = None,
    explicit_skill_id: int | None = None,
    skill_id: int | None = None,
    proposal_scope: str | None = None,
    false_positive_reason: str,
) -> SkillPatchProposal:
    reason = (false_positive_reason or "").strip()
    if not reason:
        raise HTTPException(status_code=400, detail="false_positive_reason is required")
    validate_single_feedback_source(
        source_type=source_type,
        source_id=source_id,
        finding=finding,
        project_vulnerability=project_vulnerability,
        agent_scan_finding=agent_scan_finding,
        finding_id=finding_id,
        project_vulnerability_id=project_vulnerability_id,
        agent_scan_finding_id=agent_scan_finding_id,
    )
    resolved_scope = resolve_proposal_scope(
        proposal_scope,
        source_type=source_type,
        agent_scan_finding=agent_scan_finding,
        agent_scan_finding_id=agent_scan_finding_id,
    )
    if resolved_scope == GLOBAL_SKILL_PROPOSAL_SCOPE:
        require_skills_write_access(db, current_user)
    else:
        require_module_write_access(db, current_user, "agent_scan")

    resolved_skill_id = (
        target_skill_id
        if target_skill_id is not None
        else explicit_skill_id
        if explicit_skill_id is not None
        else skill_id
    )
    if source_type:
        source_type = source_type.strip().lower()
        if source_id is None:
            raise HTTPException(status_code=400, detail="source_id is required")
        if source_type in {"finding", "scan_finding"}:
            finding = source_id
        elif source_type in {"project_vulnerability", "vulnerability", "pv"}:
            project_vulnerability = source_id
        elif source_type in {"agent_scan_finding", "agent_finding"}:
            agent_scan_finding = source_id
        else:
            raise HTTPException(
                status_code=400,
                detail="Unsupported feedback source type",
            )

    if resolved_scope == TARGET_PROPOSAL_SCOPE:
        source_finding = _load_agent_scan_finding(
            db,
            (
                agent_scan_finding
                if agent_scan_finding is not None
                else agent_scan_finding_id
            ),
        )
        source_task = (
            db.query(AgentScanTask)
            .filter_by(id=source_finding.scan_task_id)
            .first()
            if source_finding is not None
            else None
        )
        if not source_task:
            raise HTTPException(status_code=404, detail="Agent Scan task not found")
        source_target = db.query(AgentScanTarget).filter_by(
            id=source_task.target_id
        ).first()
        if not source_target:
            raise HTTPException(status_code=404, detail="Agent Scan target not found")
        _assert_agent_scan_target_access(db, current_user, source_target)

    target = resolve_target_skill(
        db,
        finding=finding if finding is not None else finding_id,
        project_vulnerability=(
            project_vulnerability
            if project_vulnerability is not None
            else project_vulnerability_id
        ),
        agent_scan_finding=(
            agent_scan_finding
            if agent_scan_finding is not None
            else agent_scan_finding_id
        ),
        explicit_skill_id=resolved_skill_id,
    )
    if resolved_scope == TARGET_PROPOSAL_SCOPE:
        memory = _active_memory_for_target(db, target)
        return _create_target_memory_proposal(
            db,
            current_user,
            target,
            memory,
            reason,
        )
    return _proposal_from_target(db, current_user, target, reason)


def _get_proposal(db: Session, proposal_id: int) -> SkillPatchProposal:
    proposal = db.query(SkillPatchProposal).filter_by(id=proposal_id).first()
    if not proposal:
        raise HTTPException(status_code=404, detail="Proposal not found")
    return proposal


def _restore_optional_file(path: Path, previous_content: str | None) -> None:
    if previous_content is None:
        path.unlink(missing_ok=True)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(previous_content, encoding="utf-8")


def _restore_skill_file(snapshot) -> None:
    Path(snapshot.skill_file).write_text(snapshot.content, encoding="utf-8")


def _validated_memory_detail_path(skill_dir: Path, relative_path: str) -> Path:
    fp_dir = (skill_dir / "false-positives").resolve(strict=False)
    detail_path = (skill_dir / relative_path).resolve(strict=False)
    try:
        detail_path.relative_to(fp_dir)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid false-positive memory detail path",
        ) from exc
    if not detail_path.name.startswith("FP-") or detail_path.suffix != ".md":
        raise HTTPException(
            status_code=400,
            detail="Invalid false-positive memory detail file",
        )
    return detail_path


def _apply_false_positive_memory_proposal(
    db: Session,
    current_user: User,
    proposal: SkillPatchProposal,
    snapshot,
    expected_hash: str,
) -> SkillPatchProposal:
    memory_dict = (proposal.proposal_json or {}).get("memory_entry") or {}
    memory = build_false_positive_memory_payload(
        proposal_id=proposal.id,
        title=str(memory_dict.get("title") or proposal.evidence_json.get("title") or ""),
        file_path=str(
            memory_dict.get("file_path") or proposal.evidence_json.get("file_path") or ""
        ),
        cwe_id=str(memory_dict.get("cwe_id") or proposal.evidence_json.get("cwe_id") or ""),
        false_positive_reason=proposal.fp_reason,
        applies_when=[str(item) for item in memory_dict.get("applies_when") or []],
        still_report_when=[
            str(item) for item in memory_dict.get("still_report_when") or []
        ],
    )
    detail_markdown = render_false_positive_detail(memory)
    preview_index = render_false_positive_index([memory])
    gate = run_false_positive_memory_quality_gate(
        memory,
        detail_markdown,
        preview_index,
        proposal.evidence_json or {},
    )
    if gate["level"] == "error":
        proposal.quality_gate_result = gate
        db.commit()
        raise HTTPException(status_code=400, detail="Quality gate failed")

    skill_dir = Path(skill_dir_for(proposal.skill))
    updated_skill_content, hint_changed = ensure_false_positive_memory_hint(
        snapshot.content
    )
    index_path = memory_index_path(skill_dir)
    detail_path = memory_detail_path(skill_dir, memory.fp_id)
    previous_index = index_path.read_text(encoding="utf-8") if index_path.exists() else None
    previous_detail = detail_path.read_text(encoding="utf-8") if detail_path.exists() else None
    try:
        detail_path.parent.mkdir(parents=True, exist_ok=True)
        detail_path.write_text(detail_markdown, encoding="utf-8")
        rebuild_false_positive_index(skill_dir)
        updated = update_editable_skill_content(
            db,
            current_user,
            proposal.skill_id,
            updated_skill_content,
            expected_hash=expected_hash,
        )
        proposal.status = "applied"
        proposal.quality_gate_result = gate
        proposal.applied_content_hash = updated.content_hash
        proposal.applied_by_user_id = current_user.id
        proposal.applied_at = datetime.utcnow()
        proposal.proposal_json = {
            **(proposal.proposal_json or {}),
            "memory_entry": asdict(memory),
            "memory_detail_preview": detail_markdown,
            "memory_index_preview": preview_index,
            "applied_files": {
                "skill_hint_changed": hint_changed,
                "index_path": "false-positives/INDEX.md",
                "detail_path": memory.detail_path,
                "previous_index": previous_index,
                "previous_detail": previous_detail,
            },
        }
        db.add(
            SkillPatchApplicationLog(
                proposal_id=proposal.id,
                skill_id=proposal.skill_id,
                previous_content=snapshot.content,
                new_content=updated_skill_content,
                diff_text=detail_markdown,
                actor_user_id=current_user.id,
                result="applied",
            )
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        try:
            _restore_skill_file(snapshot)
        except Exception as restore_exc:
            raise HTTPException(
                status_code=500,
                detail=(
                    "Skill false-positive memory apply failed and SKILL.md "
                    f"restoration failed: {restore_exc}"
                ),
            ) from exc
        _restore_optional_file(index_path, previous_index)
        _restore_optional_file(detail_path, previous_detail)
        raise HTTPException(
            status_code=500,
            detail="Skill false-positive memory apply failed; files were restored",
        ) from exc
    db.refresh(proposal)
    return proposal


def _apply_target_memory_proposal(
    db: Session,
    current_user: User,
    proposal: SkillPatchProposal,
    expected_hash: str,
) -> SkillPatchProposal:
    memory = _target_memory_for_proposal(db, proposal)
    current_hash = _target_memory_hash(memory)
    if current_hash != proposal.base_content_hash or expected_hash != current_hash:
        raise HTTPException(
            status_code=409,
            detail="Target memory changed since proposal was generated",
        )
    proposal_json = proposal.proposal_json or {}
    if proposal_json.get("patch_kind") != "target_fp_memory_guidance":
        raise HTTPException(
            status_code=400,
            detail="Target proposal has no memory guidance",
        )
    applies_when = _bounded_guidance_items(proposal_json.get("applies_when"))
    still_report_when = _bounded_guidance_items(
        proposal_json.get("still_report_when")
    )
    if not applies_when or not still_report_when:
        raise HTTPException(
            status_code=400,
            detail="Target proposal guidance is incomplete",
        )
    proposed_text = json.dumps(
        {
            "reason": proposal.fp_reason,
            "applies_when": applies_when,
            "still_report_when": still_report_when,
        },
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    gate = run_skill_patch_quality_gate(
        "",
        proposed_text,
        proposal.diff_text,
        {"still_report_when": still_report_when},
    )
    if gate["level"] == "error":
        proposal.quality_gate_result = gate
        db.commit()
        raise HTTPException(status_code=400, detail="Quality gate failed")

    now = datetime.utcnow()
    memory.reason = proposal.fp_reason
    memory.applies_when = applies_when
    memory.still_report_when = still_report_when
    memory.updated_at = now
    proposal.status = "applied"
    proposal.quality_gate_result = gate
    proposal.applied_by_user_id = current_user.id
    proposal.applied_at = now
    db.flush()
    proposal.applied_content_hash = _target_memory_hash(memory)
    db.commit()
    db.refresh(proposal)
    audit_logger.log(
        action="agent_scan_fp_memory_proposal_apply",
        user=current_user,
        resource_type="agent_scan_fp_memory",
        resource_id=str(memory.id),
        details={
            "proposal_id": proposal.id,
            "target_id": memory.target_id,
            "memory_id": memory.id,
            "proposal_scope": TARGET_PROPOSAL_SCOPE,
        },
    )
    return proposal


def apply_skill_patch_proposal(
    db: Session,
    current_user: User,
    proposal_id: int,
    expected_base_content_hash: str | None = None,
    confirm_global_impact: bool = False,
    **legacy_kwargs: Any,
) -> SkillPatchProposal:
    proposal = _get_proposal(db, proposal_id)
    scope = _proposal_scope(proposal)
    if (
        scope == GLOBAL_SKILL_PROPOSAL_SCOPE
        and proposal.agent_scan_finding_id is not None
        and confirm_global_impact is not True
    ):
        raise HTTPException(
            status_code=400,
            detail="confirm_global_impact=true is required for global Agent Scan apply",
        )
    if scope == GLOBAL_SKILL_PROPOSAL_SCOPE:
        require_skills_write_access(db, current_user)
    assert_proposal_apply_access(db, current_user, proposal)
    expected_hash = expected_base_content_hash or legacy_kwargs.get(
        "confirm_base_content_hash"
    )
    if not expected_hash:
        raise HTTPException(
            status_code=400,
            detail="expected_base_content_hash is required",
        )
    if proposal.status != "proposed":
        raise HTTPException(status_code=409, detail="Proposal is not proposed")
    if expected_hash != proposal.base_content_hash:
        raise HTTPException(
            status_code=409,
            detail="Expected base hash does not match proposal base hash",
        )

    if scope == TARGET_PROPOSAL_SCOPE:
        return _apply_target_memory_proposal(
            db,
            current_user,
            proposal,
            expected_hash,
        )

    gate = proposal.quality_gate_result or {}
    if gate.get("level") == "error":
        raise HTTPException(status_code=400, detail="Quality gate failed")

    snapshot = read_editable_skill_content(db, current_user, proposal.skill_id)
    if snapshot.content_hash != proposal.base_content_hash:
        raise HTTPException(
            status_code=409,
            detail="Skill content changed since proposal was generated",
        )

    if (proposal.proposal_json or {}).get("patch_kind") == "false_positive_memory":
        return _apply_false_positive_memory_proposal(
            db,
            current_user,
            proposal,
            snapshot,
            expected_hash,
        )

    new_content = (proposal.proposal_json or {}).get("proposed_content")
    if not isinstance(new_content, str) or not new_content.strip():
        raise HTTPException(status_code=400, detail="Proposal has no proposed content")

    gate = run_skill_patch_quality_gate(
        snapshot.content,
        new_content,
        proposal.diff_text,
        _quality_context(proposal.evidence_json or {}, proposal.proposal_json or {}),
    )
    if gate["level"] == "error":
        proposal.quality_gate_result = gate
        db.commit()
        raise HTTPException(status_code=400, detail="Quality gate failed")

    updated = update_editable_skill_content(
        db,
        current_user,
        proposal.skill_id,
        new_content,
        expected_hash=expected_hash,
    )
    proposal.status = "applied"
    proposal.quality_gate_result = gate
    proposal.applied_content_hash = updated.content_hash
    proposal.applied_by_user_id = current_user.id
    proposal.applied_at = datetime.utcnow()
    db.add(
        SkillPatchApplicationLog(
            proposal_id=proposal.id,
            skill_id=proposal.skill_id,
            previous_content=snapshot.content,
            new_content=new_content,
            diff_text=proposal.diff_text,
            actor_user_id=current_user.id,
            result="applied",
        )
    )
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        try:
            update_editable_skill_content(
                db,
                current_user,
                proposal.skill_id,
                snapshot.content,
                expected_hash=updated.content_hash,
            )
        except Exception as restore_exc:
            raise HTTPException(
                status_code=500,
                detail=(
                    "Skill patch apply failed and file restoration failed: "
                    f"{restore_exc}"
                ),
            ) from exc
        raise HTTPException(
            status_code=500,
            detail="Skill patch apply failed; file content was restored",
        ) from exc
    db.refresh(proposal)
    return proposal


def regenerate_skill_patch_proposal(
    db: Session,
    current_user: User,
    proposal_id: int,
    *,
    reviewer_comment: str | None = None,
    false_positive_reason: str | None = None,
    proposal_mode: str | None = None,
) -> SkillPatchProposal:
    prior = _get_proposal(db, proposal_id)
    scope = _proposal_scope(prior)
    if (
        prior.agent_scan_fp_memory_id is not None
        and scope != TARGET_PROPOSAL_SCOPE
    ):
        memory = _target_memory_for_proposal(db, prior)
        agent_target = db.query(AgentScanTarget).filter_by(
            id=memory.target_id
        ).first()
        if not agent_target:
            raise HTTPException(
                status_code=404,
                detail="Agent Scan target not found",
            )
        _assert_agent_scan_target_access(db, current_user, agent_target)
        raise HTTPException(
            status_code=409,
            detail="Target false-positive memory proposal scope is inconsistent",
        )
    if scope == GLOBAL_SKILL_PROPOSAL_SCOPE:
        require_skills_write_access(db, current_user)
    assert_proposal_write_access(db, current_user, prior)
    if scope not in PROPOSAL_SCOPES:
        raise HTTPException(status_code=409, detail="Proposal scope is invalid")
    if prior.status != "proposed":
        raise HTTPException(
            status_code=409,
            detail="Only proposed proposals can be regenerated",
        )
    validate_single_feedback_source(
        finding_id=prior.finding_id,
        project_vulnerability_id=prior.project_vulnerability_id,
        agent_scan_finding_id=prior.agent_scan_finding_id,
    )

    target = resolve_target_skill(
        db,
        finding=prior.finding_id,
        project_vulnerability=prior.project_vulnerability_id,
        agent_scan_finding=prior.agent_scan_finding_id,
        explicit_skill_id=prior.skill_id,
    )
    reason = (false_positive_reason or prior.fp_reason or "").strip()
    extra_context = {
        "replaces_proposal_id": prior.id,
        "reviewer_comment": reviewer_comment or "",
        "proposal_mode": proposal_mode or "regenerate",
    }
    if scope == TARGET_PROPOSAL_SCOPE:
        memory = _target_memory_for_proposal(db, prior)
        _validate_regeneration_target_memory(db, prior, target, memory)
        try:
            replacement = _create_target_memory_proposal(
                db,
                current_user,
                target,
                memory,
                reason,
                extra_context=extra_context,
                commit=False,
            )
            prior.status = "replaced"
            prior_json = dict(prior.proposal_json or {})
            prior_json["superseded_by_proposal_id"] = replacement.id
            prior.proposal_json = prior_json
            db.commit()
        except Exception:
            db.rollback()
            raise
    else:
        replacement = _proposal_from_target(
            db,
            current_user,
            target,
            reason,
            extra_context=extra_context,
        )
        prior.status = "replaced"
        prior_json = dict(prior.proposal_json or {})
        prior_json["superseded_by_proposal_id"] = replacement.id
        prior.proposal_json = prior_json
        db.commit()
    db.refresh(replacement)
    return replacement


def rollback_skill_patch_proposal(
    db: Session,
    current_user: User,
    proposal_id: int,
) -> SkillPatchProposal:
    proposal = _get_proposal(db, proposal_id)
    if _proposal_scope(proposal) == TARGET_PROPOSAL_SCOPE:
        assert_proposal_read_access(db, current_user, proposal)
        raise HTTPException(
            status_code=400,
            detail="Target memory proposals cannot be rolled back here",
        )
    assert_proposal_apply_access(db, current_user, proposal)
    if proposal.status != "applied":
        raise HTTPException(
            status_code=409,
            detail="Only applied proposals can be rolled back",
        )

    log = (
        db.query(SkillPatchApplicationLog)
        .filter_by(proposal_id=proposal.id, result="applied")
        .order_by(SkillPatchApplicationLog.created_at.desc())
        .first()
    )
    if not log:
        raise HTTPException(status_code=409, detail="Rollback content is unavailable")

    snapshot = read_editable_skill_content(db, current_user, proposal.skill_id)
    if (
        proposal.applied_content_hash
        and snapshot.content_hash != proposal.applied_content_hash
    ):
        raise HTTPException(
            status_code=409,
            detail="Skill changed after proposal apply; rollback blocked",
        )

    applied_files = (proposal.proposal_json or {}).get("applied_files") or {}
    is_memory_proposal = (
        (proposal.proposal_json or {}).get("patch_kind") == "false_positive_memory"
    )
    skill_dir = Path(skill_dir_for(proposal.skill)) if is_memory_proposal else None
    index_path = skill_dir / "false-positives" / "INDEX.md" if skill_dir else None
    detail_path = None
    if is_memory_proposal and skill_dir is not None:
        detail_path = _validated_memory_detail_path(
            skill_dir,
            str(applied_files.get("detail_path") or ""),
        )
    current_index = (
        index_path.read_text(encoding="utf-8")
        if index_path is not None and index_path.exists()
        else None
    )
    current_detail = (
        detail_path.read_text(encoding="utf-8")
        if detail_path is not None and detail_path.exists()
        else None
    )

    try:
        restored = update_editable_skill_content(
            db,
            current_user,
            proposal.skill_id,
            log.previous_content,
            expected_hash=snapshot.content_hash,
        )
        if is_memory_proposal and index_path is not None and detail_path is not None:
            _restore_optional_file(index_path, applied_files.get("previous_index"))
            _restore_optional_file(detail_path, applied_files.get("previous_detail"))
        proposal.status = "rolled_back"
        proposal.applied_content_hash = restored.content_hash
        db.add(
            SkillPatchApplicationLog(
                proposal_id=proposal.id,
                skill_id=proposal.skill_id,
                previous_content=snapshot.content,
                new_content=log.previous_content,
                diff_text=_unified_diff(snapshot.content, log.previous_content),
                actor_user_id=current_user.id,
                result="rolled_back",
            )
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        try:
            _restore_skill_file(snapshot)
            if index_path is not None:
                _restore_optional_file(index_path, current_index)
            if detail_path is not None:
                _restore_optional_file(detail_path, current_detail)
        except Exception as restore_exc:
            raise HTTPException(
                status_code=500,
                detail=(
                    "Skill patch rollback failed and file restoration failed: "
                    f"{restore_exc}"
                ),
            ) from exc
        raise HTTPException(
            status_code=500,
            detail="Skill patch rollback failed; files were restored",
        ) from exc
    db.refresh(proposal)
    return proposal
