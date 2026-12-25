"""Celery task for creating security review skills.

Uses system claude CLI binary (--print mode) instead of claude_agent_sdk,
because the SDK's bundled CLI crashes with exit code 1 during long-running
skill creation tasks.
"""

import json
import logging
import os
import re
import hashlib
import shutil
import subprocess
from datetime import datetime

from backend.core.celery_app import celery_app
from backend.core.config import get_setting as _get_setting
from backend.core.database import SessionLocal
from backend.core.trace_context import (
    get_trace_id,
    new_trace_id,
    reset_trace_id,
    set_trace_id,
)
from backend.db.models import Project, ProjectSkill, SkillCreationTask, SkillMapping, User

logger = logging.getLogger(__name__)


def _path_is_within_directory(path: str, directory: str) -> bool:
    try:
        real_path = os.path.realpath(path)
        real_directory = os.path.realpath(directory)
        return os.path.commonpath([real_path, real_directory]) == real_directory
    except (OSError, ValueError):
        return False


def _extract_skill_markdown_candidate(reply_text: str) -> str | None:
    fence_matches = re.findall(
        r"```(?:markdown|md)?\s*\n(.*?)\n```",
        reply_text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    candidates = fence_matches or [reply_text]
    for candidate in candidates:
        content = candidate.strip()
        if not content.startswith("---"):
            continue

        lines = content.splitlines()
        closing_index = None
        for index, line in enumerate(lines[1:], start=1):
            if line.strip() == "---":
                closing_index = index
                break
        if closing_index is None:
            continue

        frontmatter = "\n".join(lines[1:closing_index])
        frontmatter_lower = frontmatter.lower()
        if "name:" not in frontmatter_lower or "description:" not in frontmatter_lower:
            continue

        body = "\n".join(lines[closing_index + 1:]).strip()
        accepted_heading = re.search(
            r"(?im)^#{2,6}\s*(审计|audit|rules?|checks?|output|输出格式|usage|methodology|instructions?|finding schema|security checks)\b",
            body,
        )
        json_schema = any(
            re.search(r'(?is)"findings"\s*:\s*\[|"cwe_ids"', json_block)
            for json_block in re.findall(
                r"```json\s*\n(.*?)\n```",
                body,
                flags=re.IGNORECASE | re.DOTALL,
            )
        )
        rule_lines = re.findall(
            r"(?im)^\s*-\s+(?=.*(?:\b(?:MUST|SHOULD|Review|Check|Ensure|Validate|Report|Detect|Audit|Output)\b|检测|检查|审计|漏洞|CWE-?)).+",
            body,
        )
        if accepted_heading and (json_schema or len(rule_lines) >= 2):
            return content

    return None


def _extract_tool_free_skill_payload(reply_text: str) -> tuple[str, list[dict]]:
    """Extract SKILL.md text plus optional support files from JSON/text."""
    if not reply_text:
        return "", []

    def markdown_from_dict(value: dict) -> str | None:
        for key in ("skill_markdown", "markdown", "content", "skill_md"):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate
        return None

    def files_from_value(value) -> list[dict]:
        if isinstance(value, dict):
            return [
                {"path": str(path), "content": content}
                for path, content in value.items()
            ]
        if isinstance(value, list):
            return [item for item in value if isinstance(item, dict)]
        return []

    text = reply_text
    files: list[dict] = []
    try:
        decoded = json.loads(reply_text)
        if isinstance(decoded, dict):
            direct_text = markdown_from_dict(decoded)
            if direct_text:
                text = direct_text
            for key in ("skill_files", "files", "supporting_files", "additional_files"):
                files.extend(files_from_value(decoded.get(key)))

            result = decoded.get("result")
            if isinstance(result, str) and not direct_text:
                text = result
            elif isinstance(result, dict):
                nested_text = markdown_from_dict(result)
                if nested_text:
                    text = nested_text
                for key in (
                    "skill_files",
                    "files",
                    "supporting_files",
                    "additional_files",
                ):
                    files.extend(files_from_value(result.get(key)))
    except (TypeError, json.JSONDecodeError):
        pass

    return text, files


def _resolve_skill_support_file_path(skill_dir: str, relative_path: str) -> str | None:
    if not relative_path or os.path.isabs(relative_path):
        return None
    normalized = os.path.normpath(relative_path)
    if normalized in ("", ".", "SKILL.md") or normalized.startswith("../"):
        return None
    if os.path.basename(normalized) == "SKILL.md":
        return None

    destination = os.path.join(skill_dir, normalized)
    if not _path_is_within_directory(destination, skill_dir):
        return None
    return destination


def _write_skill_support_files(
    files: list[dict],
    skill_dir: str,
    *,
    overwrite_existing: bool,
) -> int:
    """Write optional tool-free fallback support files into the skill dir."""
    max_files = int(_get_setting("skill_creation_fallback_max_extra_files", "20"))
    max_bytes = int(_get_setting("skill_creation_fallback_max_file_bytes", "65536"))
    written = 0

    for item in files[:max_files]:
        relative_path = item.get("path") or item.get("name")
        content = item.get("content")
        if not isinstance(relative_path, str) or not isinstance(content, str):
            continue
        encoded = content.encode("utf-8")
        if len(encoded) > max_bytes:
            logger.warning(
                "Skipping oversized skill support file from fallback: %s (%s bytes)",
                relative_path,
                len(encoded),
            )
            continue

        destination = _resolve_skill_support_file_path(skill_dir, relative_path)
        if not destination:
            logger.warning("Skipping unsafe skill support file path: %s", relative_path)
            continue
        if os.path.lexists(destination):
            if (
                not overwrite_existing
                or os.path.islink(destination)
                or not os.path.isfile(destination)
            ):
                continue

        try:
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            mode = "w" if overwrite_existing else "x"
            with open(destination, mode, encoding="utf-8") as f:
                f.write(content)
            written += 1
        except OSError as exc:
            logger.warning(
                "Failed to write skill support file %s: %s",
                destination,
                exc,
            )

    return written


def recover_skill_from_reply(reply_text: str, skill_dir: str) -> bool:
    """Recover SKILL.md from Claude's final reply when Write did not execute."""
    return _write_skill_candidate_from_reply(
        reply_text,
        skill_dir,
        overwrite_existing=False,
    )


def _write_skill_candidate_from_reply(
    reply_text: str,
    skill_dir: str,
    *,
    overwrite_existing: bool = False,
) -> bool:
    """Write a validated SKILL.md candidate from text/JSON returned by Claude."""
    if not reply_text or not skill_dir:
        return False

    from backend.core.config import config as app_config

    skills_root = getattr(app_config, "SKILLS_DIR", "")
    if skills_root and not _path_is_within_directory(skill_dir, skills_root):
        return False

    text, support_files = _extract_tool_free_skill_payload(reply_text)

    candidate = _extract_skill_markdown_candidate(text)
    if not candidate:
        return False

    skill_md = os.path.join(skill_dir, "SKILL.md")
    if os.path.lexists(skill_md) and not overwrite_existing:
        return False
    if os.path.lexists(skill_md) and (
        os.path.islink(skill_md) or not os.path.isfile(skill_md)
    ):
        return False

    try:
        os.makedirs(skill_dir, exist_ok=True)
        mode = "w" if overwrite_existing else "x"
        with open(skill_md, mode, encoding="utf-8") as f:
            f.write(candidate)
        written = _write_skill_support_files(
            support_files,
            skill_dir,
            overwrite_existing=overwrite_existing,
        )
        if written:
            logger.info("Wrote %d skill support files from fallback", written)
        return True
    except OSError:
        return False


def _adopt_skill_from_alternate_location(
    full_skill_name: str,
    expected_skill_path: str,
    search_roots: list[str] | None = None,
) -> str | None:
    """Move a skill created in a legacy/relative location into SKILLS_DIR.

    Claude Code writes relative paths under its process cwd. Older skill creation
    prompts only supplied the skill directory name, so a successful write could
    land under /app instead of the configured SKILLS_DIR.
    """
    if os.path.isfile(os.path.join(expected_skill_path, "SKILL.md")):
        return expected_skill_path

    from backend.core.config import config as app_config

    skills_root = getattr(app_config, "SKILLS_DIR", "")
    if not skills_root or not _path_is_within_directory(expected_skill_path, skills_root):
        return None

    roots = search_roots or []
    default_roots = [
        os.getcwd(),
        "/app",
        os.path.expanduser("~/.claude/skills"),
        os.path.expanduser("~/skills"),
    ]
    for root in default_roots:
        if root not in roots:
            roots.append(root)

    expected_real = os.path.realpath(expected_skill_path)
    for root in roots:
        if not root:
            continue
        candidate = os.path.join(os.path.expanduser(root), full_skill_name)
        if os.path.realpath(candidate) == expected_real:
            continue
        skill_md = os.path.join(candidate, "SKILL.md")
        if not os.path.isfile(skill_md):
            continue
        if not _path_is_within_directory(candidate, root):
            continue

        try:
            os.makedirs(os.path.dirname(expected_skill_path), exist_ok=True)
            if os.path.lexists(expected_skill_path):
                if os.path.isdir(expected_skill_path) and not os.listdir(expected_skill_path):
                    os.rmdir(expected_skill_path)
                else:
                    logger.warning(
                        "Cannot adopt skill from %s because expected path already exists: %s",
                        candidate,
                        expected_skill_path,
                    )
                    return None
            shutil.move(candidate, expected_skill_path)
            logger.info(
                "Adopted created skill from alternate location: %s -> %s",
                candidate,
                expected_skill_path,
            )
            return expected_skill_path
        except OSError as exc:
            logger.warning(
                "Failed to adopt created skill from alternate location %s: %s",
                candidate,
                exc,
            )
            return None

    return None


def _file_sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _write_initial_skill_skeleton(
    *,
    skill_dir: str,
    full_skill_name: str,
    language: str | None,
    framework: str | None,
    mode: str,
    purposes: list[str] | None = None,
    agent_target_types: list[str] | None = None,
) -> bool:
    """Create a minimal valid SKILL.md before invoking Claude.

    This turns Claude write-tool failures into a degraded but usable creation
    path. Claude is still asked to improve the file, but the task no longer
    depends on its final write action to produce the first on-disk artifact.
    """
    from backend.core.config import config as app_config
    from backend.services.skill_evolver import (
        CANONICAL_OUTPUT_CONTRACT,
        UNIVERSAL_BASELINE_SECTION,
    )

    skills_root = getattr(app_config, "SKILLS_DIR", "")
    if skills_root and not _path_is_within_directory(skill_dir, skills_root):
        return False

    skill_md = os.path.join(skill_dir, "SKILL.md")
    if os.path.lexists(skill_md):
        return False

    lang = (language or "general").strip() or "general"
    fw = (framework or "general").strip() or "general"
    purpose_text = ", ".join(purposes or ["sast_review"])
    target_text = ", ".join(agent_target_types or []) or "source code"
    mode_text = "project-specific" if mode == "project" else "generic"

    content = f"""---
name: {full_skill_name}
description: {mode_text} security review skill for {lang} {fw}
---

# {full_skill_name}

## Scope

Use this skill to review {target_text} for {lang} {fw} security issues.
Purpose: {purpose_text}.

## Methodology

1. Recon: identify entry points, trust boundaries, authentication, authorization, storage, network calls, and command/file/database sinks.
2. DataFlow: trace untrusted input from source to sink before reporting a finding.
3. Validate reachability and avoid reporting purely theoretical issues without a plausible execution path.
4. Prioritize critical and high impact issues first, then medium and low issues with concrete evidence.

## Security Checks

- MUST check authentication bypass and missing authorization controls (CWE-862, CWE-639).
- MUST check injection into SQL, shell commands, templates, deserialization, paths, URLs, and logs (CWE-89, CWE-78, CWE-502, CWE-22, CWE-918).
- MUST check sensitive data exposure, insecure secrets handling, and unsafe cryptography (CWE-798, CWE-312, CWE-327).
- MUST check denial-of-service risks only when externally reachable and business-impacting (CWE-400).
- MUST report every finding with precise file and line evidence.

{UNIVERSAL_BASELINE_SECTION}

{CANONICAL_OUTPUT_CONTRACT}
"""

    try:
        os.makedirs(skill_dir, exist_ok=True)
        with open(skill_md, "x", encoding="utf-8") as f:
            f.write(content)
        logger.info("Wrote initial SKILL.md skeleton: %s", skill_md)
        return True
    except OSError as exc:
        logger.warning("Failed to write initial SKILL.md skeleton %s: %s", skill_md, exc)
        return False


def _build_tool_free_skill_prompt(
    *,
    full_skill_name: str,
    language: str | None,
    framework: str | None,
    mode: str,
    project_docs: str | None,
    purposes: list[str] | None,
    agent_target_types: list[str] | None,
) -> str:
    """Prompt for providers that cannot reliably execute Claude Code Write."""
    purpose_text = ", ".join(purposes or ["sast_review"])
    target_text = ", ".join(agent_target_types or []) or "source code"
    docs = (project_docs or "").strip()
    if len(docs) > 8000:
        docs = docs[:8000] + "\n...[truncated]"
    return f"""Generate a complete Claude Code SKILL.md file.

Do not use tools. Do not claim that you wrote a file. Return only JSON.

JSON schema:
{{
  "skill_markdown": "---\\nname: ...\\ndescription: ...\\n---\\n\\n# ... full skill markdown ...",
  "skill_files": [
    {{"path": "references/checklist.md", "content": "optional supporting text"}},
    {{"path": "scripts/helper.py", "content": "optional helper script text"}}
  ]
}}

Requirements:
- skill name: {full_skill_name}
- mode: {mode}
- language: {language or 'general'}
- framework: {framework or 'general'}
- purpose: {purpose_text}
- target: {target_text}
- include frontmatter with name and description
- include Recon and DataFlow methodology
- include a dedicated universal baseline sweep after Recon/regex and before project-specific checks:
  cover applicable OWASP Top 10 and CWE Top 25 style risk families, but only
  report findings with code evidence, reachability, and impact
- include a business-logic recall sweep for BFF/OpenAPI/payment/order/coupon style services:
  client-controlled identity fields, resource ownership chains, service-to-service trust,
  quantity/amount/list bounds, idempotency/race/transaction consistency, sensitive logs,
  and conditional low-impact information leaks
- include concrete security checks and CWE IDs
- include a JSON output schema with top-level findings fields:
  title, severity, location, line_start, line_end, description, data_flow,
  reachability, recommendation, fix_strategy, fix_code_example, cwe_ids,
  vulnerable_code
- include the no-merge rule: one finding per file+line location
- if SKILL.md references supporting files, include those files in skill_files
- skill_files paths must be relative paths inside the skill directory

Project docs/context:
{docs or '(none)'}
"""


def _run_tool_free_skill_content_fallback(
    *,
    claude_bin: str,
    env: dict,
    cwd: str,
    full_skill_name: str,
    language: str | None,
    framework: str | None,
    mode: str,
    project_docs: str | None,
    purposes: list[str] | None,
    agent_target_types: list[str] | None,
) -> str:
    prompt = _build_tool_free_skill_prompt(
        full_skill_name=full_skill_name,
        language=language,
        framework=framework,
        mode=mode,
        project_docs=project_docs,
        purposes=purposes,
        agent_target_types=agent_target_types,
    )
    cmd = [
        claude_bin,
        "--print",
        "--output-format",
        "json",
        "--max-turns",
        str(int(_get_setting("skill_creation_fallback_max_turns", "6"))),
    ]
    from backend.core.config import get_claude_model_args

    cmd.extend(get_claude_model_args())
    result = subprocess.run(
        cmd,
        input=prompt,
        capture_output=True,
        text=True,
        timeout=int(_get_setting("skill_creation_fallback_timeout", "240")),
        env=env,
        cwd=cwd,
    )
    stdout = (result.stdout or "").strip()
    stderr = (result.stderr or "").strip()
    if result.returncode != 0:
        logger.warning(
            "Skill content fallback failed (exit=%s): %s",
            result.returncode,
            stderr[:500],
        )
    if stdout:
        try:
            output = json.loads(stdout)
            fallback_result = output.get("result", "")
            if isinstance(fallback_result, str):
                return fallback_result
            if isinstance(fallback_result, dict):
                return json.dumps(fallback_result, ensure_ascii=False)
        except json.JSONDecodeError:
            return stdout
    return ""


def _decode_json_list(value: str | None) -> list[str]:
    if not value:
        return []
    try:
        decoded = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return []
    if not isinstance(decoded, list):
        return []
    return [str(item) for item in decoded if item is not None]


def _metadata_from_task(
    task: SkillCreationTask,
    config_dict: dict | None = None,
) -> dict[str, list[str]]:
    config_dict = config_dict or {}

    def from_task_or_config(
        attr: str,
        config_key: str,
        default: list[str] | None = None,
    ) -> list[str]:
        values = _decode_json_list(getattr(task, attr, None))
        if values:
            return values
        raw = config_dict.get(config_key)
        if isinstance(raw, list):
            values = [str(item) for item in raw if item is not None]
            if values:
                return values
        return default or []

    return {
        "purposes": from_task_or_config(
            "requested_purposes",
            "purposes",
            ["sast_review"],
        ),
        "categories": from_task_or_config(
            "requested_categories",
            "categories",
            ["sast"],
        ),
        "agent_target_types": from_task_or_config(
            "requested_agent_target_types",
            "agent_target_types",
        ),
        "tags": from_task_or_config("requested_tags", "tags"),
    }


def _apply_requested_metadata_to_skill_mapping(
    skill_mapping: SkillMapping,
    requested_metadata: dict[str, list[str]],
) -> None:
    skill_mapping.purposes = json.dumps(requested_metadata["purposes"])
    skill_mapping.categories = json.dumps(requested_metadata["categories"])
    skill_mapping.agent_target_types = json.dumps(
        requested_metadata["agent_target_types"]
    )
    skill_mapping.tags = json.dumps(requested_metadata["tags"])
    skill_mapping.default_for = json.dumps([])
    skill_mapping.priority = 0


def _ensure_skill_mapping_update_allowed(
    skill_mapping: SkillMapping,
    task: SkillCreationTask,
    db,
) -> None:
    """Prevent async skill creation from mutating skills owned by others."""
    if task.created_by and skill_mapping.created_by == task.created_by:
        return
    if db is not None and task.created_by:
        user = db.query(User).filter_by(id=task.created_by).first()
        if user and user.role == "admin":
            return
    raise PermissionError(
        "Existing skill metadata can only be updated by its owner or an admin"
    )


def _post_process_created_skill(
    db,
    task,
    skill_path: str,
    full_skill_name: str,
    language: str | None,
    framework: str | None,
    mode: str,
    requested_metadata: dict,
    project_id: int | None,
    workspace: str | None,
    recovered: bool = False,
    skeleton_fallback: bool = False,
    content_fallback: bool = False,
) -> None:
    """Normalize, enrich, quality-gate, and register a created skill."""
    requested_metadata = {
        "purposes": ["sast_review"],
        "categories": ["sast"],
        "agent_target_types": [],
        "tags": [],
        **(requested_metadata or {}),
    }
    task.result_skill_name = full_skill_name
    task.completed_at = datetime.utcnow()
    if recovered:
        task.error_message = (
            "SKILL.md recovered from Claude reply after CLI max-turn/context exhaustion"
        )
    elif skeleton_fallback:
        task.error_message = (
            "SKILL.md created from platform starter because Claude did not update "
            "the on-disk file before exiting"
        )
    elif content_fallback:
        task.error_message = (
            "SKILL.md written by platform from Claude tool-free content fallback "
            "because Write tool output was missing"
        )

    _normalize_skill_output_format(skill_path)
    _enrich_skill_with_graph(skill_path, project_id, workspace)

    from backend.services.skill_evolver import validate_skill, auto_fix_skill
    from pathlib import Path as _P

    project_languages = [language] if language else []
    path_obj = _P(skill_path)
    issues = validate_skill(path_obj, project_languages)
    has_critical = False
    if issues:
        auto_fix_skill(path_obj, issues, project_languages)
        remaining = validate_skill(path_obj, project_languages)
        critical = [
            issue for issue in remaining
            if getattr(issue, "severity", None) == "critical"
        ]
        if critical:
            logger.error(
                "skill quality gate still has critical issues: %s",
                [issue.type for issue in critical],
            )
            has_critical = True
            task.status = "failed_quality_gate"
            task.error_message = (
                f"Quality gate blocked registration due to {len(critical)} critical issue(s): "
                f"{[issue.type for issue in critical]}"
            )
        else:
            logger.info("skill auto-fixed %s issues, all clear", len(issues))

    if has_critical:
        logger.warning(
            "Skill NOT registered (quality gate critical): %s",
            full_skill_name,
        )
        return

    existing = db.query(SkillMapping).filter_by(skill_name=full_skill_name).first()
    if not existing:
        skill_mapping = SkillMapping(
            skill_name=full_skill_name,
            display_name=full_skill_name,
            description=f"Auto-created: {language} {framework} security review skill",
            languages=json.dumps([language]) if language else None,
            frameworks=json.dumps([framework]) if framework else None,
            skill_type="project_specific" if mode == "project" else "generic",
            created_by=task.created_by,
        )
        _apply_requested_metadata_to_skill_mapping(
            skill_mapping,
            requested_metadata,
        )
        db.add(skill_mapping)
        if hasattr(db, "flush"):
            db.flush()
    else:
        _ensure_skill_mapping_update_allowed(
            existing,
            task,
            db,
        )
        _apply_requested_metadata_to_skill_mapping(
            existing,
            requested_metadata,
        )
        skill_mapping = existing

    _bind_created_skill_to_project(
        db=db,
        project_id=project_id,
        skill_mapping=skill_mapping,
    )

    task.status = "completed"
    if issues and not recovered and not skeleton_fallback and not content_fallback:
        task.status = "completed_with_warn"
    if skeleton_fallback and task.status == "completed":
        task.status = "completed_with_warn"
    if content_fallback and task.status == "completed":
        task.status = "completed_with_warn"


def _bind_created_skill_to_project(
    db,
    project_id: int | None,
    skill_mapping: SkillMapping,
) -> None:
    """Attach a generated project skill to its project and make it primary."""
    if not project_id or not getattr(skill_mapping, "id", None):
        return

    db.query(ProjectSkill).filter_by(
        project_id=project_id,
        is_primary=True,
    ).update({"is_primary": False})

    association = db.query(ProjectSkill).filter_by(
        project_id=project_id,
        skill_id=skill_mapping.id,
    ).first()
    if association:
        association.is_primary = True
        association.priority = max(association.priority or 0, 100)
        return

    db.add(
        ProjectSkill(
            project_id=project_id,
            skill_id=skill_mapping.id,
            is_primary=True,
            priority=100,
        )
    )


def _record_skill_creation_failure(task_self, exc: BaseException) -> None:
    """F-PH2-1: explicit error_sink call because create_skill_task catches
    its own exceptions to update SkillCreationTask.status — Celery's
    task_failure signal never fires when the task body swallows the
    exception. Wrap in try/except so a sink failure cannot crash the
    existing error-handling path.
    """
    try:
        from backend.services import error_sink
        error_sink.record_task_failure(
            task_id=getattr(task_self.request, "id", None) if task_self is not None and hasattr(task_self, "request") else None,
            task_name="create_skill",
            exc=exc,
            task_args=None,
            trace_id=get_trace_id(),
            source="celery",
        )
    except Exception:
        logger.exception("Failed to record task failure to error_sink")


def _find_claude_binary() -> str:
    """Find the system claude CLI binary."""
    claude_path = shutil.which("claude")
    if claude_path:
        return claude_path
    for path in ["/usr/local/bin/claude", "/opt/homebrew/bin/claude",
                 "/usr/bin/claude", "~/.local/bin/claude"]:
        expanded = os.path.expanduser(path)
        if os.path.isfile(expanded):
            return expanded
    raise FileNotFoundError("claude CLI not found in PATH")


def _normalize_skill_output_format(skill_path: str):
    """Ensure generated skill SKILL.md uses standard output format.

    Normalizations applied:
    1. 'vulnerabilities' key → 'findings' (parser expects 'findings')
    2. Add 'cwe_ids' field to JSON schema if missing (stable fingerprint dedup)
    3. Add no-merge rule if missing (one finding per code location)
    4. Append canonical finding contract if legacy schemas miss required fields
    """
    import re
    from backend.services.skill_evolver import (
        CANONICAL_OUTPUT_CONTRACT,
        REQUIRED_FINDING_TOP_LEVEL_FIELDS,
        ensure_universal_baseline,
        _finding_schemas,
    )

    skill_md = os.path.join(skill_path, "SKILL.md")
    if not os.path.isfile(skill_md):
        return

    try:
        with open(skill_md, "r", encoding="utf-8") as f:
            content = f.read()

        original = content

        # 1. Replace "vulnerabilities" key with "findings" in JSON output format sections
        # Match inside ```json blocks: "vulnerabilities": [
        content = re.sub(
            r'(")\bvulnerabilities\b(":\s*\[)',
            r'\1findings\2',
            content,
        )

        # 2. Add 'cwe_ids' to JSON output schema if not present
        # Matches: "location": "..." lines followed by either "in_diff" or "description"
        if "cwe_ids" not in content:
            content = re.sub(
                r'("location"\s*:\s*"[^"]*"\s*,\n)(\s*)"((?:in_diff|description))',
                r'\1      "cwe_ids": ["CWE-XXX"],\n\2"\3',
                content,
            )

        # 3. Append the canonical output contract when the documented JSON
        # schema is legacy/incomplete. This keeps upgraded bundled skill
        # creators and user-generated skills aligned with the quality gate.
        finding_schemas = _finding_schemas(content)
        has_canonical_schema = any(
            all(
                field in {str(key) for key in schema.keys()}
                for field in REQUIRED_FINDING_TOP_LEVEL_FIELDS
            )
            for schema in finding_schemas
        )
        if not has_canonical_schema and CANONICAL_OUTPUT_CONTRACT not in content:
            content = content.rstrip() + "\n\n" + CANONICAL_OUTPUT_CONTRACT

        # 4. Add universal baseline sweep when generated skills are too narrow.
        content, _baseline_changed = ensure_universal_baseline(content)

        # 5. Add no-merge rule after output format section if not present
        _NO_MERGE_RULE = (
            "每个 finding 只能包含一个代码位置（一个 location = 一个 file + line）。"
            "如果同一漏洞类型出现在多个位置，为每个位置分别创建独立的 finding，禁止合并。"
        )
        if _NO_MERGE_RULE not in content and "禁止合并" not in content:
            # Insert before the closing ``` of the JSON output format section
            content = re.sub(
                r'(\n```\n)(\n---|\n## 变量说明|\n## 审计路由|\n## Notes|\n$)',
                rf'\n> **重要规则**：{_NO_MERGE_RULE}\n\1\2',
                content,
                count=1,
            )

        if content != original:
            with open(skill_md, "w", encoding="utf-8") as f:
                f.write(content)
            logger.info(f"Normalized SKILL.md: vulnerabilities→findings, cwe_ids, no-merge rule")
        else:
            logger.info(f"SKILL.md output format already normalized")
    except Exception as e:
        logger.warning(f"Failed to normalize SKILL.md: {e}")


def _get_claude_env() -> dict:
    """Build environment for claude subprocess using Claude Max OAuth token.

    Injects ``LIANSEC_TRACE_ID`` from the current ContextVar so operators can
    grep the subprocess log lines back to the originating request / task.
    """
    from backend.core.config import get_claude_env
    env = get_claude_env()
    env["LIANSEC_TRACE_ID"] = get_trace_id() or ""
    return env


def _enrich_skill_with_graph(
    skill_path: str, project_id: int | None, workspace_dir: str | None
) -> None:
    """F1 Steps 2-7: Enrich skill with code graph context.

    After skill creation, if a project has a workspace with a code graph:
    1. Build graph context dir (graph-context/) with 4 files
    2. Extract business knowledge via LLM (if graph exists)
    3. Generate architecture.md, business-domains.md, business-flows.md, security-hotspots.md

    Non-blocking: failures are logged but don't prevent skill registration.
    """
    if not project_id:
        return

    try:
        from backend.services.graph_builder import GraphBuilder
        from backend.core.database import SessionLocal as _SL

        gb = GraphBuilder(project_id)
        if not gb.graph_db.exists():
            logger.info(f"F1: no graph for project {project_id}, skipping enrichment")
            return

        from pathlib import Path
        skill_dir = Path(skill_path)
        db = _SL()
        try:
            from backend.services.knowledge_sync import (
                generate_architecture_md,
                generate_business_context_md,
                generate_hotspots_md,
            )

            # Step 4+7: Generate graph-context/ files
            generate_architecture_md(gb, skill_dir)
            generate_hotspots_md(gb, project_id, skill_dir, db)

            # Step 3: Extract business knowledge (may call LLM)
            if workspace_dir and os.path.isdir(workspace_dir):
                try:
                    from backend.services.knowledge_sync import (
                        extract_business_knowledge,
                        save_business_knowledge,
                    )
                    knowledge = extract_business_knowledge(workspace_dir, gb, db)
                    if knowledge and knowledge.get("business_domains"):
                        save_business_knowledge(gb, knowledge)
                        generate_business_context_md(gb, skill_dir)
                        logger.info(f"F1: business knowledge extracted for project {project_id}")
                except Exception as e:
                    logger.warning(f"F1: business knowledge extraction failed (non-fatal): {e}")

            logger.info(f"F1: skill enriched with graph context for project {project_id}")
        finally:
            db.close()

    except Exception as e:
        logger.warning(f"F1: skill graph enrichment failed (non-fatal): {e}")


def _ensure_workspace(project, db) -> str | None:
    """Ensure project has a workspace directory, cloning if needed.

    Git-first priority: if repo_url exists, clone/fetch latest.
    Fallback to existing local_path if git fails.
    Returns workspace path or None.
    """
    # Snapshot local_path before clone (clone may alter workspace state)
    saved_local = None
    if project.local_path:
        saved_local = os.path.expanduser(project.local_path)
        if not os.path.isdir(saved_local):
            saved_local = None

    # Git-first: try repo_url before local_path
    if project.repo_url:
        try:
            from backend.services.git_manager import clone_repo
            workspace = clone_repo(
                project.repo_url,
                branch=None,  # default branch
                full_history=False,
                project_name=project.name,
                platform=project.git_platform or "",
            )
            # Persist so future operations reuse this workspace
            if workspace != project.local_path:
                project.local_path = workspace
                db.commit()
            return workspace
        except Exception as e:
            logger.warning(f"Git clone/fetch failed for skill creation: {e}")
            # Fall through to local_path

    # Fallback to existing local_path
    if saved_local:
        return saved_local

    return None


def _ensure_graph_context(project_id: int, workspace_dir: str, db) -> None:
    """Ensure code graph + graph-context/ files exist in workspace BEFORE skill creation.

    Synchronously builds graph if not exists, then generates graph-context/ files
    so the skill creator (Claude CLI) can read them during generation.
    Non-fatal: failures are logged but don't block skill creation.
    """
    try:
        from backend.services.graph_builder import GraphBuilder
        from pathlib import Path

        gb = GraphBuilder(project_id)

        # Step 1: Build graph if it doesn't exist
        if not gb.graph_db.exists():
            logger.info(f"Graph not found for project {project_id}, building synchronously...")
            stats = gb.build(workspace_dir)
            gb.update_project_model(db)
            logger.info(f"Graph built for project {project_id}: {stats}")

            # Trigger async knowledge extraction (LLM-based, don't wait)
            try:
                celery_app.send_task(
                    "extract_project_knowledge",
                    args=[project_id, workspace_dir],
                )
            except Exception:
                pass  # Non-fatal

        # Step 2: Generate graph-context/ files in workspace for skill creator to read
        workspace_path = Path(workspace_dir)
        context_dir = workspace_path / "graph-context"

        from backend.services.knowledge_sync import (
            generate_architecture_md,
            generate_hotspots_md,
            generate_business_context_md,
        )

        generate_architecture_md(gb, workspace_path)
        generate_hotspots_md(gb, project_id, workspace_path, db)

        # Business context only if knowledge has been extracted
        try:
            generate_business_context_md(gb, workspace_path)
        except Exception:
            pass  # May not have business knowledge yet

        logger.info(f"Graph context files generated in {context_dir} for skill creation")

    except Exception as e:
        logger.warning(f"Graph context preparation failed (non-fatal): {e}")


@celery_app.task(bind=True, name="create_skill", soft_time_limit=1800, time_limit=1860)
def create_skill_task(
    self,
    creation_task_id: int,
    config_dict: dict,
    trace_id: str | None = None,
):
    """Create a security review skill using system claude CLI + security-review-skill-creator.

    Args:
        creation_task_id: SkillCreationTask.id
        config_dict: {name, mode, language, framework, project_docs}
        trace_id: Optional upstream trace_id (Invariant #13). Defaults to
            None so legacy queued jobs still run; a fresh uuid4 is generated
            when absent.
    """
    # Invariant #13: set + reset ContextVar so Celery prefork workers do NOT
    # leak one task's trace_id into the next.
    _trace_token = set_trace_id(trace_id or new_trace_id())
    db = SessionLocal()
    try:
        task = db.query(SkillCreationTask).filter_by(id=creation_task_id).first()
        if not task:
            logger.error(f"SkillCreationTask {creation_task_id} not found")
            return

        if self is not None and hasattr(self, "request"):
            try:
                task.celery_task_id = self.request.id
            except Exception:
                pass

        task.status = "running"
        db.commit()

        skill_name = config_dict.get("name", "")
        mode = config_dict.get("mode", "generic")
        language = config_dict.get("language", "")
        framework = config_dict.get("framework", "")
        project_docs = config_dict.get("project_docs", "")
        doc_urls = config_dict.get("doc_urls") or []
        requested_metadata = _metadata_from_task(task, config_dict)

        # Resolve workspace_dir from project for prompt injection (PR-N)
        # Git-first: clone if repo_url exists, fallback to local_path
        _project_id = config_dict.get("project_id")
        _workspace = None
        _proj = None
        if _project_id:
            try:
                _proj = db.query(Project).filter_by(id=_project_id).first()
                # Snapshot local_path before _ensure_workspace may mutate it
                _saved_local = None
                if _proj and _proj.local_path:
                    _saved_local = os.path.expanduser(_proj.local_path)
                    if not os.path.isdir(_saved_local):
                        _saved_local = None
                if _proj:
                    _workspace = _ensure_workspace(_proj, db)
            except Exception as e:
                logger.warning(f"Workspace resolution failed (non-fatal): {e}")
                if _saved_local:
                    _workspace = _saved_local

        # Ensure code graph + graph-context/ files exist before skill creation
        # so the skill creator can read them during generation
        if _project_id and _workspace:
            _ensure_graph_context(_project_id, _workspace, db)

        # Build prompt that triggers the security-review-skill-creator skill
        from backend.core.config import config as app_config
        skills_dir = app_config.SKILLS_DIR
        os.makedirs(skills_dir, exist_ok=True)
        full_skill_name = (
            f"security-review-skill-for-{skill_name}"
            if not skill_name.startswith("security-review-skill")
            else skill_name
        )
        skill_path = os.path.join(skills_dir, full_skill_name)
        skill_md_path = os.path.join(skill_path, "SKILL.md")
        skeleton_written = _write_initial_skill_skeleton(
            skill_dir=skill_path,
            full_skill_name=full_skill_name,
            language=language,
            framework=framework,
            mode=mode,
            purposes=requested_metadata["purposes"],
            agent_target_types=requested_metadata["agent_target_types"],
        )
        skeleton_hash = _file_sha256(skill_md_path) if skeleton_written else None
        prompt = _build_creation_prompt(
            skill_name, mode, language, framework, project_docs, doc_urls,
            workspace_dir=_workspace, project_id=_project_id,
            purposes=requested_metadata["purposes"],
            agent_target_types=requested_metadata["agent_target_types"],
            output_dir=skills_dir,
        )

        try:
            claude_bin = _find_claude_binary()
            logger.info(f"Starting skill creation: {skill_name} (mode={mode}, lang={language}, framework={framework})")
            logger.info(f"Using system claude CLI: {claude_bin}")

            # Build command — use --print with --dangerously-skip-permissions
            # and --max-turns for the multi-step creation cycle
            # Use stdin pipe instead of -p to avoid ARG_MAX limit on large prompts
            cmd = [
                claude_bin,
                "--print",
                "--output-format", "json",
                "--dangerously-skip-permissions",
                "--max-turns", str(int(_get_setting("skill_creation_max_turns", "80"))),
            ]

            # Add allowed tools (WebFetch for incremental URL reading)
            for tool in ["Skill", "Read", "Write", "Bash", "Glob", "Grep", "Edit", "WebFetch"]:
                cmd.extend(["--allowedTools", tool])

            from backend.core.config import get_claude_model_args
            cmd.extend(get_claude_model_args())

            logger.info(f"Command: {' '.join(cmd[:8])}... (prompt: {len(prompt)} chars via stdin)")

            result = subprocess.run(
                cmd,
                input=prompt,
                capture_output=True,
                text=True,
                timeout=int(_get_setting("skill_creation_timeout", "1780")),
                env=_get_claude_env(),
                cwd=skills_dir,
            )

            # Parse output
            stdout = result.stdout.strip()
            stderr = result.stderr.strip()

            if stderr:
                logger.info(f"Claude CLI stderr: {stderr[:500]}")

            reply = ""
            if stdout:
                try:
                    output = json.loads(stdout)
                    reply = output.get("result", "")
                except json.JSONDecodeError:
                    reply = stdout[:2000]

            hit_max_turns = (
                "Reached max turns" in stdout
                or "Reached max turns" in stderr
            )
            if hit_max_turns:
                logger.warning("Skill creation hit max turns (skill=%s)", skill_name)

            if result.returncode != 0:
                logger.error(f"Claude CLI exit code {result.returncode}: {stderr[:500]}")
                # Still check if skill was created despite non-zero exit
                # (claude may exit 1 but skill creation might have succeeded)

            logger.info(
                "Claude CLI completed (exit=%s, stdout_len=%s, stderr_len=%s, "
                "reply_len=%s), checking skill on disk...",
                result.returncode,
                len(stdout),
                len(stderr),
                len(reply),
            )
            if reply:
                logger.info(f"Reply preview: {reply[:300]}")

            # Reconnect DB session — Claude CLI runs for minutes, PG drops idle connections
            db.close()
            db = SessionLocal()
            task = db.query(SkillCreationTask).filter_by(id=creation_task_id).first()
            if not task:
                logger.error(f"SkillCreationTask {creation_task_id} disappeared after CLI run")
                return

            if not os.path.isfile(skill_md_path):
                _adopt_skill_from_alternate_location(full_skill_name, skill_path)

            if not os.path.isfile(skill_md_path):
                logger.warning(
                    "SKILL.md not found: %s; attempting reply recovery",
                    skill_md_path,
                )
                recovered = recover_skill_from_reply(reply, skill_path)
            else:
                recovered = False

            if os.path.isfile(skill_md_path):
                skeleton_fallback = bool(
                    skeleton_hash and _file_sha256(skill_md_path) == skeleton_hash
                )
                content_fallback = False
                if skeleton_fallback:
                    logger.warning(
                        "SKILL.md still matches initial skeleton after Claude run; "
                        "attempting tool-free content fallback"
                    )
                    fallback_reply = _run_tool_free_skill_content_fallback(
                        claude_bin=claude_bin,
                        env=_get_claude_env(),
                        cwd=skills_dir,
                        full_skill_name=full_skill_name,
                        language=language,
                        framework=framework,
                        mode=mode,
                        project_docs=project_docs,
                        purposes=requested_metadata["purposes"],
                        agent_target_types=requested_metadata[
                            "agent_target_types"
                        ],
                    )
                    content_fallback = _write_skill_candidate_from_reply(
                        fallback_reply,
                        skill_path,
                        overwrite_existing=True,
                    )
                    if content_fallback:
                        skeleton_fallback = False
                _post_process_created_skill(
                    db=db,
                    task=task,
                    skill_path=skill_path,
                    full_skill_name=full_skill_name,
                    language=language,
                    framework=framework,
                    mode=mode,
                    requested_metadata=requested_metadata,
                    project_id=_project_id,
                    workspace=_workspace,
                    recovered=recovered,
                    skeleton_fallback=skeleton_fallback,
                    content_fallback=content_fallback,
                )
                if recovered:
                    logger.info(
                        "Skill recovered and registered successfully: %s",
                        full_skill_name,
                    )
                elif skeleton_fallback:
                    logger.warning(
                        "Skill registered from initial skeleton because Claude "
                        "did not update SKILL.md: %s",
                        full_skill_name,
                    )
                elif content_fallback:
                    logger.warning(
                        "Skill registered from tool-free content fallback: %s",
                        full_skill_name,
                    )
                else:
                    logger.info(f"Skill created successfully: {full_skill_name}")
            else:
                error_detail = stderr[:300] if stderr else (reply[:300] if reply else "No output")
                if not stderr and not reply:
                    error_detail = (
                        "No output from Claude CLI "
                        f"(stdout_len={len(stdout)}, stderr_len={len(stderr)}, "
                        f"reply_len={len(reply)}, cwd={skills_dir}, expected={skill_md_path})"
                    )
                task.status = "failed"
                task.error_message = (
                    "SKILL.md not found after creation. "
                    f"Exit code: {result.returncode}. Detail: {error_detail}"
                )
                task.completed_at = datetime.utcnow()

        except FileNotFoundError as e:
            task.status = "failed"
            task.error_message = "claude CLI not found in PATH. Install Claude Code first."
            task.completed_at = datetime.utcnow()
            _record_skill_creation_failure(self, e)
        except subprocess.TimeoutExpired as e:
            logger.error(f"Skill creation timed out")
            task.status = "timeout"
            task.error_message = "Skill creation timed out"
            task.completed_at = datetime.utcnow()
            _record_skill_creation_failure(self, e)
        except Exception as e:
            logger.error(f"Skill creation failed: {e}", exc_info=True)
            # Session may be stale after long CLI run — reconnect
            try:
                db.rollback()
            except Exception:
                pass
            try:
                db.close()
            except Exception:
                pass
            db = SessionLocal()
            task = db.query(SkillCreationTask).filter_by(id=creation_task_id).first()
            if task:
                task.status = "failed"
                task.error_message = str(e)[:500]
                task.completed_at = datetime.utcnow()
            _record_skill_creation_failure(self, e)

        db.commit()

    finally:
        db.close()
        reset_trace_id(_trace_token)


def _purpose_guidance(
    purposes: list[str] | None,
    agent_target_types: list[str] | None,
) -> str:
    purposes = purposes or []
    agent_target_types = agent_target_types or []
    if "agent_scan" not in purposes:
        return ""

    target_text = (
        ", ".join(agent_target_types) if agent_target_types else "未指定"
    )
    return f"""
用途补充：这是 Agent Scan AI audit skill。
目标类型: {target_text}
请重点覆盖 AI Agent 供应链工件，包括 Skill、MCP server、Plugin、Agent 配置与工具调用行为。
审计重点应包含 prompt injection、tool poisoning、credential exposure、unsafe MCP/plugin behavior、trust score evidence。
不要只生成传统源码 SAST 规则。"""


def _build_creation_prompt(name: str, mode: str, language: str, framework: str,
                           project_docs: str, doc_urls: list[str] | None = None,
                           workspace_dir: str | None = None, project_id: int | None = None,
                           purposes: list[str] | None = None,
                           agent_target_types: list[str] | None = None,
                           output_dir: str | None = None) -> str:
    """Build prompt that explicitly triggers the security-review-skill-creator skill.

    The prompt instructs Claude to:
    1. Use /security-review-skill-creator skill
    2. Pass all form parameters (name, language, framework, docs) to the skill

    For doc_urls: URLs are NOT pre-fetched. Instead, Claude is instructed to
    use WebFetch to read them incrementally, avoiding context overflow on
    large documentation sets (e.g., directory listings with many files).
    """
    # Skill name follows convention: security-review-skill-for-{name}
    full_name = f"security-review-skill-for-{name}" if not name.startswith("security-review-skill") else name
    output_path = os.path.join(output_dir, full_name) if output_dir else full_name

    # Build documentation section
    doc_section = ""
    if workspace_dir:
        doc_section += f"项目代码路径: {workspace_dir}\n"
        doc_section += "（如果该路径下存在 graph-context/ 目录，请只读取 graph-context/ 下的 .md 文件作为上下文补充。不要读取项目源代码文件，避免超出上下文限制）\n\n"
    if project_docs:
        doc_section += f"项目文档/上下文:\n{project_docs}\n\n"
    if doc_urls:
        url_list = "\n".join(f"  - {u}" for u in doc_urls)
        doc_section += f"""文档 URL（请使用 WebFetch 工具逐个读取，不要一次性全部加载）:
{url_list}

重要：请逐个 fetch 这些 URL，每次读取一个文档后提取安全相关信息，再继续下一个。如果某个 URL 是目录页面，先获取目录结构，再选择性读取关键文档（如 README、架构文档、安全相关文档），不需要读取所有文件。
"""

    purpose_guidance = _purpose_guidance(purposes, agent_target_types)
    write_first_instruction = f"""
写入顺序（必须优先执行）：
1. 平台可能已经预先创建了 `{output_path}/SKILL.md` starter。先 Read 这个文件。
2. 立即用 Edit/Write 增强 `{output_path}/SKILL.md`，保留 frontmatter，并补充项目/语言/框架专属审计规则。
3. 只有确认 SKILL.md 已经写入磁盘并包含你的增强内容后，才继续读取更多上下文、生成 checks/ evals/ known-issues/ 等辅助目录，或进行迭代增强。
4. 不要只在最终回复中输出 SKILL.md 内容；最终回复只能作为兜底摘要，主交付物必须是磁盘上的 SKILL.md。
5. 最终目录必须位于 `{output_dir or '当前工作目录'}`；不要写到 `/app`、`/tmp` 或 `~/.claude/skills` 下的同名目录。
6. 写入后必须用 Read/Glob/Bash 检查 `{output_path}/SKILL.md` 已存在；如果不存在，立刻重新写入这个绝对路径。
7. 最终回复必须只输出一个 JSON 对象，不要输出 Markdown、代码块或说明文字。JSON 顶层必须是 `result`：
   `{{"result": {{"created": true, "verified": true, "skill_name": "{full_name}", "skill_dir": "{output_path}", "skill_file": "{output_path}/SKILL.md"}}}}`
   如果无法创建，也必须返回 `{{"result": {{"created": false, "verified": false, "skill_name": "{full_name}", "skill_file": "{output_path}/SKILL.md", "error": "具体失败原因"}}}}`。
8. 不要声称完成除非 `{output_path}/SKILL.md` 已实际存在。
"""
    universal_baseline_instruction = """
通用漏洞基线要求（必须写入 SKILL.md，位置放在 Recon/正则扫描之后、项目特定检查之前）：
- 增加“横向通用漏洞基线 Sweep”章节。
- 该章节必须要求审计时对照 OWASP Top 10 与 CWE Top 25 风格风险族做横向检查，包括访问控制、认证会话、注入、SSRF、路径/文件、反序列化、敏感数据、密码学、配置、完整性、业务逻辑、竞态和资源耗尽。
- 必须增加“业务漏检防线”小节，覆盖 BFF/OpenAPI/支付/订单/优惠券类项目
  中容易漏掉的：客户端身份字段信任、资源归属校验链路、服务间信任边界、
  数量/金额/列表边界、幂等/竞态/事务一致性、敏感日志、条件性低影响信息泄露。
- 业务型 finding 必须写清楚身份来源、资源标识、归属校验点/缺失点，以及是否
  依赖网关或下游校验；本层缺失但最终可利用性依赖下游时标为条件性，不要静默漏报，
  也不要夸大。
- 这一步是发现面扩展，不是误报许可：只有存在代码位置、可控输入或缺失控制、可达路径和影响说明时才输出 finding。
- 项目专属规则只能增加深度，不能替代这一步。
"""

    if mode == "project":
        prompt = f"""请使用 /security-review-skill-creator 创建一个安全审计 skill。

模式：项目模式（根据项目文档生成定制化审计 skill）

Skill 名称: {full_name}
语言: {language or '根据项目文档自动判断'}
框架: {framework or '根据项目文档自动判断'}

{doc_section or '(无额外文档)'}
{purpose_guidance}
{write_first_instruction}
{universal_baseline_instruction}
请按照 security-review-skill-creator 的完整流程执行：收集文档 → 提取安全关注点 → 加载参考资料 → 生成 skill → 测试 → 评估 → 迭代改进。

重要：SKILL.md 是第一交付物。创建目录并写入 SKILL.md 之前，不要读取大量源代码文件，也不要先生成辅助文件。"""
    else:
        prompt = f"""请使用 /security-review-skill-creator 创建一个安全审计 skill。

模式：通用模式（基于语言+框架生成通用审计 skill）

Skill 名称: {full_name}
语言: {language or 'general'}
框架: {framework or '无特定框架'}
"""
        if doc_section:
            prompt += f"\n{doc_section}"
        if purpose_guidance:
            prompt += f"\n{purpose_guidance}"
        prompt += f"""
{write_first_instruction}
{universal_baseline_instruction}
请按照 security-review-skill-creator 的通用模式流程执行：解析语言+框架 → 全量加载参考资料 → 生成 skill → 测试 → 评估 → 迭代改进。

重要：SKILL.md 是第一交付物。创建目录并写入 SKILL.md 之前，不要读取大量源代码文件，也不要先生成辅助文件。"""

    return prompt
