"""Helpers for skill metadata filtering and Agent Scan skill resolution."""

from __future__ import annotations

import json
from typing import Iterable


# Catalog annotations for bundled documents that predate front matter.
BUNDLED_DESCRIPTIONS = {
    "android-vuln-analyzer": "对 Android 应用开展移动安全分析，适用于移动专项测试阶段。",
    "web-vuln-analyzer": "针对运行中的 Web 应用开展动态安全分析，适用于 Web 测试阶段。",
    "src-report-analyzer": "分析收到的 SRC 漏洞报告，整理影响、现有证据和待核实事项。",
    "src-report-verifier": "在 SRC 报告完成分析后复核报告证据及漏洞真实性。",
    "container-iac-review-cicd": "检查涉及容器和基础设施发布的 CI/CD 工作流与部署脚本。",
    "container-iac-review-docker": "检查 Dockerfile、Compose 和容器运行配置中的安全风险。",
    "container-iac-review-kubernetes": "检查 Kubernetes 清单、Helm Chart 和 Kustomize 部署配置。",
    "container-iac-review-terraform": "检查 Terraform、OpenTofu 与 CloudFormation 云资源配置。",
    "container-iac-tool-result-review": "在容器和 IaC 扫描后，依据配置证据复核工具告警。",
}
BUNDLED_PURPOSES = {
    "src-report-analyzer": "src_report_analysis",
    "src-report-verifier": "src_report_verification",
    "security-review-skill-creator": "skill_creation",
    "security-scan-ops": "platform_operations",
}


def effective_description(skill):
    return skill.description or (BUNDLED_DESCRIPTIONS.get(skill.skill_name, "")
                                 if skill.is_bundled else "")


LEGACY_AGENT_SKILL_ALIASES = {
    "agent_skill_audit": "agent-skill-audit",
    "agent_mcp_audit": "agent-mcp-audit",
    "agent_prompt_injection_audit": "agent-prompt-injection-audit",
    "agent_ai_app_audit": "agent-ai-app-audit",
}

LEGACY_CATEGORY_PURPOSES = {
    "code_review": ["sast_review"],
    "web_security": ["web_test"],
    "mobile_security": ["mobile_test"],
}

LEGACY_AGENT_TARGET_TYPES = {
    "agent-skill-audit": ["skill", "plugin"],
    "agent-mcp-audit": ["mcp"],
    "agent-ai-app-audit": ["ai_agent"],
    "agent-prompt-injection-audit": ["skill", "mcp", "plugin", "ai_agent"],
}

FALLBACK_AGENT_SCAN_SKILLS = {
    "mcp": ["agent-mcp-audit", "agent-prompt-injection-audit"],
    "skill": ["agent-skill-audit", "agent-prompt-injection-audit"],
    "plugin": ["agent-skill-audit", "agent-prompt-injection-audit"],
    "ai_agent": ["agent-ai-app-audit", "agent-prompt-injection-audit"],
}


def normalize_agent_skill_id(skill_id: str | None) -> str | None:
    """Return canonical hyphenated Agent Scan skill IDs."""
    if not skill_id:
        return skill_id
    return LEGACY_AGENT_SKILL_ALIASES.get(skill_id, skill_id)


def get_json_list(skill, field_name: str) -> list[str]:
    """Safely parse a JSON array metadata field from a skill mapping."""
    raw_value = getattr(skill, field_name, None)
    if raw_value is None or raw_value == "":
        return []
    if isinstance(raw_value, list):
        values = raw_value
    else:
        try:
            values = json.loads(raw_value)
        except (TypeError, json.JSONDecodeError):
            return []
    if not isinstance(values, list):
        return []
    return [str(value) for value in values if value is not None]


def _canonical_skill_name(skill) -> str:
    return normalize_agent_skill_id(getattr(skill, "skill_name", None)) or ""


def effective_purposes(skill) -> list[str]:
    """Return explicit purposes or compatibility purposes for legacy rows."""
    if getattr(skill, "is_bundled", False) and skill.skill_name in BUNDLED_PURPOSES:
        return [BUNDLED_PURPOSES[skill.skill_name]]
    purposes = get_json_list(skill, "purposes")
    if purposes:
        return purposes

    skill_name = _canonical_skill_name(skill)
    if skill_name in LEGACY_AGENT_TARGET_TYPES:
        return ["agent_scan"]

    return LEGACY_CATEGORY_PURPOSES.get(
        getattr(skill, "skill_category", None),
        [],
    )


def effective_agent_target_types(skill) -> list[str]:
    """Return explicit target types or built-in compatibility values."""
    target_types = get_json_list(skill, "agent_target_types")
    if target_types:
        return target_types
    return LEGACY_AGENT_TARGET_TYPES.get(_canonical_skill_name(skill), [])


def _effective_categories(skill) -> list[str]:
    categories = get_json_list(skill, "categories")
    if categories:
        return categories
    category = getattr(skill, "skill_category", None)
    return [category] if category else []


def _query_matches(skill, q: str) -> bool:
    needle = q.lower()
    haystack = [
        getattr(skill, "skill_name", "") or "",
        getattr(skill, "display_name", "") or "",
        effective_description(skill),
        *get_json_list(skill, "tags"),
    ]
    return any(needle in value.lower() for value in haystack)


def skill_matches(
    skill,
    *,
    purpose: str | None = None,
    category: str | None = None,
    target_type: str | None = None,
    q: str | None = None,
    active: bool | None = True,
    include_legacy: bool = True,
) -> bool:
    """Check whether a skill mapping matches registry filter metadata."""
    is_active = bool(getattr(skill, "is_active", True))
    if active is not None and is_active != active:
        return False
    purposes = (
        effective_purposes(skill)
        if include_legacy
        else get_json_list(skill, "purposes")
    )
    if purpose and purpose not in purposes:
        return False
    if category and category not in _effective_categories(skill):
        return False
    if target_type and target_type not in effective_agent_target_types(skill):
        return False
    if q and not _query_matches(skill, q):
        return False
    return True


def _find_skill_by_name(skills: Iterable, skill_id: str):
    normalized_id = normalize_agent_skill_id(skill_id)
    for skill in skills:
        if _canonical_skill_name(skill) == normalized_id:
            return skill
    return None


def _default_sort_key(skill) -> tuple[int, bool]:
    return (
        getattr(skill, "priority", 0) or 0,
        bool(getattr(skill, "is_bundled", False)),
    )


def resolve_agent_scan_skill(
    skills: Iterable,
    target_type: str,
    selected_skill_id: str | None,
) -> str:
    """Resolve and validate the Agent Scan AI audit skill for a target type."""
    skill_list = list(skills)
    normalized_target_type = (target_type or "").strip()

    if selected_skill_id:
        selected = _find_skill_by_name(skill_list, selected_skill_id)
        normalized_selected_id = normalize_agent_skill_id(selected_skill_id)
        if selected is None:
            raise ValueError(
                f"Agent Scan skill not found: {normalized_selected_id}"
            )
        if "agent_scan" not in effective_purposes(selected):
            raise ValueError(
                f"Skill {normalized_selected_id} is not available "
                "for Agent Scan"
            )
        selected_target_types = effective_agent_target_types(selected)
        if normalized_target_type not in selected_target_types:
            raise ValueError(
                f"Skill {normalized_selected_id} does not support Agent Scan "
                f"target type: {normalized_target_type}"
            )
        if not getattr(selected, "is_active", True):
            raise ValueError(
                f"Agent Scan skill is inactive: {normalized_selected_id}"
            )
        return _canonical_skill_name(selected)

    default_key = f"agent_scan:{normalized_target_type}"
    default_candidates = [
        skill
        for skill in skill_list
        if skill_matches(
            skill,
            purpose="agent_scan",
            target_type=normalized_target_type,
        )
        and default_key in get_json_list(skill, "default_for")
    ]
    if default_candidates:
        default_skill = max(default_candidates, key=_default_sort_key)
        return _canonical_skill_name(default_skill)

    for fallback_id in FALLBACK_AGENT_SCAN_SKILLS.get(
        normalized_target_type, ["agent-prompt-injection-audit"]
    ):
        fallback = _find_skill_by_name(skill_list, fallback_id)
        if fallback and skill_matches(
            fallback,
            purpose="agent_scan",
            target_type=normalized_target_type,
        ):
            return _canonical_skill_name(fallback)

    raise ValueError(
        "No active Agent Scan skill supports target type: "
        f"{normalized_target_type}"
    )
