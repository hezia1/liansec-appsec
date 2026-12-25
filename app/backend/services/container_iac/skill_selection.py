import json
from dataclasses import dataclass
from typing import Iterable

from backend.db.models import SkillMapping


DEFAULT_SKILLS_BY_DOMAIN = {
    "dockerfile": "container-iac-review-docker",
    "compose": "container-iac-review-docker",
    "kubernetes": "container-iac-review-kubernetes",
    "helm": "container-iac-review-kubernetes",
    "kustomize": "container-iac-review-kubernetes",
    "terraform": "container-iac-review-terraform",
    "cloudformation": "container-iac-review-terraform",
    "cicd": "container-iac-review-cicd",
}

AGGREGATE_SKILL = "container-iac-tool-result-review"
VALID_MODES = {"auto_append", "auto_only", "manual_only", "disabled"}
CONTAINER_IAC_REVIEW_PURPOSE = "container_iac_review"
CONTAINER_IAC_TOOL_RESULT_PURPOSE = "container_iac_tool_result_review"
CONTAINER_IAC_OVERRIDE_PURPOSES = {
    CONTAINER_IAC_REVIEW_PURPOSE,
    CONTAINER_IAC_TOOL_RESULT_PURPOSE,
}


@dataclass
class ContainerIacSkillSelection:
    selected_skills: list[dict]
    partial_reasons: list[str]


def select_container_iac_skills(
    db,
    detected_domains,
    mode=None,
    overrides=None,
    disabled_default_skills=None,
):
    partial_reasons = []
    normalized_mode = mode.strip() if isinstance(mode, str) else mode
    if not normalized_mode:
        normalized_mode = "auto_append"
    if normalized_mode not in VALID_MODES:
        partial_reasons.append(f"container_iac_skill_mode_invalid:{mode}")
        normalized_mode = "auto_append"

    if normalized_mode == "disabled":
        return ContainerIacSkillSelection(
            selected_skills=[],
            partial_reasons=["container_iac_skill_mode_disabled"],
        )

    skills = (
        db.query(SkillMapping)
        .filter(SkillMapping.is_active.is_(True))
        .all()
    )
    skills_by_name = {skill.skill_name: skill for skill in skills}
    selected_skills = []
    selected_names = set()

    if normalized_mode in {"auto_append", "auto_only"}:
        default_names = _default_skill_names(detected_domains)
        disabled_defaults = set(_unique_names(disabled_default_skills or []))

        for skill_name in default_names:
            if skill_name in disabled_defaults:
                partial_reasons.append(f"default_skill_disabled:{skill_name}")
                continue
            skill = skills_by_name.get(skill_name)
            if not skill or not skill.is_bundled:
                partial_reasons.append(f"default_skill_missing:{skill_name}")
                continue
            if not _has_expected_default_purpose(skill):
                partial_reasons.append(
                    f"default_skill_wrong_purpose:{skill_name}"
                )
                continue
            _append_skill(selected_skills, selected_names, skill, "default")

    if normalized_mode in {"auto_append", "manual_only"}:
        for skill_name in _unique_names(overrides or []):
            skill = skills_by_name.get(skill_name)
            if not skill:
                partial_reasons.append(f"override_skill_missing:{skill_name}")
                continue
            if not _has_container_iac_override_purpose(skill):
                partial_reasons.append(
                    f"override_skill_wrong_purpose:{skill_name}"
                )
                continue
            _append_skill(selected_skills, selected_names, skill, "override")

    return ContainerIacSkillSelection(
        selected_skills=selected_skills,
        partial_reasons=partial_reasons,
    )


def validate_container_iac_override_access(db, user, overrides) -> list[str]:
    """Return normalized overrides only when every skill is visible to actor."""
    from backend.services.skill_permissions import apply_skill_visibility

    names = _unique_names(overrides or [])
    if not names:
        return []
    query = db.query(SkillMapping).filter(
        SkillMapping.is_active.is_(True),
        SkillMapping.skill_name.in_(names),
    )
    visible = apply_skill_visibility(query, db, user).all()
    visible_by_name = {skill.skill_name: skill for skill in visible}
    if any(
        name not in visible_by_name
        or not _has_container_iac_override_purpose(visible_by_name[name])
        for name in names
    ):
        raise ValueError("One or more Container/IaC override skills are unavailable")
    return names


def _default_skill_names(detected_domains: Iterable[str] | None) -> list[str]:
    names = []
    for domain in sorted(_normalize_values(detected_domains or [])):
        skill_name = DEFAULT_SKILLS_BY_DOMAIN.get(domain)
        if skill_name:
            names.append(skill_name)
    names.append(AGGREGATE_SKILL)
    return _unique_names(names)


def _append_skill(selected_skills, selected_names, skill, source) -> bool:
    if skill.skill_name in selected_names:
        return False
    selected_names.add(skill.skill_name)
    domains = _json_array(skill.container_iac_domains)
    selected_skills.append(
        {
            "skill_name": skill.skill_name,
            "display_name": skill.display_name or skill.skill_name,
            "source": source,
            "domains": domains,
            "reason": _selection_reason(skill, source),
        }
    )
    return True


def _selection_reason(skill, source) -> str:
    if skill.skill_name == AGGREGATE_SKILL:
        return "aggregate Container/IaC tool-result review"
    if source == "default":
        return f"default_domain_match:{skill.skill_name}"
    return f"override:{skill.skill_name}"


def _has_expected_default_purpose(skill) -> bool:
    purposes = set(_json_array(skill.purposes))
    if skill.skill_name == AGGREGATE_SKILL:
        return CONTAINER_IAC_TOOL_RESULT_PURPOSE in purposes
    return CONTAINER_IAC_REVIEW_PURPOSE in purposes


def _has_container_iac_override_purpose(skill) -> bool:
    return bool(
        set(_json_array(skill.purposes)) & CONTAINER_IAC_OVERRIDE_PURPOSES
    )


def _unique_names(values: Iterable[str]) -> list[str]:
    names = []
    seen = set()
    for value in values:
        if not isinstance(value, str):
            continue
        name = value.strip()
        if not name or name in seen:
            continue
        names.append(name)
        seen.add(name)
    return names


def _json_array(raw_value) -> list:
    if not raw_value:
        return []
    if isinstance(raw_value, list):
        return raw_value
    try:
        parsed = json.loads(raw_value)
    except (TypeError, ValueError):
        return []
    return parsed if isinstance(parsed, list) else []


def _normalize_values(values: Iterable[str]) -> list[str]:
    normalized = []
    for value in values:
        if not isinstance(value, str):
            continue
        stripped = value.strip().lower()
        if stripped:
            normalized.append(stripped)
    return normalized
