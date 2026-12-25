"""Shared helpers for reading and updating skill content."""

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy.orm import Session

from backend.core.config import config
from backend.db.models import SkillMapping, User
from backend.services.skill_permissions import (
    check_skill_manage_access,
    check_skill_read_access,
)

SKILLS_BASE_DIR = config.SKILLS_DIR


@dataclass
class SkillContentSnapshot:
    skill: SkillMapping
    content: str
    content_hash: str
    skill_file: str
    proposal_only: bool = False


def compute_content_hash(content: str) -> str:
    return "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()


def _reject_unsafe_path(path: Path, root: Path, skill_name: str) -> None:
    try:
        path.relative_to(root)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Unsafe skill name: {skill_name}",
        )


def _skill_file_for(skill: SkillMapping) -> str:
    skills_root = Path(SKILLS_BASE_DIR).resolve(strict=False)
    skill_dir = skills_root / skill.skill_name
    real_skill_dir = skill_dir.resolve(strict=False)
    _reject_unsafe_path(real_skill_dir, skills_root, skill.skill_name)

    skill_file = skill_dir / "SKILL.md"
    real_parent = skill_file.parent.resolve(strict=False)
    _reject_unsafe_path(real_parent, skills_root, skill.skill_name)

    real_skill_file = skill_file.resolve(strict=False)
    _reject_unsafe_path(real_skill_file, skills_root, skill.skill_name)
    return str(real_skill_file)


def _skill_file_for_name(skill_name: str) -> str:
    skill_name = (skill_name or "").strip()
    if not skill_name:
        raise HTTPException(status_code=400, detail="Skill name is required")
    skills_root = Path(SKILLS_BASE_DIR).resolve(strict=False)
    skill_dir = skills_root / skill_name
    real_skill_dir = skill_dir.resolve(strict=False)
    _reject_unsafe_path(real_skill_dir, skills_root, skill_name)

    skill_file = skill_dir / "SKILL.md"
    real_parent = skill_file.parent.resolve(strict=False)
    _reject_unsafe_path(real_parent, skills_root, skill_name)

    real_skill_file = skill_file.resolve(strict=False)
    _reject_unsafe_path(real_skill_file, skills_root, skill_name)
    return str(real_skill_file)


def skill_dir_for(skill: SkillMapping) -> str:
    """Return the validated directory for a mapped skill."""
    return os.path.dirname(_skill_file_for(skill))


def skill_dir_for_name(skill_name: str) -> str | None:
    """Return a validated skill directory by name when SKILL.md exists."""
    if not (skill_name or "").strip():
        return None
    skill_file = _skill_file_for_name(skill_name)
    if not os.path.isfile(skill_file):
        return None
    return os.path.dirname(skill_file)


def scan_skill_text(name: str | None) -> str:
    """Read one bounded instruction file from the configured registry."""
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        return ""
    try:
        path = _skill_file_for_name(name)
        with open(path, "rb") as stream:
            data = stream.read(65537)
        if len(data) <= 65536:
            return data.decode("utf-8-sig").strip()
    except (HTTPException, OSError, UnicodeError):
        pass
    return ""


def _load_skill(db: Session, skill_id: int) -> SkillMapping:
    skill = db.query(SkillMapping).filter_by(id=skill_id).first()
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")
    return skill


def _read_skill_file(skill_file: str) -> str:
    if not os.path.isfile(skill_file):
        raise HTTPException(
            status_code=404,
            detail="SKILL.md not found on disk",
        )
    with open(skill_file, "r", encoding="utf-8") as f:
        return f.read()


def read_editable_skill_content(
    db: Session,
    user: User,
    skill_id: int,
) -> SkillContentSnapshot:
    skill = _load_skill(db, skill_id)
    check_skill_read_access(db, user, skill)
    if getattr(skill, "is_bundled", False):
        raise HTTPException(
            status_code=403,
            detail="Built-in skill content is not accessible",
        )

    skill_file = _skill_file_for(skill)
    content = _read_skill_file(skill_file)
    return SkillContentSnapshot(
        skill=skill,
        content=content,
        content_hash=compute_content_hash(content),
        skill_file=skill_file,
    )


def read_skill_content_for_proposal(
    db: Session,
    user: User,
    skill_id: int,
) -> SkillContentSnapshot:
    skill = _load_skill(db, skill_id)
    check_skill_read_access(db, user, skill)
    if not getattr(skill, "is_bundled", False):
        return read_editable_skill_content(db, user, skill_id)

    content = (
        "Bundled Skill content is protected. "
        "Create a proposal against this skill without direct source access."
    )
    return SkillContentSnapshot(
        skill=skill,
        content=content,
        content_hash=compute_content_hash(content),
        skill_file=_skill_file_for(skill),
        proposal_only=True,
    )


def update_editable_skill_content(
    db: Session,
    user: User,
    skill_id: int,
    content: str,
    expected_hash: str | None = None,
) -> SkillContentSnapshot:
    skill = _load_skill(db, skill_id)
    if getattr(skill, "is_bundled", False):
        raise HTTPException(
            status_code=403,
            detail=(
                "Built-in skills cannot be edited. "
                "Create a project-specific skill instead."
            ),
        )

    check_skill_manage_access(db, user, skill)

    skill_file = _skill_file_for(skill)
    skill_dir = os.path.dirname(skill_file)
    if not os.path.isdir(skill_dir):
        raise HTTPException(
            status_code=404,
            detail="Skill directory not found on disk",
        )

    if os.path.isfile(skill_file):
        current_content = _read_skill_file(skill_file)
        current_hash = compute_content_hash(current_content)
        if expected_hash is not None and expected_hash != current_hash:
            raise HTTPException(
                status_code=409,
                detail="Skill content has changed since it was loaded",
            )
    elif expected_hash is not None:
        raise HTTPException(
            status_code=409,
            detail="Skill content has changed since it was loaded",
        )

    with open(skill_file, "w", encoding="utf-8") as f:
        f.write(content)

    return SkillContentSnapshot(
        skill=skill,
        content=content,
        content_hash=compute_content_hash(content),
        skill_file=skill_file,
    )
