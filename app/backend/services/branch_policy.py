"""Branch scan policy — glob-based include/exclude filtering."""

import json
import logging
from fnmatch import fnmatch
from typing import Optional

logger = logging.getLogger(__name__)


def match_branch_policy(branch: str, policy) -> bool:
    """Check if a branch is allowed by the scan policy.

    Rules:
    1. No policy or empty include → allow all (backward compatible)
    2. Include non-empty → branch must match at least one include pattern
    3. Exclude non-empty → branch matching any exclude pattern is rejected
    4. Priority: exclude > include
    """
    if policy is None:
        return True

    include = _parse_patterns(getattr(policy, "branch_include", None))
    exclude = _parse_patterns(getattr(policy, "branch_exclude", None))

    # Exclude takes priority
    if exclude and any(fnmatch(branch, pat) for pat in exclude):
        return False

    # Empty include = allow all
    if not include:
        return True

    return any(fnmatch(branch, pat) for pat in include)


def default_branch_from_policy(policy) -> str | None:
    """Return the first concrete include branch from a ScanPolicy."""
    include = _parse_patterns(getattr(policy, "branch_include", None))
    for branch in include:
        if _is_concrete_branch(branch):
            return branch.strip()
    return None


def resolve_default_branch_from_policy(db, project_id: int | None) -> str | None:
    """Resolve the scan default branch from ScanPolicy.branch_include."""
    if not project_id:
        return None

    from backend.db.models import ScanPolicy

    policy = db.query(ScanPolicy).filter_by(project_id=project_id).first()
    return default_branch_from_policy(policy) if policy else None


def _parse_patterns(raw: Optional[str]) -> list[str]:
    """Parse JSON array of glob patterns. Returns [] on null/invalid."""
    if not raw:
        return []
    try:
        patterns = json.loads(raw)
        if isinstance(patterns, list):
            return [str(p) for p in patterns if p]
        return []
    except (json.JSONDecodeError, TypeError):
        return []


def _is_concrete_branch(branch: str) -> bool:
    branch = str(branch).strip()
    if not branch:
        return False
    return not any(ch in branch for ch in ("*", "?", "[", "]", "{", "}"))
