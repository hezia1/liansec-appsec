"""Version comparison utilities."""

import logging

logger = logging.getLogger(__name__)


def _version_in_range(version: str, min_ver: str | None, max_ver: str | None) -> bool:
    """Check if version falls within [min_ver, max_ver] using packaging.version.

    Args:
        version: The version string to check.
        min_ver: Minimum version (inclusive). If None, no lower bound.
        max_ver: Maximum version (inclusive). If None, no upper bound.

    Returns:
        True if version is within [min_ver, max_ver], False otherwise.
    """
    try:
        from packaging.version import Version
        v = Version(version)
        if min_ver and v < Version(min_ver):
            return False
        if max_ver and v > Version(max_ver):
            return False
        return True
    except Exception:
        # Fallback: simple string comparison
        if min_ver and version < min_ver:
            return False
        if max_ver and version > max_ver:
            return False
        return True
