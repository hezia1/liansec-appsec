"""MCP Server Authentication.

3-layer authentication:
1. Token validation (LIANSEC_MCP_TOKEN)
2. User identity (LIANSEC_MCP_USER_ID)
3. Role-based access control (LIANSEC_MCP_USER_ROLE)
"""

import hmac
import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

# -----------------------------------------------------------------------------
# Environment Variables (read dynamically, not cached at import)
# -----------------------------------------------------------------------------
def _get_mcp_token() -> str:
    """Get MCP token from environment."""
    return os.getenv("LIANSEC_MCP_TOKEN", "")


def _get_mcp_user_id() -> str | None:
    """Get MCP user ID from environment."""
    return os.getenv("LIANSEC_MCP_USER_ID")


def _get_mcp_user_role() -> str:
    """Get MCP user role from environment."""
    return os.getenv("LIANSEC_MCP_USER_ROLE", "viewer")


# -----------------------------------------------------------------------------
# Token Validation
# -----------------------------------------------------------------------------
def validate_mcp_token(token: str) -> bool:
    """Validate MCP authentication token.

    Args:
        token: The token provided by the client.

    Returns:
        True if token matches LIANSEC_MCP_TOKEN env var, False otherwise.
    """
    mcp_token = _get_mcp_token()
    if not mcp_token:
        # No token required if env var is empty (dev mode)
        return True
    return hmac.compare_digest(token, mcp_token)


# -----------------------------------------------------------------------------
# User Identity
# -----------------------------------------------------------------------------
def get_mcp_user_id() -> int | None:
    """Get the current MCP user ID from environment.

    Returns:
        User ID as int, or None if not set.
    """
    user_id_str = _get_mcp_user_id()
    if not user_id_str:
        return None
    try:
        return int(user_id_str)
    except ValueError:
        return None


def get_mcp_user_role() -> str:
    """Get the current MCP user role from environment.

    Returns:
        User role string (default: "viewer").
    """
    return _get_mcp_user_role()


# -----------------------------------------------------------------------------
# Role-Based Access Control
# -----------------------------------------------------------------------------
_ROLE_HIERARCHY = {
    "super_admin": 4,
    "admin": 3,
    "user": 2,
    "viewer": 1,
}


class MCPPermissionError(Exception):
    """Raised when user lacks sufficient permissions for an MCP tool."""

    def __init__(self, required_role: str, actual_role: str):
        self.required_role = required_role
        self.actual_role = actual_role
        super().__init__(
            f"Insufficient permissions: requires '{required_role}' or higher, "
            f"got '{actual_role}'"
        )


def check_permission(min_role: str, user_role: str | None = None) -> None:
    """Check if user has sufficient permissions.

    Args:
        min_role: Minimum required role for the operation.
        user_role: User's role (defaults to LIANSEC_MCP_USER_ROLE).

    Raises:
        MCPPermissionError: If user lacks sufficient permissions.
    """
    if user_role is None:
        user_role = get_mcp_user_role()

    min_level = _ROLE_HIERARCHY.get(min_role, 0)
    user_level = _ROLE_HIERARCHY.get(user_role, 0)

    if user_level < min_level:
        raise MCPPermissionError(min_role, user_role)


# -----------------------------------------------------------------------------
# Project Access
# -----------------------------------------------------------------------------
def get_user_project_ids(db: "Session", user_id: int) -> list[int]:
    """Get project IDs accessible to a user.

    Admin/super_admin users get access to all active projects.

    Args:
        db: Database session.
        user_id: The user's ID.

    Returns:
        List of project IDs the user can access.
    """
    from backend.db.models import User, Project, ProjectMember

    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        return []

    # Admins get all projects
    if user.role in ("admin", "super_admin"):
        return [p.id for p in db.query(Project.id).filter_by(is_active=True).all()]

    # Regular users get projects they're members of
    memberships = db.query(ProjectMember.project_id).filter_by(user_id=user_id).all()
    return [m.project_id for m in memberships]


# -----------------------------------------------------------------------------
# Convenience Functions
# -----------------------------------------------------------------------------
def require_admin(user_role: str | None = None) -> None:
    """Require admin or super_admin role."""
    check_permission("admin", user_role)


def ensure_token_configured() -> bool:
    """Check if LIANSEC_MCP_TOKEN is configured (non-empty).

    In stdio mode, auth is enforced via env vars injected by the spawning
    process (chat.py in Phase 5). If LIANSEC_MCP_TOKEN is configured, the
    server was spawned by an authenticated process. If empty, dev mode.

    Returns True if token is configured, False if in dev mode.
    """
    return bool(_get_mcp_token())


def require_user(user_role: str | None = None) -> None:
    """Require user, admin, or super_admin role."""
    check_permission("user", user_role)
