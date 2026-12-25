"""MCP config generator for Claude CLI integration.

Creates secure, temporary MCP configuration files with proper permissions.
"""

import json
import logging
import os
import secrets
import tempfile
import time
from pathlib import Path

logger = logging.getLogger(__name__)

# Config directory relative to project root
_MCP_CONFIG_DIR = "data/mcp-configs"

# File age threshold for cleanup (5 minutes)
_STALE_FILE_AGE_SECONDS = 5 * 60


def _get_project_root() -> Path:
    """Get the project root directory."""
    current = Path(__file__).resolve()
    # Go up from backend/core/mcp_config.py to project root
    return current.parent.parent.parent


def _get_mcp_config_dir() -> str:
    """Get the MCP config directory path (absolute)."""
    root = _get_project_root()
    config_dir = root / _MCP_CONFIG_DIR
    return str(config_dir)


def _generate_mcp_token() -> str:
    """Generate a secure MCP token.

    Uses secrets.token_urlsafe() for cryptographically secure random token.
    Combines with a base secret from JWT_SECRET for defense-in-depth.

    Returns:
        A random token string.
    """
    from backend.core.config import config

    # Generate a random token
    random_token = secrets.token_urlsafe(32)

    # If JWT_SECRET is set (production), combine with it
    jwt_secret = getattr(config, "JWT_SECRET", "")
    if jwt_secret and jwt_secret != "change-me-in-production":
        import hashlib
        combined = f"{jwt_secret}:{random_token}"
        return hashlib.sha256(combined.encode()).hexdigest()

    return random_token


def _ensure_config_dir() -> str:
    """Ensure config directory exists with correct permissions.

    Returns:
        The absolute path to the config directory.
    """
    config_dir = _get_mcp_config_dir()
    os.makedirs(config_dir, exist_ok=True)
    os.chmod(config_dir, 0o700)
    return config_dir


def _cleanup_stale_configs() -> None:
    """Delete stale config files (>5 minutes old) on startup.

    This should be called when the module is imported to clean up
    any orphaned config files from previous runs.
    """
    config_dir = _get_mcp_config_dir()

    if not os.path.exists(config_dir):
        return

    try:
        now = time.time()
        for filename in os.listdir(config_dir):
            filepath = os.path.join(config_dir, filename)
            if os.path.isfile(filepath):
                file_mtime = os.path.getmtime(filepath)
                age = now - file_mtime
                if age > _STALE_FILE_AGE_SECONDS:
                    try:
                        os.unlink(filepath)
                        logger.debug("Cleaned up stale MCP config: %s", filename)
                    except OSError as e:
                        logger.warning("Failed to delete stale config %s: %s", filename, e)
    except OSError as e:
        logger.warning("Failed to cleanup stale configs: %s", e)


def generate_mcp_config(user_id: int, user_role: str) -> str:
    """Generate a temporary MCP configuration file.

    The file is created with 0o600 permissions (owner read/write only).
    The config directory is created with 0o700 permissions.

    Args:
        user_id: The user ID for LIANSEC_MCP_USER_ID.
        user_role: The user role for LIANSEC_MCP_USER_ROLE.

    Returns:
        The absolute path to the generated config file.

    Raises:
        OSError: If file creation or permission setting fails.
    """
    _ensure_config_dir()

    # Generate config content
    mcp_token = _generate_mcp_token()

    config = {
        "mcpServers": {
            "liansec": {
                "command": "python",
                "args": ["-m", "backend.mcp.server"],
                "env": {
                    "LIANSEC_MCP_USER_ID": str(user_id),
                    "LIANSEC_MCP_USER_ROLE": user_role,
                    "LIANSEC_MCP_TOKEN": mcp_token,
                },
            },
        },
    }

    config_json = json.dumps(config, separators=(",", ":"))

    # Create temp file with secure permissions
    # Using mkstemp to get a unique filename, then setting permissions
    fd, path = tempfile.mkstemp(
        suffix=".json",
        prefix="mcp-config-",
        dir=_get_mcp_config_dir(),
    )

    try:
        # Set file permissions before writing (0o600 = rw-------)
        os.chmod(fd, 0o600)

        # Write config
        with os.fdopen(fd, "w") as f:
            f.write(config_json)

        logger.debug("Generated MCP config for user %d: %s", user_id, path)
        return path

    except Exception:
        # Clean up on error
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


# Cleanup stale configs on module import
_cleanup_stale_configs()
