"""Sandbox runtime platform policy."""

from __future__ import annotations


SUPPORTED_PLUGIN_PLATFORMS = {
    "claude-code",
    "cline",
    "codex",
    "gemini",
    "openclaw",
    "hermes",
}


class SandboxPlatformError(ValueError):
    """Raised when sandbox runtime platform selection is invalid."""


def normalize_platform(value: str | None) -> str | None:
    """Normalize user-facing sandbox platform names."""
    if value is None:
        return None
    normalized = str(value).strip().lower()
    if not normalized:
        return None
    if normalized == "claude":
        return "claude-code"
    return normalized


def resolve_sandbox_platform(
    target_type: str,
    requested_platform: str | None,
    configured_platform: str | None,
    detected_manifest_platform: str | None,
) -> str:
    """Resolve the sandbox runtime platform for a target."""
    normalized_target_type = (target_type or "").strip().lower()
    requested = normalize_platform(requested_platform)
    configured = normalize_platform(configured_platform)
    detected = normalize_platform(detected_manifest_platform)

    if normalized_target_type in {"skill", "mcp"}:
        selected = requested or configured
        if selected and selected != "claude-code":
            raise SandboxPlatformError(
                "Skill and MCP sandbox runtime platform must be claude-code"
            )
        return "claude-code"

    if normalized_target_type != "plugin":
        raise SandboxPlatformError(
            f"Unsupported sandbox target type: {target_type}"
        )

    selected = requested or configured or detected or "claude-code"
    if selected not in SUPPORTED_PLUGIN_PLATFORMS:
        raise SandboxPlatformError(
            f"Unsupported plugin runtime platform: {selected}"
        )
    return selected
