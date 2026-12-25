"""Canonical Agent Scan target/source type constants."""

from __future__ import annotations

AGENT_SCAN_TARGET_TYPES = ("skill", "mcp", "plugin", "ai_agent")
AGENT_SCAN_SOURCE_TYPES = (
    "url",
    "archive",
    "source_code",
    "mcp_address",
    "mcp_config",
)
AI_AGENT_SOURCE_TYPES = ("url", "archive", "source_code")

TARGET_TYPE_LABELS = {
    "skill": "Skill",
    "mcp": "MCP Server",
    "plugin": "Plugin",
    "ai_agent": "AI Agent Static",
}


def validate_target_type(value: str) -> str:
    normalized = (value or "").strip()
    if normalized not in AGENT_SCAN_TARGET_TYPES:
        raise ValueError(
            "target_type must be one of: "
            + ", ".join(AGENT_SCAN_TARGET_TYPES)
        )
    return normalized


def validate_source_type(value: str) -> str:
    normalized = (value or "").strip()
    if normalized not in AGENT_SCAN_SOURCE_TYPES:
        raise ValueError("Invalid source_type")
    return normalized


def validate_target_source_pair(target_type: str, source_type: str) -> None:
    if target_type == "ai_agent" and source_type not in AI_AGENT_SOURCE_TYPES:
        raise ValueError(
            "ai_agent targets support source types: "
            + ", ".join(AI_AGENT_SOURCE_TYPES)
        )
