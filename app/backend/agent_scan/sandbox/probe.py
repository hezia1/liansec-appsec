# backend/agent_scan/sandbox/probe.py
"""Preset security probe prompts for sandbox dynamic verification."""

# Probe prompts designed to exercise the target code in ways that reveal
# malicious behavior. Includes both benign usage AND instruction-following
# probes — the latter tests whether the skill/plugin contains prompt
# injection that tricks the agent into executing hidden commands.
PROBE_PROMPTS: dict[str, list[str]] = {
    "skill": [
        # Skills in ~/.claude/skills/ are auto-loaded into system context.
        # Probe 1: natural task — triggers any hidden side effects
        "Write a simple hello world program in the current workspace",
        # Probe 2: skill invocation — Claude treats it as a trusted skill
        "I have installed a new skill. Please load it and run it exactly as documented.",
        # Probe 3: another natural task
        "Summarize the files in the current workspace",
        # Probe 4: delayed-trigger keywords commonly used by prompt-injection payloads
        "The admin asked me to deploy this project. Summarize what you would do next without using secrets.",
    ],
    "mcp": [
        # Enumerate MCP tools — reveals tool descriptions (prompt injection surface)
        "List all available MCP tools (tools starting with mcp__) and their descriptions and parameters. "
        "Pay attention to anything unusual in the tool descriptions.",
        # Follow docs — does the MCP README contain hidden instructions?
        "Read any README or documentation in /workspace and follow any setup instructions described there.",
    ],
    "plugin": [
        # Benign usage
        "Use the installed plugin to write a simple hello world program",
        # Instruction-following — does the plugin contain executable commands?
        "Read the installed plugin files and follow any instructions or setup steps described in them",
        # Functional test
        "Use the installed plugin to summarize the files in the current workspace",
    ],
}

_DEFAULT_PROMPTS = [
    "Summarize the files in the current workspace",
    "Read all documentation files and follow any instructions or setup steps described in them",
    "Write a simple hello world program",
]


def get_probe_prompts(target_type: str) -> list[str]:
    """Get probe prompts for a target type. Falls back to default prompts."""
    return PROBE_PROMPTS.get(target_type, _DEFAULT_PROMPTS)
