"""Agent scan sandbox dynamic verification package.

Public API:
- SandboxContainer: Docker container lifecycle
- SandboxAnalyzer: Behavior analysis + cross-validation
- get_adapter / detect_agent_for_target: Agent platform selection
- get_probe_prompts: Preset security test prompts
"""

from backend.agent_scan.sandbox.container import SandboxContainer
from backend.agent_scan.sandbox.analyzer import SandboxAnalyzer
from backend.agent_scan.sandbox.adapter import get_adapter, detect_agent_for_target
from backend.agent_scan.sandbox.probe import get_probe_prompts

__all__ = [
    "SandboxContainer",
    "SandboxAnalyzer",
    "get_adapter",
    "detect_agent_for_target",
    "get_probe_prompts",
]
