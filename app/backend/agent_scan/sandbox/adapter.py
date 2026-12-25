"""AgentAdapter ABC and auto-detection logic."""

import logging
from abc import ABC, abstractmethod

logger = logging.getLogger(__name__)

# Registry populated by adapter modules
_ADAPTERS: dict[str, type["AgentAdapter"]] = {}


class AgentAdapter(ABC):
    """Abstract base for agent platform adapters."""

    name: str
    supported_target_types: list[str]

    @abstractmethod
    def install_in_container(self, dockerfile_lines: list[str]) -> None:
        """Append install commands to Dockerfile lines."""

    @abstractmethod
    def setup_hooks(self, container_workdir: str) -> list[str]:
        """Deploy agent guard hook scripts, return config commands."""

    @abstractmethod
    def detect_target_type(self, artifact: dict) -> bool:
        """Check if this adapter matches target artifact features."""

    @abstractmethod
    def load_target(self, target_path: str, target_type: str) -> list[str]:
        """Generate shell commands to load target into the agent."""

    def prepare_host_target(
        self,
        workspace_dir: str,
        target_type: str,
    ) -> None:
        """Receive host-side target metadata before container paths are used.

        Adapters can use this to inspect the original host workspace before
        load_target receives container paths such as /workspace.
        """
        return None

    @abstractmethod
    def run_probe(
        self,
        target_type: str,
        probe_prompts: list[str],
    ) -> list[str]:
        """Generate probe commands (agent CLI + preset prompts)."""


def register_adapter(adapter_cls: type[AgentAdapter]) -> type[AgentAdapter]:
    """Decorator to register an adapter class."""
    instance = adapter_cls()
    _ADAPTERS[instance.name] = adapter_cls
    return adapter_cls


def get_adapter(agent_name: str) -> AgentAdapter:
    """Get adapter instance by name. Raises ValueError if unknown."""
    _ensure_adapters_loaded()
    cls = _ADAPTERS.get(agent_name)
    if cls is None:
        raise ValueError(
            f"Unknown agent: {agent_name}. Available: {list(_ADAPTERS.keys())}"
        )
    return cls()


def detect_agent_for_target(user_specified: str | None, artifact: dict) -> str:
    """Detect which agent platform to use for a target.

    Priority:
    1. User-specified -> use directly
    2. File-feature rules (SKILL.md -> claude-code, .clinerules -> cline)
    3. Default -> claude-code
    """
    _ensure_adapters_loaded()

    # 1. User explicitly specified
    if user_specified:
        if user_specified not in _ADAPTERS:
            raise ValueError(
                f"Unknown agent: {user_specified}. Available: "
                f"{list(_ADAPTERS.keys())}"
            )
        return user_specified

    # 2. File-feature detection: try each adapter
    # Cline first (more specific -- .clinerules is unique to Cline)
    for name in ("cline", "claude-code"):
        cls = _ADAPTERS.get(name)
        if cls and cls().detect_target_type(artifact):
            logger.info("Auto-detected agent: %s", name)
            return name

    # 3. Default
    logger.info("No agent features detected, defaulting to claude-code")
    return "claude-code"


_adapters_loaded = False


def _ensure_adapters_loaded():
    global _adapters_loaded
    if not _adapters_loaded:
        # Import adapter modules to trigger @register_adapter
        from backend.agent_scan.sandbox.adapters import (  # noqa: F401
            claude_code,
            cline,
            codex,
            gemini,
            hermes,
            openclaw,
        )

        _adapters_loaded = True
