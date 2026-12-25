"""Base classes for tool plugins."""

import logging
import shutil
from abc import ABC, abstractmethod
from typing import Optional

logger = logging.getLogger(__name__)


class ToolPlugin(ABC):
    """Abstract base for security scanning tool plugins."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Tool name, e.g. 'semgrep', 'gitleaks'."""
        ...

    @property
    @abstractmethod
    def tool_type(self) -> str:
        """Tool category: 'sast', 'secret', 'sca'."""
        ...

    @abstractmethod
    def is_available(self) -> bool:
        """Check if the tool binary is installed and accessible."""
        ...

    @abstractmethod
    async def scan(self, workspace_dir: str, config: dict | None = None) -> list[dict]:
        """Run a scan and return standardized findings.

        Each finding dict should have: source, title, severity, file_path,
        line_number, description, recommendation, cwe_id, cve_id, package_name, raw_json
        """
        ...

    @abstractmethod
    def parse_output(self, raw_output: str) -> list[dict]:
        """Parse raw tool output into standardized findings."""
        ...

    def get_version(self) -> Optional[str]:
        """Return tool version string, or None if unavailable."""
        return None


class ToolRegistry:
    """Singleton registry for tool plugins."""

    def __init__(self):
        self._plugins: dict[str, ToolPlugin] = {}

    def register(self, plugin: ToolPlugin):
        """Register a tool plugin."""
        self._plugins[plugin.name] = plugin
        logger.info(f"Registered tool plugin: {plugin.name} (type={plugin.tool_type}, available={plugin.is_available()})")

    def get(self, name: str) -> ToolPlugin | None:
        """Get a plugin by name."""
        return self._plugins.get(name)

    def list_available(self) -> list[str]:
        """Return names of all available (installed) tools."""
        return [name for name, p in self._plugins.items() if p.is_available()]

    def list_all(self) -> list[str]:
        """Return names of all registered tools."""
        return list(self._plugins.keys())

    def get_by_type(self, tool_type: str) -> list[ToolPlugin]:
        """Get all plugins of a given type."""
        return [p for p in self._plugins.values() if p.tool_type == tool_type]

    def get_info(self) -> list[dict]:
        """Return info about all registered plugins."""
        return [
            {
                "name": p.name,
                "tool_type": p.tool_type,
                "available": p.is_available(),
                "version": p.get_version(),
            }
            for p in self._plugins.values()
        ]


# Global singleton
tool_registry = ToolRegistry()
