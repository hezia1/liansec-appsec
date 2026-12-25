"""Tool plugin registry for security scanning tools."""

from backend.tools.base import ToolPlugin, ToolRegistry, tool_registry


def register_default_plugins():
    """Register all built-in tool plugins."""
    from backend.tools.semgrep_plugin import SemgrepPlugin
    from backend.tools.gitleaks_plugin import GitleaksPlugin
    from backend.tools.syft_plugin import SyftPlugin
    from backend.tools.grype_plugin import GrypePlugin
    from backend.tools.trivy_plugin import TrivyPlugin
    from backend.tools.kubesec_plugin import KubesecPlugin
    from backend.tools.checkov_plugin import CheckovPlugin
    from backend.tools.tflint_plugin import TFLintPlugin

    for plugin_cls in [
        SemgrepPlugin,
        GitleaksPlugin,
        SyftPlugin,
        GrypePlugin,
        TrivyPlugin,
        KubesecPlugin,
        CheckovPlugin,
        TFLintPlugin,
    ]:
        plugin = plugin_cls()
        if plugin.name not in tool_registry.list_all():
            tool_registry.register(plugin)


__all__ = [
    "ToolPlugin",
    "ToolRegistry",
    "tool_registry",
    "register_default_plugins",
]
