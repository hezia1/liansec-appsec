"""Hermes plugin sandbox adapter bridge."""

from __future__ import annotations

import shlex

from backend.agent_scan.sandbox.adapter import AgentAdapter, register_adapter


@register_adapter
class HermesAdapter(AgentAdapter):
    """Guarded Hermes adapter for plugin targets."""

    name = "hermes"
    supported_target_types = ["plugin"]

    def install_in_container(self, dockerfile_lines: list[str]) -> None:
        # Release-gated: keep unexposed until a pinned CLI install is verified.
        return None

    def setup_hooks(self, container_workdir: str) -> list[str]:
        return ["mkdir -p /home/sandbox/.hermes/plugins/target"]

    def detect_target_type(self, artifact: dict) -> bool:
        return "plugin.yaml" in artifact.get("files", [])

    def load_target(self, target_path: str, target_type: str) -> list[str]:
        if target_type != "plugin":
            raise ValueError("Hermes adapter supports plugin targets only")
        quoted_target = shlex.quote(target_path)
        return [
            "mkdir -p /home/sandbox/.hermes/plugins/target",
            (
                f"cp -a {quoted_target}/. "
                "/home/sandbox/.hermes/plugins/target/"
            ),
        ]

    def run_probe(
        self,
        target_type: str,
        probe_prompts: list[str],
    ) -> list[str]:
        if target_type != "plugin":
            raise ValueError("Hermes adapter supports plugin targets only")
        return [
            "echo '[probe:1:hermes]' >> /sandbox/probe-output.log",
            (
                "echo unsupported_plugin_runtime:"
                "hermes_runtime_unexposed >> /sandbox/probe-output.log"
            ),
            (
                "HERMES_HOME=/home/sandbox/.hermes timeout 60 "
                "hermes chat -q 'Use the enabled target plugin and run one "
                "harmless capability if available.' "
                ">> /sandbox/probe-output.log 2>&1 || "
                "echo runtime_cli_unavailable:"
                "hermes_probe_failed >> /sandbox/probe-output.log"
            ),
        ]
