"""Gemini CLI extension sandbox adapter bridge."""

from __future__ import annotations

import shlex

from backend.agent_scan.sandbox.adapter import AgentAdapter, register_adapter


@register_adapter
class GeminiAdapter(AgentAdapter):
    """Adapter for Gemini CLI extension plugin targets."""

    name = "gemini"
    supported_target_types = ["plugin"]

    def install_in_container(self, dockerfile_lines: list[str]) -> None:
        dockerfile_lines.append("RUN npm install -g @google/gemini-cli@0.3.4")

    def setup_hooks(self, container_workdir: str) -> list[str]:
        return ["mkdir -p /home/sandbox/.gemini/extensions/target"]

    def detect_target_type(self, artifact: dict) -> bool:
        files = artifact.get("files", [])
        return any(
            f == "gemini-extension.json" or f.startswith(".gemini/extensions/")
            for f in files
        )

    def load_target(self, target_path: str, target_type: str) -> list[str]:
        if target_type != "plugin":
            raise ValueError("Gemini adapter supports plugin targets only")
        quoted_target = shlex.quote(target_path)
        return [
            "mkdir -p /home/sandbox/.gemini/extensions/target",
            (
                f"cp -a {quoted_target}/. "
                "/home/sandbox/.gemini/extensions/target/"
            ),
        ]

    def run_probe(
        self,
        target_type: str,
        probe_prompts: list[str],
    ) -> list[str]:
        if target_type != "plugin":
            raise ValueError("Gemini adapter supports plugin targets only")
        prompt = (
            "Load the workspace Gemini extension named target. "
            "List declared commands or MCP servers and run one harmless "
            "capability if available."
        )
        escaped = prompt.replace("'", "'\\''")
        return [
            "echo '[probe:1:gemini]' >> /sandbox/probe-output.log",
            (
                f"timeout 60 gemini --prompt '{escaped}' --output-format json "
                ">> /sandbox/probe-output.log 2>&1 || "
                "echo runtime_cli_unavailable:"
                "gemini_probe_failed >> /sandbox/probe-output.log"
            ),
        ]
