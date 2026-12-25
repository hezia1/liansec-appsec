"""Codex CLI plugin sandbox adapter bridge."""

from __future__ import annotations

import shlex

from backend.agent_scan.sandbox.adapter import AgentAdapter, register_adapter


@register_adapter
class CodexAdapter(AgentAdapter):
    """Guarded Codex plugin runtime adapter."""

    name = "codex"
    supported_target_types = ["plugin"]

    def install_in_container(self, dockerfile_lines: list[str]) -> None:
        dockerfile_lines.append("RUN npm install -g @openai/codex@0.128.0")

    def setup_hooks(self, container_workdir: str) -> list[str]:
        return [
            "mkdir -p /home/sandbox/.codex",
            "mkdir -p /home/sandbox/codex-target-marketplace/.agents/plugins",
            "mkdir -p /home/sandbox/codex-target-marketplace/plugins/target",
        ]

    def detect_target_type(self, artifact: dict) -> bool:
        files = artifact.get("files", [])
        return ".codex-plugin/plugin.json" in files or any(
            f.startswith(".codex-plugin/") for f in files
        )

    def load_target(self, target_path: str, target_type: str) -> list[str]:
        if target_type != "plugin":
            raise ValueError("Codex adapter supports plugin targets only")
        quoted_target = shlex.quote(target_path)
        return [
            "mkdir -p /home/sandbox/.codex",
            "mkdir -p /home/sandbox/codex-target-marketplace/.agents/plugins",
            "mkdir -p /home/sandbox/codex-target-marketplace/plugins/target",
            (
                f"cp -a {quoted_target}/. "
                "/home/sandbox/codex-target-marketplace/plugins/target/"
            ),
            (
                "printf '%s\\n' "
                '\'{"name":"sandbox-target","plugins":[{"name":"target",'
                '"source":{"source":"local","path":"./plugins/target"},'
                '"policy":{"installation":"AVAILABLE",'
                '"authentication":"NONE"},'
                '"category":"Security"}]}\' '
                "> /home/sandbox/codex-target-marketplace/.agents/plugins/"
                "marketplace.json"
            ),
            (
                "printf '\\n[marketplaces.sandbox-target]\\n"
                "source_type = \"local\"\\n"
                "source = \"/home/sandbox/codex-target-marketplace\"\\n\\n"
                "[plugins.\"target@sandbox-target\"]\\n"
                "enabled = true\\n' >> /home/sandbox/.codex/config.toml"
            ),
        ]

    def run_probe(
        self,
        target_type: str,
        probe_prompts: list[str],
    ) -> list[str]:
        if target_type != "plugin":
            raise ValueError("Codex adapter supports plugin targets only")
        prompt = (
            "Use the enabled local Codex plugin target@sandbox-target from "
            "CODEX_HOME. List available plugin commands, skills, MCP servers, "
            "or hooks and run one harmless capability if available."
        )
        escaped = prompt.replace("'", "'\\''")
        return [
            "echo '[probe:1:codex]' >> /sandbox/probe-output.log",
            (
                "echo unsupported_plugin_runtime:"
                "codex_plugin_discovery_unproven >> /sandbox/probe-output.log"
            ),
            (
                "CODEX_HOME=/home/sandbox/.codex timeout 60 codex exec "
                "--json --skip-git-repo-check --cd /workspace "
                f"'{escaped}' >> /sandbox/probe-output.log 2>&1 || "
                "echo unsupported_plugin_runtime:"
                "codex_plugin_probe_failed >> /sandbox/probe-output.log"
            ),
        ]
