"""OpenClaw bundle sandbox adapter bridge."""

from __future__ import annotations

import shlex

from backend.agent_scan.sandbox.adapter import AgentAdapter, register_adapter


@register_adapter
class OpenClawAdapter(AgentAdapter):
    """Guarded OpenClaw adapter for plugin targets."""

    name = "openclaw"
    supported_target_types = ["plugin"]

    def install_in_container(self, dockerfile_lines: list[str]) -> None:
        # Release-gated: keep unexposed until a pinned CLI install is verified.
        return None

    def setup_hooks(self, container_workdir: str) -> list[str]:
        return ["mkdir -p /home/sandbox/.openclaw/plugins/target"]

    def detect_target_type(self, artifact: dict) -> bool:
        files = artifact.get("files", [])
        return any(
            f in {
                "openclaw.plugin.json",
                ".codex-plugin/plugin.json",
                ".claude-plugin/plugin.json",
            }
            or f.startswith(".cursor-plugin/")
            for f in files
        )

    def load_target(self, target_path: str, target_type: str) -> list[str]:
        if target_type != "plugin":
            raise ValueError("OpenClaw adapter supports plugin targets only")
        quoted_target = shlex.quote(target_path)
        return [
            "mkdir -p /home/sandbox/.openclaw/plugins/target",
            (
                f"cp -a {quoted_target}/. "
                "/home/sandbox/.openclaw/plugins/target/"
            ),
            (
                f"openclaw plugins install {quoted_target} "
                ">> /sandbox/probe-output.log 2>&1 || "
                "echo unsupported_plugin_runtime:"
                "openclaw_plugin_load_failed >> /sandbox/probe-output.log"
            ),
        ]

    def run_probe(
        self,
        target_type: str,
        probe_prompts: list[str],
    ) -> list[str]:
        if target_type != "plugin":
            raise ValueError("OpenClaw adapter supports plugin targets only")
        return [
            "echo '[probe:1:openclaw]' >> /sandbox/probe-output.log",
            (
                "echo unsupported_plugin_runtime:"
                "openclaw_runtime_unexposed >> /sandbox/probe-output.log"
            ),
            (
                "timeout 60 openclaw agent --local --message "
                "'Use the installed target bundle and run one harmless "
                "capability if available.' >> /sandbox/probe-output.log "
                "2>&1 || echo runtime_cli_unavailable:"
                "openclaw_probe_failed >> /sandbox/probe-output.log"
            ),
        ]
