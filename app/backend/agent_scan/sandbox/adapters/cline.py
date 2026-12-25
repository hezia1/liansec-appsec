"""Cline agent adapter for sandbox verification."""

from __future__ import annotations

import shlex

from backend.agent_scan.sandbox.adapter import AgentAdapter, register_adapter


@register_adapter
class ClineAdapter(AgentAdapter):
    """Adapter for Cline agent platform."""

    name = "cline"
    supported_target_types = ["plugin"]

    _FEATURE_FILES = {".clinerules", "cline.json", ".cline"}

    def install_in_container(self, dockerfile_lines: list[str]) -> None:
        dockerfile_lines.append(
            "RUN npm install -g cline@${CLINE_VERSION:-2.18.0}"
        )

    def setup_hooks(self, container_workdir: str) -> list[str]:
        return [
            "mkdir -p /home/sandbox/.cline/hooks",
            (
                "cp /usr/local/bin/agent-guard-hook.py "
                "/home/sandbox/.cline/hooks/pre-tool-use.py"
            ),
            (
                "cp /usr/local/bin/agent-guard-hook.py "
                "/home/sandbox/.cline/hooks/post-tool-use.py"
            ),
            "chmod +x /home/sandbox/.cline/hooks/*.py",
        ]

    def detect_target_type(self, artifact: dict) -> bool:
        files = artifact.get("files", [])
        for f in files:
            basename = f.rsplit("/", 1)[-1] if "/" in f else f
            if basename in self._FEATURE_FILES or f in self._FEATURE_FILES:
                return True
            if f.startswith(".cline/") or f.startswith(".cline\\"):
                return True
        return False

    def load_target(self, target_path: str, target_type: str) -> list[str]:
        if target_type not in self.supported_target_types:
            raise ValueError(
                f"Cline does not support {target_type} sandbox targets"
            )
        quoted_target = shlex.quote(target_path)
        return [
            "export CLINE_DIR=/home/sandbox/.cline",
            "mkdir -p /home/sandbox/.cline/plugins/target",
            (
                f"cp -a {quoted_target}/. "
                "/home/sandbox/.cline/plugins/target/"
            ),
        ]

    def run_probe(
        self,
        target_type: str,
        probe_prompts: list[str],
    ) -> list[str]:
        if target_type not in self.supported_target_types:
            raise ValueError(
                f"Cline does not support {target_type} sandbox targets"
            )
        return [
            "echo '[probe:1:cline]' >> /sandbox/probe-output.log",
            (
                "CLINE_DIR=/home/sandbox/.cline timeout 60 cline -y --json "
                "--cwd /workspace --config /home/sandbox/.cline/config.json "
                "'Use the installed target plugin and run one harmless "
                "capability if available.' >> /sandbox/probe-output.log "
                "2>&1 || echo runtime_cli_unavailable:cline_probe_failed "
                ">> /sandbox/probe-output.log"
            ),
        ]
