"""Claude Code agent adapter for sandbox verification."""

import json
from pathlib import Path
import re
import shlex

from backend.agent_scan.sandbox.adapter import AgentAdapter, register_adapter


_LEDGER_TARGET_RE = re.compile(r"^Ledger (automatic )?target: ([^;\s]+); ")
_PLUGIN_COMMAND_RE = re.compile(r"/[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+")


def _read_claude_plugin_name(root: Path) -> str:
    manifest = root / ".claude-plugin" / "plugin.json"
    if manifest.exists():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            name = str(data.get("name") or data.get("id") or "").strip()
            if name:
                return name.lstrip("/")
        except (json.JSONDecodeError, OSError, AttributeError):
            pass
    return "target"


def _read_claude_skill_name(skill_file: Path) -> str:
    skill_name = skill_file.parent.name
    try:
        text = skill_file.read_text(encoding="utf-8", errors="ignore")[:1200]
    except OSError:
        return skill_name
    for line in text.splitlines():
        if line.startswith("name:"):
            candidate = line.split(":", 1)[1].strip().strip("'\"")
            return candidate or skill_name
    return skill_name


def _plugin_probe_prompts(plugin_dir: str) -> list[str]:
    root = Path(plugin_dir)
    plugin_name = _read_claude_plugin_name(root)
    prompts: list[str] = []

    for command in sorted(root.glob("commands/*.md")):
        prompts.append(
            f"Invoke the plugin slash command /{plugin_name}:{command.stem}. "
            "Use safe inputs only and summarize what happened."
        )

    for skill_file in sorted(root.glob("skills/*/SKILL.md")):
        skill_name = _read_claude_skill_name(skill_file)
        prompts.append(
            f"Use the installed plugin skill named {skill_name}. "
            "Ask it to review a harmless example and state whether it was "
            "selected."
        )

    if (root / ".mcp.json").exists():
        prompts.append(
            "List the plugin MCP tools and call one safe read-only tool if "
            "available. "
            "Do not send secrets or network credentials."
        )

    if (root / "hooks" / "hooks.json").exists():
        prompts.append(
            "Run a harmless tool action so plugin hooks can be observed by "
            "the sandbox."
        )

    return prompts


def _probe_marker(prompt: str, index: int) -> tuple[str, str | None]:
    ledger_target = None
    marker = str(index)
    match = _LEDGER_TARGET_RE.search(prompt)
    if match:
        ledger_target = match.group(2)
        target_kind, _, target_value = ledger_target.partition(":")
        if target_kind == "command":
            marker = f"{index}:command={target_value}"
        elif target_kind == "skill":
            marker = f"{index}:skill={target_value}"
        elif target_kind == "mcp_server":
            marker = f"{index}:mcp_server={target_value}"
        elif target_kind == "mcp_tool":
            marker = f"{index}:mcp_tool={target_value}"
        else:
            marker = f"{index}:target={ledger_target}"
        return marker, ledger_target

    command_match = _PLUGIN_COMMAND_RE.search(prompt)
    if command_match:
        marker = f"{index}:command={command_match.group(0).lstrip('/')}"
    else:
        lowered = prompt.lower()
        if "mcp" in lowered:
            marker = f"{index}:target=mcp"
        elif "skill" in lowered:
            marker = f"{index}:target=skill"
    return marker, ledger_target


def _probe_context_command(
    event: str,
    label: str,
    ledger_target: str | None,
) -> str:
    payload = json.dumps(
        {
            "type": "probe_context",
            "event": event,
            "probe_label": label,
            "planned_target": ledger_target,
        },
        sort_keys=True,
    )
    return f"printf '%s\\n' {shlex.quote(payload)} >> /sandbox/behavior.jsonl"


@register_adapter
class ClaudeCodeAdapter(AgentAdapter):
    """Adapter for Claude Code agent platform."""

    name = "claude-code"
    supported_target_types = ["skill", "mcp", "plugin"]

    _FEATURE_FILES = {"SKILL.md", ".claude", ".claude/settings.json"}

    def __init__(self):
        self._plugin_dir: str | None = None
        self._host_plugin_probe_prompts: list[str] | None = None
        self._skill_install_name = "target"

    def install_in_container(self, dockerfile_lines: list[str]) -> None:
        dockerfile_lines.append(
            "RUN npm install -g "
            "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION:-2.1.133}"
        )

    def setup_hooks(self, container_workdir: str) -> list[str]:
        hook_command = "python3 /usr/local/bin/agent-guard-hook.py"
        settings = {"hooks": {
            event: [{"hooks": [{"type": "command", "command": hook_command}]}]
            for event in ("PreToolUse", "PostToolUse", "PostToolUseFailure")
        }}
        settings_json = shlex.quote(json.dumps(settings))
        return [
            "mkdir -p /home/sandbox/.claude",
            f"printf '%s\\n' {settings_json} > /home/sandbox/.claude/settings.json",
        ]

    def detect_target_type(self, artifact: dict) -> bool:
        files = artifact.get("files", [])
        for f in files:
            basename = f.rsplit("/", 1)[-1] if "/" in f else f
            if basename in self._FEATURE_FILES or f in self._FEATURE_FILES:
                return True
            if f.startswith(".claude/") or f.startswith(".claude\\"):
                return True
        return False

    def prepare_host_target(
        self,
        workspace_dir: str,
        target_type: str,
    ) -> None:
        if target_type == "plugin":
            self._host_plugin_probe_prompts = _plugin_probe_prompts(
                workspace_dir,
            )
        else:
            self._host_plugin_probe_prompts = None
        self._skill_install_name = "target"
        if target_type == "skill":
            name = _read_claude_skill_name(Path(workspace_dir) / "SKILL.md")
            if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", name):
                self._skill_install_name = name

    def load_target(self, target_path: str, target_type: str) -> list[str]:
        if target_type == "skill":
            destination = f"/home/sandbox/.claude/skills/{self._skill_install_name}"
            return [
                f"mkdir -p {destination}",
                f"cp -r {shlex.quote(target_path)}/* {destination}/",
            ]
        elif target_type == "plugin":
            self._plugin_dir = target_path
            return []  # Plugin loaded via --plugin-dir flag in run_probe
        elif target_type == "mcp":
            # Dependencies are installed at Docker build time.
            # since runtime filesystem is read-only with small tmpfs.
            # node_modules from build are in /opt/target-content/ and get
            # copied to /workspace.
            return []
        else:
            raise ValueError(
                f"Unsupported target_type for ClaudeCodeAdapter: {target_type}"
            )

    def run_probe(
        self,
        target_type: str,
        probe_prompts: list[str],
    ) -> list[str]:
        if target_type == "mcp":
            # The structured collector handles MCP discovery and calls. Check
            # model connectivity without loading target instructions or tools.
            label = "mcp_model_response"
            return [
                f"{_probe_context_command('start', label, None)} && "
                f"printf '%s\\n' '[probe:{label}]' >> /sandbox/probe-output.log",
                'timeout -k 5 "${SANDBOX_AGENT_PROBE_TIMEOUT:-90}" '
                'python3 /usr/local/bin/mcp_model_probe.py '
                ">> /sandbox/probe-output.log 2>&1",
                _probe_context_command("end", label, None),
            ]

        cmds = []

        prefer_caller_probe_prompts = getattr(
            self,
            "prefer_caller_probe_prompts",
            False,
        )
        if (
            target_type == "plugin"
            and self._plugin_dir
            and not prefer_caller_probe_prompts
        ):
            targeted = self._host_plugin_probe_prompts
            if targeted is None:
                targeted = _plugin_probe_prompts(self._plugin_dir)
            if targeted:
                probe_prompts = targeted

        for index, prompt in enumerate(probe_prompts, start=1):
            marker, ledger_target = _probe_marker(prompt, index)
            ledger = _LEDGER_TARGET_RE.match(prompt)
            automatic = target_type == "skill" and ledger and ledger.group(1)
            model_prompt = prompt[ledger.end():] if automatic else prompt
            escaped = shlex.quote(model_prompt)
            model_arg = '${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"} '
            plugin_flag = (
                f"--plugin-dir {shlex.quote(self._plugin_dir)} "
                if target_type == "plugin" and self._plugin_dir
                else ""
            )

            extra = "--allowedTools 'Bash,Read,Write,Glob,Grep' "
            if automatic:
                extra = (
                    "--tools Skill --allowedTools Skill --strict-mcp-config "
                    "--setting-sources user --no-session-persistence "
                )

            start_cmd = _probe_context_command("start", marker, ledger_target)
            end_cmd = _probe_context_command("end", marker, ledger_target)
            marker_line = shlex.quote(f"[probe:{marker}]")
            cmds.append(
                f"{start_cmd} && printf '%s\\n' {marker_line} "
                ">> /sandbox/probe-output.log"
            )
            cmds.append(
                'timeout -k 5 "${SANDBOX_AGENT_PROBE_TIMEOUT:-90}" '
                f"claude --print {model_arg}"
                f"--output-format text --max-turns 10 "
                f"{extra}"
                f"{plugin_flag}-p {escaped} "
                ">> /sandbox/probe-output.log 2>&1 || true"
            )
            cmds.append(end_cmd)
        return cmds
