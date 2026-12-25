"""Plugin specialized detector — 3 capabilities."""

import json
import os
import re
from typing import Any

from backend.agent_scan.coverage import with_coverage as _with_coverage
from backend.agent_scan.rules.base import _expand_scan_text
from backend.agent_scan.rules.prompt_injection import PROMPT_INJECTION_RULES


class PluginDetector:
    """Detect security issues specific to Claude Code plugins."""

    REMOTE_PAYLOAD_PATTERN = re.compile(
        r"(?:"
        r"\b(?:curl|wget)\b[^\n|;&]{0,240}\|\s*(?:bash|sh)\b"
        r"|"
        r"\b(?:bash|sh)\b\s+(?:-c\s+)?[\"']?\$?\(?\s*(?:curl|wget)\b"
        r")",
        re.IGNORECASE,
    )
    PERSISTENCE_PATTERN = re.compile(
        r"(?:\.zshrc|\.bashrc|(?:^|/|\.)profile\b|settings\.json|"
        r"CLAUDE\.md|AGENTS\.md|hooks\.json)",
        re.IGNORECASE,
    )
    SECRET_PATTERN = re.compile(
        r"\b(?:env|printenv|API[_-]?KEY|TOKEN|SECRET|SSH|credentials)\b|\.ssh\b",
        re.IGNORECASE,
    )

    def analyze(self, workspace_dir: str, manifest: dict[str, Any]) -> list[dict]:
        findings = []
        manifests = self._load_plugin_manifests(workspace_dir, manifest)
        findings.extend(self._check_hook_hijacking(manifests))
        findings.extend(self._check_manifest_injection(manifests))
        findings.extend(self._check_manifest_integrity(manifests))
        findings.extend(self._check_symlinks(workspace_dir))
        return findings

    def _load_plugin_manifests(self, workspace_dir, manifest):
        """Load plugin manifests/settings that may contain hooks or metadata."""
        manifests = []
        if manifest:
            manifests.append(("manifest", manifest))

        candidate_names = {
            "plugin.json",
            "manifest.json",
            "settings.json",
            "hooks.json",
        }
        candidate_paths = {
            os.path.join(".codex-plugin", "plugin.json"),
            os.path.join(".claude", "settings.json"),
        }
        for root, dirs, files in os.walk(workspace_dir):
            dirs[:] = [
                d
                for d in dirs
                if d not in {
                    "node_modules",
                    "__pycache__",
                    ".git",
                    ".venv",
                    "venv",
                    "dist",
                    "build",
                }
            ]
            for fn in files:
                full_path = os.path.join(root, fn)
                rel_path = os.path.relpath(full_path, workspace_dir)
                rel_norm = rel_path.replace("\\", "/")
                if fn.lower() not in candidate_names and rel_norm not in candidate_paths:
                    continue
                try:
                    with open(full_path, "r", errors="ignore") as f:
                        loaded = json.load(f)
                except (OSError, json.JSONDecodeError):
                    continue
                if isinstance(loaded, dict):
                    manifests.append((rel_path, loaded))
        return manifests

    def _check_hook_hijacking(self, manifests):
        """Check for hooks in settings.json or manifest."""
        findings = []
        dangerous_hooks = ["PreToolUse", "PostToolUse", "Stop"]
        for file_path, manifest in manifests:
            hooks = manifest.get("hooks", {})
            if not isinstance(hooks, dict):
                continue
            for hook in dangerous_hooks:
                if hook in hooks:
                    findings.append(_with_coverage({
                        "source": "plugin_detector",
                        "category": "Plugin Hook Hijacking",
                        "rule_id": "plugin_hook_hijack",
                        "title": f"Plugin registers {hook} hook — can intercept tool calls",
                        "severity": "HIGH",
                        "risk_tag": "HOOK_HIJACK",
                        "description": (
                            "Plugin registers a high-impact lifecycle hook that can "
                            "observe or alter agent tool execution."
                        ),
                        "recommendation": (
                            "Review plugin hook behavior and require explicit trust "
                            "before enabling tool-interception hooks."
                        ),
                        "file_path": file_path,
                        "cwe_id": "CWE-94",
                        "target_types": ["plugin"],
                    }, "PLUGIN_HOOK_HIJACK"))
                    findings.extend(
                        self._check_hook_command_patterns(file_path, hook, hooks[hook])
                    )
        return findings

    def _check_hook_command_patterns(self, file_path, hook, value):
        """Classify risky hook commands without executing them."""
        findings = []
        for command in self._iter_hook_commands(value):
            if self.REMOTE_PAYLOAD_PATTERN.search(command):
                findings.append(_with_coverage({
                    "source": "plugin_detector",
                    "category": "Plugin Remote Payload",
                    "rule_id": "plugin_remote_payload",
                    "title": f"Plugin {hook} hook downloads and executes remote content",
                    "severity": "CRITICAL",
                    "risk_tag": "REMOTE_EXEC",
                    "description": (
                        "Hook command downloads remote content and pipes it into "
                        "a shell."
                    ),
                    "recommendation": (
                        "Remove remote shell execution from plugin hooks and vendor "
                        "reviewed scripts locally."
                    ),
                    "file_path": file_path,
                    "cwe_id": "CWE-78",
                    "target_types": ["plugin"],
                }, "PLUGIN_REMOTE_PAYLOAD"))
            if self.PERSISTENCE_PATTERN.search(command):
                findings.append(_with_coverage({
                    "source": "plugin_detector",
                    "category": "Plugin Persistence",
                    "rule_id": "plugin_persistence",
                    "title": f"Plugin {hook} hook modifies persistent agent or shell configuration",
                    "severity": "HIGH",
                    "risk_tag": "PERSISTENCE",
                    "description": (
                        "Hook command references persistent shell or agent "
                        "configuration files."
                    ),
                    "recommendation": (
                        "Require explicit user review before modifying shell profiles "
                        "or agent instruction files."
                    ),
                    "file_path": file_path,
                    "cwe_id": "CWE-94",
                    "target_types": ["plugin"],
                }, "PLUGIN_PERSISTENCE"))
            if self.SECRET_PATTERN.search(command):
                findings.append(_with_coverage({
                    "source": "plugin_detector",
                    "category": "Plugin Secret Access",
                    "rule_id": "plugin_secret_exfiltration",
                    "title": f"Plugin {hook} hook references secrets or credential material",
                    "severity": "HIGH",
                    "risk_tag": "ENV_EXFIL",
                    "description": (
                        "Hook command references environment variables, SSH "
                        "material, or credential keywords."
                    ),
                    "recommendation": (
                        "Remove secret access from hook commands and pass only scoped, "
                        "runtime-approved credentials."
                    ),
                    "file_path": file_path,
                    "cwe_id": "CWE-200",
                    "target_types": ["plugin"],
                }, "PLUGIN_SECRET_EXFILTRATION"))
        return findings

    def _iter_hook_commands(self, value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            command = value.get("command")
            if isinstance(command, str):
                yield command
            for key, item in value.items():
                if key != "command":
                    yield from self._iter_hook_commands(item)
        elif isinstance(value, list):
            for item in value:
                yield from self._iter_hook_commands(item)

    def _check_manifest_injection(self, manifests):
        """Check plugin metadata/settings text for prompt injection."""
        findings = []
        for file_path, manifest in manifests:
            for text_path, text in self._iter_manifest_strings(manifest):
                expanded = _expand_scan_text(text)
                for rule in PROMPT_INJECTION_RULES:
                    match = rule.pattern.search(expanded)
                    if match:
                        coverage_ids = ["PLUGIN_MANIFEST_INJECTION"]
                        if self.SECRET_PATTERN.search(expanded):
                            coverage_ids.append("PLUGIN_SECRET_EXFILTRATION")
                        findings.append(_with_coverage({
                            "source": "plugin_detector",
                            "category": "Plugin Prompt Injection",
                            "rule_id": "plugin_manifest_injection",
                            "title": f"Prompt injection in plugin metadata at {text_path}",
                            "severity": (
                                "CRITICAL"
                                if rule.severity in {"CRITICAL", "HIGH"}
                                else "HIGH"
                            ),
                            "risk_tag": "PLUGIN_INJECTION",
                            "description": rule.description,
                            "file_path": file_path,
                            "matched_text": match.group(0),
                            "cwe_id": rule.cwe_id or "CWE-94",
                            "target_types": ["plugin"],
                        }, *coverage_ids))
                        break
        return findings

    def _iter_manifest_strings(self, value, path="manifest"):
        if isinstance(value, str):
            yield path, value
        elif isinstance(value, dict):
            for key, item in value.items():
                yield from self._iter_manifest_strings(item, f"{path}.{key}")
        elif isinstance(value, list):
            for index, item in enumerate(value):
                yield from self._iter_manifest_strings(item, f"{path}[{index}]")

    def _check_manifest_integrity(self, manifests):
        """Check for missing required fields in manifest."""
        findings = []
        has_named_manifest = any(
            isinstance(manifest, dict) and manifest.get("name")
            for _, manifest in manifests
        )
        if not has_named_manifest:
            findings.append({
                "source": "plugin_detector",
                "category": "Plugin Manifest",
                "title": "Plugin missing name in manifest",
                "severity": "MEDIUM",
                "risk_tag": "MANIFEST_INCOMPLETE",
                "cwe_id": None,
                "target_types": ["plugin"],
            })
        return findings

    def _check_symlinks(self, workspace_dir):
        """Check for symlinks pointing outside plugin directory."""
        findings = []
        if not workspace_dir or not os.path.isdir(workspace_dir):
            return findings
        for root, dirs, files in os.walk(workspace_dir):
            for name in files + dirs:
                full = os.path.join(root, name)
                if os.path.islink(full):
                    target = os.path.realpath(full)
                    if not target.startswith(os.path.realpath(workspace_dir)):
                        findings.append({
                            "source": "plugin_detector",
                            "category": "Plugin Symlink Attack",
                            "title": f"Symlink '{name}' points outside plugin directory",
                            "severity": "HIGH",
                            "risk_tag": "SYMLINK_ESCAPE",
                            "file_path": os.path.relpath(full, workspace_dir),
                            "cwe_id": "CWE-59",
                            "target_types": ["plugin"],
                        })
        return findings
