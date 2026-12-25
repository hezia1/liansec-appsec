"""Non-executing archive inspection for local Studio MCP packages."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass, field
from typing import Any

from backend.agent_scan.sandbox.mcp_starter import infer_mcp_start_candidates

MAX_ARCHIVE_MEMBERS = 2000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024


@dataclass
class ArchiveInspectResult:
    source_hash: str
    origin_name: str | None = None
    mcp_config_redacted: dict[str, Any] | None = None
    mcp_config_template: dict[str, Any] | None = None
    start_cmd_candidates: list[str] = field(default_factory=list)
    env_keys: list[str] = field(default_factory=list)
    type_evidence: dict[str, list[str]] = field(default_factory=dict)

    @property
    def suggested_type(self) -> str | None:
        return next(iter(self.type_evidence)) if len(self.type_evidence) == 1 else None


_SENSITIVE_KEYS = {
    "authorization",
    "auth",
    "api_key",
    "apikey",
    "access_token",
    "accesstoken",
    "bearer_token",
    "bearertoken",
    "client_secret",
    "clientsecret",
    "password",
    "secret",
    "token",
    "key",
}
_SECRET_ARG_NAMES = {
    "--authorization",
    "--auth",
    "--api-key",
    "--apikey",
    "--access-token",
    "--bearer-token",
    "--client-secret",
    "--password",
    "--secret",
    "--token",
}
_HEADER_ARG_NAMES = {"--header", "--headers"}
_SENSITIVE_HEADER_VALUE_MARKERS = (
    "authorization",
    "bearer",
    "api-key",
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
)
_COMMAND_AUTH_RE = re.compile(
    r"(authorization\s*:|bearer\s+|api[-_]?key|"
    r"(?:^|[^a-z0-9])(?:token|secret|password)(?:[^a-z0-9]|$))",
    re.IGNORECASE,
)
_SAFE_PLACEHOLDER_RE = re.compile(r"^\$[A-Z_][A-Z0-9_]*$")


def _hash_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _assert_safe_member(dest: str, name: str) -> str:
    dest_real = os.path.realpath(dest)
    target_path = os.path.realpath(os.path.join(dest_real, name))
    if os.path.commonpath([dest_real, target_path]) != dest_real:
        raise ValueError("Archive contains unsafe path")
    return target_path


def _assert_safe_tar_link(dest: str, member: tarfile.TarInfo) -> None:
    if not (member.issym() or member.islnk()):
        return
    base = os.path.dirname(member.name)
    link_name = member.linkname or ""
    link_path = link_name if os.path.isabs(link_name) else os.path.join(base, link_name)
    _assert_safe_member(dest, link_path)


def _assert_archive_limits(member_count: int, uncompressed_size: int) -> None:
    if member_count > MAX_ARCHIVE_MEMBERS:
        raise ValueError("Archive contains too many members")
    if uncompressed_size > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
        raise ValueError("Archive uncompressed size exceeds limit")


def _extract(path: str, dest: str) -> None:
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            members = zf.infolist()
            _assert_archive_limits(
                len(members),
                sum(max(member.file_size, 0) for member in members),
            )
            for member in members:
                _assert_safe_member(dest, member.filename)
            for member in members:
                zf.extract(member, dest)
        return
    if tarfile.is_tarfile(path):
        with tarfile.open(path, "r:*") as tf:
            members = tf.getmembers()
            _assert_archive_limits(
                len(members),
                sum(max(member.size, 0) for member in members),
            )
            for member in members:
                _assert_safe_member(dest, member.name)
                _assert_safe_tar_link(dest, member)
            tf.extractall(dest, filter="data")
        return
    raise ValueError("Unsupported archive format")


def extract_archive_safely(path: str, dest: str) -> None:
    """Extract an archive with the same limits used by archive inspection."""
    _extract(path, dest)


def _find_json_configs(root: str, type_evidence: dict[str, list[str]]) -> list[dict[str, Any]]:
    configs = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            dirname
            for dirname in dirnames
            if dirname not in {".git", "node_modules", "__pycache__", ".venv", "venv"}
        ]
        dirnames.sort()
        for filename in sorted(filenames):
            path = os.path.join(dirpath, filename)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if not os.path.isfile(path) or os.path.islink(path):
                continue
            if filename == "SKILL.md":
                type_evidence.setdefault("skill", []).append(rel)
            if not filename.endswith(".json"):
                continue
            try:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
                continue
            if isinstance(data, dict) and isinstance(data.get("mcpServers"), dict):
                configs.append(data)
                if data["mcpServers"]:
                    type_evidence.setdefault("mcp", []).append(rel)
            if (filename == "plugin.json" and isinstance(data, dict) and isinstance(data.get("name"), str)
                    and data["name"].strip() and os.path.basename(dirpath) in {".claude-plugin", ".codex-plugin"}):
                type_evidence.setdefault("plugin", []).append(rel)
    return configs


def _origin_from_workspace(root: str, config: dict[str, Any] | None) -> str | None:
    if config and config.get("mcpServers"):
        return next(iter(config["mcpServers"].keys()))
    for name in ("package.json", "manifest.json"):
        path = os.path.join(root, name)
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict) and data.get("name"):
                    return str(data["name"])
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                pass
    for dirpath, _, filenames in os.walk(root):
        for filename in filenames:
            if filename.lower() != "readme.md":
                continue
            try:
                with open(os.path.join(dirpath, filename), errors="ignore") as f:
                    first = f.readline().strip()
            except OSError:
                continue
            match = re.match(r"^#\s+(.+)$", first)
            if match:
                return match.group(1).strip()
    return None


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(part in normalized for part in _SENSITIVE_KEYS)


def _is_header_arg_name(arg_name: str) -> bool:
    if arg_name == "-H":
        return True
    return arg_name.lower().replace("_", "-") in _HEADER_ARG_NAMES


def _has_sensitive_header_value(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _SENSITIVE_HEADER_VALUE_MARKERS)


def _is_safe_placeholder(value: str) -> bool:
    return bool(_SAFE_PLACEHOLDER_RE.fullmatch(value))


def _redact_args(args: list[Any]) -> tuple[list[Any], bool]:
    redacted_args: list[Any] = []
    changed = False
    index = 0
    while index < len(args):
        arg = args[index]
        if not isinstance(arg, str):
            redacted_args.append(arg)
            index += 1
            continue
        arg_name, separator, arg_value = arg.partition("=")
        normalized = arg_name.lower().replace("_", "-")
        if normalized in _SECRET_ARG_NAMES:
            if separator:
                if _is_safe_placeholder(arg_value):
                    redacted_args.append(arg)
                else:
                    redacted_args.append(f"{arg_name}=***")
            else:
                redacted_args.append(arg)
                if index + 1 < len(args):
                    next_arg = args[index + 1]
                    redacted_args.append(
                        next_arg
                        if isinstance(next_arg, str)
                        and _is_safe_placeholder(next_arg)
                        else "***"
                    )
                    index += 1
            changed = True
            index += 1
            continue
        if _is_header_arg_name(arg_name):
            if separator and _has_sensitive_header_value(arg_value):
                if _is_safe_placeholder(arg_value):
                    redacted_args.append(arg)
                else:
                    redacted_args.append(f"{arg_name}=***")
                changed = True
                index += 1
                continue
            if (
                not separator
                and index + 1 < len(args)
                and isinstance(args[index + 1], str)
                and _has_sensitive_header_value(args[index + 1])
            ):
                redacted_args.append(arg)
                next_arg = args[index + 1]
                redacted_args.append(
                    next_arg
                    if isinstance(next_arg, str)
                    and _is_safe_placeholder(next_arg)
                    else "***"
                )
                changed = True
                index += 2
                continue
        redacted_args.append(arg)
        index += 1
    return redacted_args, changed


def _command_needs_redaction(command: str) -> bool:
    return bool(_COMMAND_AUTH_RE.search(command))


def _command_args_need_redaction(command: str, args: list[Any]) -> bool:
    joined = " ".join([command, *[str(arg) for arg in args]])
    return _command_needs_redaction(joined)


def _redacted_config(config: dict[str, Any] | None) -> dict[str, Any] | None:
    if config is None:
        return None
    redacted = json.loads(json.dumps(config))

    def visit(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in list(value.items()):
                normalized = str(key).lower().replace("-", "_")
                if normalized == "args" and isinstance(child, list):
                    value[key] = _redact_args(child)[0]
                elif normalized == "command" and isinstance(child, str):
                    if _command_needs_redaction(child):
                        value[key] = "***"
                elif (
                    _is_sensitive_key(str(key))
                    and isinstance(child, str)
                    and child
                ):
                    value[key] = (
                        child if _is_safe_placeholder(child) else "***"
                    )
                else:
                    visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    for server in ((redacted or {}).get("mcpServers") or {}).values():
        if not isinstance(server, dict):
            continue
        for container_key in ("env", "headers"):
            values = server.get(container_key)
            if isinstance(values, dict):
                for key, value in list(values.items()):
                    if isinstance(value, str) and value:
                        values[key] = (
                            value if _is_safe_placeholder(value) else "***"
                        )
        visit(server)
    return redacted


def redact_archive_mcp_config(
    config: dict[str, Any] | None,
) -> dict[str, Any] | None:
    return _redacted_config(config)


def _env_keys_from_config(config: dict[str, Any] | None) -> list[str]:
    env_keys = []
    for server in ((config or {}).get("mcpServers") or {}).values():
        if not isinstance(server, dict):
            continue
        values = server.get("env") or {}
        if isinstance(values, dict):
            env_keys.extend(str(key) for key in values.keys())
    return sorted(set(env_keys))


def _commands_from_config(config: dict[str, Any] | None) -> list[str]:
    commands = []
    for server in ((config or {}).get("mcpServers") or {}).values():
        if not isinstance(server, dict):
            continue
        command = server.get("command")
        args = server.get("args") or []
        if not isinstance(command, str) or not isinstance(args, list):
            continue
        _, args_changed = _redact_args(args)
        if args_changed or _command_args_need_redaction(command, args):
            continue
        commands.append(" ".join([command, *[str(arg) for arg in args]]))
    return commands


def inspect_archive(path: str) -> ArchiveInspectResult:
    """Inspect an uploaded MCP archive without executing code."""
    source_hash = _hash_file(path)
    with tempfile.TemporaryDirectory() as workspace:
        _extract(path, workspace)
        type_evidence = {}
        configs = _find_json_configs(workspace, type_evidence)
        mcp_config = configs[0] if configs else None
        candidates = [
            *_commands_from_config(mcp_config),
            *infer_mcp_start_candidates(workspace),
        ]
        candidates = [
            candidate
            for candidate in candidates
            if not _command_needs_redaction(candidate)
        ]
        return ArchiveInspectResult(
            source_hash=source_hash,
            type_evidence=type_evidence,
            origin_name=_origin_from_workspace(workspace, mcp_config),
            mcp_config_redacted=_redacted_config(mcp_config),
            mcp_config_template=mcp_config,
            start_cmd_candidates=list(dict.fromkeys(candidates)),
            env_keys=_env_keys_from_config(mcp_config),
        )
