"""MCP config template validation, redaction, and runtime resolution."""

from __future__ import annotations

import copy
import json
import os
import re
import tempfile
from typing import Any
from urllib.parse import urlparse

from backend.services.credential_resolver import (
    CredentialResolutionError,
    ensure_remote_http_url_safe,
    host_allowed,
    resolve_template,
)

_PLACEHOLDER_RE = re.compile(r"\$([A-Z_][A-Z0-9_]*)")
_PLACEHOLDER_ONLY_RE = re.compile(r"^\$[A-Z_][A-Z0-9_]*$")
_LITERAL_PLACEHOLDER_RE = re.compile(r"^<[^>]+>$")
_AUTH_LIKE_KEYS = {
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
}
_SENSITIVE_CLI_PARTS = {
    "authorization",
    "auth",
    "api",
    "apikey",
    "bearer",
    "client",
    "key",
    "password",
    "secret",
    "token",
}
_HEADER_CLI_FLAGS = {"--header", "--headers", "-h"}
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


def extract_placeholders(config: dict[str, Any]) -> set[str]:
    """Return all $NAME placeholders found in a nested MCP config."""
    placeholders: set[str] = set()

    def visit(value: Any) -> None:
        if isinstance(value, str):
            placeholders.update(_PLACEHOLDER_RE.findall(value))
        elif isinstance(value, dict):
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    visit(config)
    return placeholders


def _contains_literal_placeholder(value: Any) -> bool:
    if isinstance(value, str):
        return bool(_LITERAL_PLACEHOLDER_RE.match(value.strip()))
    if isinstance(value, dict):
        return any(_contains_literal_placeholder(child) for child in value.values())
    if isinstance(value, list):
        return any(_contains_literal_placeholder(child) for child in value)
    return False


def _redact_secret_container(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _redact_secret_container(child) for key, child in value.items()}
    if isinstance(value, list):
        return [_redact_secret_container(child) for child in value]
    if isinstance(value, str):
        if _PLACEHOLDER_ONLY_RE.match(value):
            return value
        return "***"
    return value


def _require_placeholder_leaf(value: Any, path: str) -> None:
    if isinstance(value, str):
        if not _PLACEHOLDER_ONLY_RE.match(value):
            raise ValueError(f"{path} must use a secret placeholder")
        return
    if isinstance(value, dict):
        for key, child in value.items():
            _require_placeholder_leaf(child, f"{path}.{key}")
        return
    if isinstance(value, list):
        for index, child in enumerate(value):
            _require_placeholder_leaf(child, f"{path}[{index}]")
        return
    raise ValueError(f"{path} must use a secret placeholder")


def _is_sensitive_cli_flag(value: str) -> bool:
    flag = value.split("=", 1)[0].strip()
    if not flag.startswith("-"):
        return False
    normalized = flag.lstrip("-").lower().replace("_", "-")
    parts = [part for part in re.split(r"[^a-z0-9]+", normalized) if part]
    joined = "".join(parts)
    if joined in _AUTH_LIKE_KEYS:
        return True
    return any(part in _SENSITIVE_CLI_PARTS for part in parts)


def _is_header_cli_flag(value: str) -> bool:
    flag = value.split("=", 1)[0].strip().lower().replace("_", "-")
    return flag in _HEADER_CLI_FLAGS


def _has_sensitive_header_value(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _SENSITIVE_HEADER_VALUE_MARKERS)


def _validate_stdio_args(server_name: str, args: list[Any]) -> None:
    require_next_placeholder = False
    active_flag = ""
    for index, arg in enumerate(args):
        if require_next_placeholder:
            if (
                not isinstance(arg, str)
                or not _PLACEHOLDER_ONLY_RE.match(arg)
            ):
                raise ValueError(
                    f"MCP server {server_name} args {active_flag} "
                    "must use a secret placeholder"
                )
            require_next_placeholder = False
            active_flag = ""
            continue
        if not isinstance(arg, str):
            continue
        if _is_header_cli_flag(arg):
            if "=" in arg:
                flag, value = arg.split("=", 1)
                if (
                    _has_sensitive_header_value(value)
                    and not _PLACEHOLDER_ONLY_RE.match(value)
                ):
                    raise ValueError(
                        f"MCP server {server_name} args {flag} "
                        "must use a secret placeholder"
                    )
                continue
            require_next_placeholder = True
            active_flag = arg
            continue
        if not _is_sensitive_cli_flag(arg):
            continue
        if "=" in arg:
            flag, value = arg.split("=", 1)
            if not _PLACEHOLDER_ONLY_RE.match(value):
                raise ValueError(
                    f"MCP server {server_name} args {flag} "
                    "must use a secret placeholder"
                )
            continue
        require_next_placeholder = True
        active_flag = arg
    if require_next_placeholder:
        raise ValueError(
            f"MCP server {server_name} args {active_flag} "
            "must use a secret placeholder"
        )


def _validate_sensitive_values(server_name: str, server: dict[str, Any]) -> None:
    for container_key in ("headers", "env"):
        if container_key in server:
            _require_placeholder_leaf(
                server[container_key],
                f"MCP server {server_name} {container_key}",
            )

    for key, value in server.items():
        if key in {"headers", "env"}:
            continue
        normalized = key.lower().replace("-", "_")
        if normalized in _AUTH_LIKE_KEYS:
            _require_placeholder_leaf(
                value,
                f"MCP server {server_name} {key}",
            )


def _is_remote_server(server: dict[str, Any]) -> bool:
    return "url" in server


def _is_stdio_server(server: dict[str, Any]) -> bool:
    return "command" in server


def redact_mcp_config(config: dict[str, Any]) -> dict[str, Any]:
    """Redact secret-bearing MCP fields while preserving server metadata."""
    redacted = copy.deepcopy(config)
    servers = redacted.get("mcpServers") or {}
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        for secret_key in ("headers", "env"):
            if secret_key in server:
                server[secret_key] = _redact_secret_container(server[secret_key])
    return redacted


def validate_mcp_config_template(
    config: dict[str, Any],
    secret_bindings: dict[str, str],
) -> dict[str, Any]:
    """Validate an unresolved MCP config template and return a redacted copy."""
    if not isinstance(config, dict):
        raise ValueError("MCP config must be a JSON object")

    servers = config.get("mcpServers")
    if not isinstance(servers, dict) or not servers:
        raise ValueError("MCP config must include mcpServers")
    if _contains_literal_placeholder(config):
        raise ValueError("Literal placeholder values are not allowed")

    for name, server in servers.items():
        if not isinstance(server, dict):
            raise ValueError(f"MCP server {name} must be an object")
        _validate_sensitive_values(str(name), server)
        args = server.get("args")
        if args is not None and not isinstance(args, list):
            raise ValueError(f"MCP server {name} args must be a list")
        if isinstance(args, list):
            _validate_stdio_args(str(name), args)
        if _is_remote_server(server):
            url = server.get("url")
            if not isinstance(url, str) or not url:
                raise ValueError(f"MCP server {name} missing url")
            scheme = urlparse(url).scheme
            if scheme not in {"http", "https"}:
                raise ValueError(f"MCP server {name} must use http or https")
            continue

        if _is_stdio_server(server):
            command = server.get("command")
            if not isinstance(command, str) or not command.strip():
                raise ValueError(f"MCP server {name} missing command")
            continue

        raise ValueError(f"MCP server {name} must include url or command")

    bindings = secret_bindings or {}
    for placeholder in sorted(extract_placeholders(config)):
        if placeholder not in bindings:
            raise ValueError(f"Missing secret binding for {placeholder}")

    return redact_mcp_config(config)


def validate_mcp_config_hosts(
    config: dict[str, Any],
    allowed_hosts: list[str],
) -> None:
    """Ensure MCP server URL hosts are allowed by the profile."""
    for name, server in (config.get("mcpServers") or {}).items():
        if not isinstance(server, dict):
            continue
        if not _is_remote_server(server):
            continue
        host = (urlparse(server.get("url") or "").hostname or "").lower()
        if not host_allowed(host, allowed_hosts):
            raise ValueError(
                f"MCP server {name} is not allowed for this "
                f"credential profile: {host}"
            )


def remote_hosts_from_mcp_config(config: dict[str, Any]) -> list[str]:
    """Return sorted remote MCP URL hostnames from a config."""
    hosts: set[str] = set()
    for server in (config.get("mcpServers") or {}).values():
        if not isinstance(server, dict) or not _is_remote_server(server):
            continue
        host = (urlparse(server.get("url") or "").hostname or "").lower()
        if host:
            hosts.add(host.rstrip("."))
    return sorted(hosts)


def validate_mcp_config_remote_hosts(
    config: dict[str, Any],
    allowed_hosts: list[str] | None = None,
    *,
    allow_private_http: bool = False,
) -> None:
    """Block unsafe MCP server URLs and enforce optional host allowlists."""
    effective_allowed_hosts = (
        allowed_hosts
        if allowed_hosts is not None
        else remote_hosts_from_mcp_config(config)
    )
    for name, server in (config.get("mcpServers") or {}).items():
        if not isinstance(server, dict):
            continue
        if not _is_remote_server(server):
            continue
        try:
            ensure_remote_http_url_safe(
                server.get("url") or "",
                allowed_hosts=effective_allowed_hosts,
                allow_private_http=allow_private_http,
            )
        except CredentialResolutionError as exc:
            raise ValueError(
                f"MCP server {name} remote host is not allowed"
            ) from exc


def normalize_runtime_mcp_config_for_claude(
    config: dict[str, Any],
) -> dict[str, Any]:
    """Normalize accepted MCP config variants to Claude Code CLI schema."""
    normalized = copy.deepcopy(config)
    for server in (normalized.get("mcpServers") or {}).values():
        if not isinstance(server, dict) or not _is_remote_server(server):
            continue
        transport_type = server.get("type")
        if transport_type in (None, "", "streamable-http", "streamable_http"):
            server["type"] = "http"
    return normalized


def resolve_mcp_config_template(
    config: dict[str, Any],
    secret_bindings: dict[str, str],
    allowed_hosts: list[str] | None = None,
    *,
    db=None,
    requester_user_id: int | None = None,
    allow_private_http: bool = False,
) -> dict[str, Any]:
    """Resolve a template into a runtime-only MCP config."""
    validate_mcp_config_template(config, secret_bindings)
    effective_allowed_hosts = (
        allowed_hosts
        if allowed_hosts is not None
        else remote_hosts_from_mcp_config(config)
    )
    validate_mcp_config_hosts(config, effective_allowed_hosts)
    validate_mcp_config_remote_hosts(
        config,
        allowed_hosts=effective_allowed_hosts,
        allow_private_http=allow_private_http,
    )
    try:
        resolved = resolve_template(
            config,
            secret_bindings,
            db=db,
            requester_user_id=requester_user_id,
        )
        return normalize_runtime_mcp_config_for_claude(resolved)
    except CredentialResolutionError as exc:
        raise ValueError(str(exc)) from exc


def write_runtime_mcp_config(config: dict[str, Any]) -> str:
    """Write a resolved runtime MCP config to a 0600 temporary JSON file."""
    fd, path = tempfile.mkstemp(prefix="agent-scan-mcp-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(config, f)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(path)
        finally:
            raise
    return path
