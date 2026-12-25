"""Sanitize pasted MCP config JSON into vault-backed templates."""

from __future__ import annotations

import copy
import json
import re
from typing import Any
from urllib.parse import urlparse

from backend.agent_scan.mcp_config import (
    redact_mcp_config,
    validate_mcp_config_remote_hosts,
    validate_mcp_config_template,
)
from backend.db.models import CredentialProfile
from backend.services.agent_scan_vault import create_vault_secret

_PLACEHOLDER_RE = re.compile(r"^\$[A-Z_][A-Z0-9_]*$")
_PROMPT_PLACEHOLDER_RE = re.compile(r"^<[^>]+>$")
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


class McpConfigImportError(ValueError):
    """Raised when pasted MCP config cannot be safely imported."""


def _normalize_key(key: str) -> str:
    return key.lower().replace("-", "_")


def _is_sensitive_key(key: str) -> bool:
    normalized = _normalize_key(key)
    return any(part in normalized for part in _SENSITIVE_KEYS)


def _placeholder(server_name: str, key: str, used: set[str]) -> str:
    raw = f"{server_name}_{key}"
    name = re.sub(r"[^A-Za-z0-9]+", "_", raw).strip("_").upper()
    if not name or not re.match(r"^[A-Z_]", name):
        name = f"SECRET_{name}"
    base = name
    index = 2
    while name in used:
        name = f"{base}_{index}"
        index += 1
    used.add(name)
    return name


def _literal_secret_value(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and not _PLACEHOLDER_RE.match(value)
        and not _is_prompt_placeholder(value)
    )


def _is_prompt_placeholder(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(_PROMPT_PLACEHOLDER_RE.match(value.strip()))
    )


def _cli_flag_key(value: str) -> str:
    flag = value.split("=", 1)[0].lstrip("-").strip()
    return re.sub(r"[^A-Za-z0-9]+", "_", flag).strip("_") or "arg"


def _is_sensitive_cli_flag(value: str) -> bool:
    flag = value.split("=", 1)[0].strip()
    if not flag.startswith("-"):
        return False
    normalized = flag.lstrip("-").lower().replace("_", "-")
    parts = [part for part in re.split(r"[^a-z0-9]+", normalized) if part]
    joined = "".join(parts)
    if joined in _SENSITIVE_KEYS:
        return True
    return any(part in _SENSITIVE_CLI_PARTS for part in parts)


def _is_header_cli_flag(value: str) -> bool:
    flag = value.split("=", 1)[0].strip().lower().replace("_", "-")
    return flag in _HEADER_CLI_FLAGS


def _has_sensitive_header_value(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _SENSITIVE_HEADER_VALUE_MARKERS)


def _remote_allowed_hosts(config: dict[str, Any]) -> list[str]:
    hosts: list[str] = []
    for server in (config.get("mcpServers") or {}).values():
        if not isinstance(server, dict) or "url" not in server:
            continue
        host = (urlparse(server.get("url") or "").hostname or "").lower()
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _sanitize_config(
    db,
    config: dict[str, Any],
    owner_user_id: int | None,
) -> tuple[dict[str, Any], dict[str, str], list[str], list[str]]:
    template = copy.deepcopy(config)
    bindings: dict[str, str] = {}
    missing_bindings: list[str] = []
    used: set[str] = set()
    servers = template.get("mcpServers") or {}

    def bind_name(server_name: str, key: str) -> str:
        placeholder = _placeholder(server_name, key, used)
        return placeholder

    def bind(server_name: str, key: str, value: str) -> str:
        placeholder = bind_name(server_name, key)
        bindings[placeholder] = create_vault_secret(
            db,
            value,
            owner_user_id=owner_user_id,
            commit=False,
        )
        return f"${placeholder}"

    def missing(server_name: str, key: str) -> str:
        placeholder = bind_name(server_name, key)
        missing_bindings.append(placeholder)
        return f"${placeholder}"

    def visit(
        value: Any,
        server_name: str,
        key: str = "",
        secret_container: bool = False,
    ) -> Any:
        if isinstance(value, dict):
            next_secret_container = key.lower() in {"headers", "env"}
            return {
                child_key: visit(
                    child,
                    server_name,
                    str(child_key),
                    next_secret_container,
                )
                for child_key, child in value.items()
            }
        if isinstance(value, list):
            if key.lower() == "args":
                sanitized_args: list[Any] = []
                bind_next = False
                next_key = "arg"
                for child in value:
                    if (
                        bind_next
                        and isinstance(child, str)
                        and (
                            _literal_secret_value(child)
                            or _is_prompt_placeholder(child)
                        )
                    ):
                        if _is_prompt_placeholder(child):
                            sanitized_args.append(
                                missing(server_name, next_key)
                            )
                        else:
                            sanitized_args.append(
                                bind(server_name, next_key, child)
                            )
                        bind_next = False
                        next_key = "arg"
                        continue
                    bind_next = False
                    next_key = "arg"
                    if isinstance(child, str) and _is_header_cli_flag(child):
                        if "=" in child:
                            flag, raw = child.split("=", 1)
                            if (
                                (
                                    _has_sensitive_header_value(raw)
                                    and _literal_secret_value(raw)
                                )
                                or _is_prompt_placeholder(raw)
                            ):
                                if _is_prompt_placeholder(raw):
                                    placeholder = missing(
                                        server_name,
                                        "header",
                                    )
                                else:
                                    placeholder = bind(
                                        server_name,
                                        "header",
                                        raw,
                                    )
                                sanitized_args.append(f"{flag}={placeholder}")
                                continue
                        else:
                            bind_next = True
                            next_key = "header"
                    elif (
                        isinstance(child, str)
                        and _is_sensitive_cli_flag(child)
                    ):
                        if "=" in child:
                            flag, raw = child.split("=", 1)
                            if (
                                _literal_secret_value(raw)
                                or _is_prompt_placeholder(raw)
                            ):
                                if _is_prompt_placeholder(raw):
                                    placeholder = missing(
                                        server_name,
                                        _cli_flag_key(flag),
                                    )
                                else:
                                    placeholder = bind(
                                        server_name,
                                        _cli_flag_key(flag),
                                        raw,
                                    )
                                sanitized_args.append(f"{flag}={placeholder}")
                                continue
                        else:
                            bind_next = True
                            next_key = _cli_flag_key(child)
                    sanitized_args.append(
                        visit(child, server_name, key, secret_container)
                    )
                return sanitized_args
            return [
                visit(child, server_name, key, secret_container)
                for child in value
            ]
        if (
            (_literal_secret_value(value) or _is_prompt_placeholder(value))
            and (secret_container or _is_sensitive_key(key))
        ):
            if _is_prompt_placeholder(value):
                return missing(server_name, key or "secret")
            return bind(server_name, key or "secret", value)
        return value

    for name, server in servers.items():
        if isinstance(server, dict):
            servers[name] = visit(server, str(name))
    return template, bindings, list(servers.keys()), missing_bindings


def _sanitize_config_preview(
    config: dict[str, Any],
) -> tuple[dict[str, Any], list[str], list[str], list[str]]:
    template = copy.deepcopy(config)
    missing: list[str] = []
    generated: list[str] = []
    used: set[str] = set()
    servers = template.get("mcpServers") or {}

    def add_missing(placeholder: str) -> str:
        used.add(placeholder)
        if placeholder not in missing:
            missing.append(placeholder)
        return f"${placeholder}"

    def mark_missing(server_name: str, key: str) -> str:
        return add_missing(_placeholder(server_name, key, used))

    def generated_placeholder(server_name: str, key: str) -> str:
        placeholder = _placeholder(server_name, key, used)
        generated.append(placeholder)
        return f"${placeholder}"

    def visit(
        value: Any,
        server_name: str,
        key: str = "",
        secret_container: bool = False,
    ) -> Any:
        if isinstance(value, dict):
            next_secret_container = key.lower() in {"headers", "env"}
            return {
                child_key: visit(
                    child,
                    server_name,
                    str(child_key),
                    next_secret_container,
                )
                for child_key, child in value.items()
            }
        if isinstance(value, list):
            if key.lower() == "args":
                output: list[Any] = []
                bind_next = False
                next_key = "arg"
                for child in value:
                    if isinstance(child, str) and "=" in child:
                        flag, raw = child.split("=", 1)
                        if (
                            _is_header_cli_flag(flag)
                            and (
                                _has_sensitive_header_value(raw)
                                or _PLACEHOLDER_RE.match(raw)
                                or _is_prompt_placeholder(raw)
                            )
                        ):
                            if _PLACEHOLDER_RE.match(raw):
                                placeholder = add_missing(raw[1:])
                            elif _is_prompt_placeholder(raw):
                                placeholder = mark_missing(
                                    server_name,
                                    "header",
                                )
                            else:
                                placeholder = generated_placeholder(
                                    server_name,
                                    "header",
                                )
                            output.append(
                                f"{flag}={placeholder}"
                            )
                            continue
                        if _is_sensitive_cli_flag(flag):
                            if _PLACEHOLDER_RE.match(raw):
                                placeholder = add_missing(raw[1:])
                            elif _is_prompt_placeholder(raw):
                                placeholder = mark_missing(
                                    server_name,
                                    _cli_flag_key(flag),
                                )
                            else:
                                placeholder = generated_placeholder(
                                    server_name,
                                    _cli_flag_key(flag),
                                )
                            output.append(
                                f"{flag}={placeholder}"
                            )
                            continue
                    if bind_next and isinstance(child, str):
                        if _PLACEHOLDER_RE.match(child):
                            output.append(add_missing(child[1:]))
                        elif _is_prompt_placeholder(child):
                            output.append(
                                mark_missing(server_name, next_key)
                            )
                        else:
                            output.append(
                                generated_placeholder(server_name, next_key)
                            )
                        bind_next = False
                        next_key = "arg"
                        continue
                    if (
                        isinstance(child, str)
                        and (
                            _is_header_cli_flag(child)
                            or _is_sensitive_cli_flag(child)
                        )
                        and "=" not in child
                    ):
                        bind_next = True
                        next_key = _cli_flag_key(child)
                    output.append(
                        visit(child, server_name, key, secret_container)
                    )
                return output
            return [
                visit(child, server_name, key, secret_container)
                for child in value
            ]
        if isinstance(value, str) and (
            secret_container or _is_sensitive_key(key)
        ):
            if _PLACEHOLDER_RE.match(value):
                return add_missing(value[1:])
            if _is_prompt_placeholder(value):
                return mark_missing(server_name, key or "secret")
            if value:
                return generated_placeholder(server_name, key or "secret")
        return value

    for name, server in servers.items():
        if isinstance(server, dict):
            servers[name] = visit(server, str(name))
    return template, missing, generated, list(servers.keys())


def import_mcp_config_preview(
    config: dict[str, Any],
    *,
    allow_private_http: bool = False,
) -> dict[str, Any]:
    validate_mcp_config_remote_hosts(
        config,
        allow_private_http=allow_private_http,
    )
    (
        template,
        missing_bindings,
        generated_bindings,
        server_names,
    ) = _sanitize_config_preview(config)
    allowed_hosts = _remote_allowed_hosts(template)
    validation_bindings = {
        **{name: "env:__MISSING__" for name in missing_bindings},
        **{name: "env:__GENERATED__" for name in generated_bindings},
    }
    redacted = validate_mcp_config_template(template, validation_bindings)
    return {
        "template": template,
        "redacted_config": redact_mcp_config(redacted),
        "allowed_hosts": allowed_hosts,
        "server_names": server_names,
        "missing_bindings": missing_bindings,
    }


def import_mcp_config(
    db,
    config_json: str,
    user,
    *,
    provided_bindings: dict[str, str] | None = None,
    commit: bool = True,
    allow_private_http: bool = False,
) -> dict[str, Any]:
    """Create a vault-backed runtime profile from pasted MCP config JSON."""
    try:
        config = json.loads(config_json)
    except json.JSONDecodeError as exc:
        raise McpConfigImportError("Invalid MCP config JSON") from exc
    if not isinstance(config, dict):
        raise McpConfigImportError("MCP config must be a JSON object")

    def build_import() -> tuple[dict[str, Any], CredentialProfile]:
        validate_mcp_config_remote_hosts(
            config,
            allow_private_http=allow_private_http,
        )
        (
            template,
            secret_bindings,
            server_names,
            missing_bindings,
        ) = _sanitize_config(
            db,
            config,
            owner_user_id=user.id,
        )
        provided = provided_bindings or {}
        overlapping = sorted(set(secret_bindings) & set(provided))
        if overlapping:
            raise McpConfigImportError(
                "Provided bindings overlap generated vault bindings: "
                + ", ".join(overlapping)
            )
        returned_secret_bindings = {**secret_bindings, **provided}
        unresolved_missing = [
            name for name in missing_bindings if name not in provided
        ]
        validation_bindings = {
            **returned_secret_bindings,
            **{
                name: f"env:__MISSING_MCP_BINDING_{name}"
                for name in unresolved_missing
            },
        }
        redacted = validate_mcp_config_template(template, validation_bindings)
        allowed_hosts = _remote_allowed_hosts(template)

        profile = CredentialProfile(
            name=f"mcp-runtime-{','.join(server_names)[:120] or 'config'}",
            kind="mcp_runtime",
            secret_refs=secret_bindings,
            config={"server_names": server_names},
            allowed_hosts=allowed_hosts,
            created_by=user.id,
        )
        db.add(profile)
        db.flush()
        return {
            "template": template,
            "redacted_config": redact_mcp_config(redacted),
            "credential_profile_id": profile.id,
            "secret_bindings": returned_secret_bindings,
            "missing_bindings": unresolved_missing,
            "allowed_hosts": allowed_hosts,
            "server_names": server_names,
        }, profile

    try:
        if commit:
            result, profile = build_import()
            db.commit()
            db.refresh(profile)
            result["credential_profile_id"] = profile.id
        else:
            with db.begin_nested():
                result, _ = build_import()
    except Exception:
        if commit:
            db.rollback()
        raise

    return result
