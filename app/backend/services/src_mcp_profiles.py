"""SRC MCP credential profile helpers."""

from __future__ import annotations

import copy
import json
from typing import Any
from urllib.parse import urlparse

from backend.agent_scan.mcp_config import (
    normalize_runtime_mcp_config_for_claude,
    redact_mcp_config,
    validate_mcp_config_hosts,
    validate_mcp_config_template,
)
from backend.agent_scan.mcp_import import (
    McpConfigImportError,
    _remote_allowed_hosts,
    _sanitize_config,
    _sanitize_config_preview,
)
from backend.db.models import CredentialProfile, User
from backend.services.credential_resolver import (
    CredentialResolutionError,
    ensure_remote_http_url_safe,
    resolve_template,
)


_MCD_SIDECAR_DEFAULT_URL = "http://127.0.0.1:8765/mcp"
_MCD_SIDECAR_HOSTS = {"127.0.0.1", "localhost"}


class SRCMCPProfileError(ValueError):
    """Raised when an SRC MCP profile request is invalid."""


class SRCMCPProfileAccessError(PermissionError):
    """Raised when a user cannot access an SRC MCP profile."""


def _normalized_server_name(name: str) -> str:
    return str(name or "").strip().lower().replace("_", "-")


def _has_mcd_provider_payload(server: dict[str, Any]) -> bool:
    return isinstance(server.get("mcd_src"), dict)


def _is_mcd_sidecar_server(name: str, server: dict[str, Any]) -> bool:
    return (
        _normalized_server_name(name) in {"mcd-src", "mcd"}
        and _has_mcd_provider_payload(server)
    )


def _is_loopback_sidecar_url(url: str) -> bool:
    parsed = urlparse(str(url or ""))
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    return scheme == "http" and host in _MCD_SIDECAR_HOSTS


def _has_sidecar_token_header(server: dict[str, Any]) -> bool:
    headers = server.get("headers")
    if not isinstance(headers, dict):
        return False
    token = headers.get("X-MCD-SRC-MCP-Token") or headers.get(
        "x-mcd-src-mcp-token"
    )
    if str(token or "").strip():
        return True
    authorization = str(
        headers.get("Authorization") or headers.get("authorization") or ""
    ).strip()
    return authorization.lower().startswith(
        "bearer "
    ) or authorization.startswith("$")


def _is_legacy_mcd_stdio_server(server: dict[str, Any]) -> bool:
    command = str(server.get("command") or "").strip()
    args = server.get("args") if isinstance(server.get("args"), list) else []
    command_line = " ".join([command, *[str(arg) for arg in args]])
    return (
        bool(command)
        and (
            "mcd_src_mcp.py" in command_line
            or "backend.services.mcd_src_mcp" in command_line
        )
    )


def _normalize_mcd_sidecar_config(
    config: dict[str, Any],
) -> dict[str, Any]:
    """Normalize bundled MCD SRC sidecar profiles to loopback HTTP runtime."""
    normalized = copy.deepcopy(config)
    servers = normalized.get("mcpServers")
    if not isinstance(servers, dict):
        return normalized
    for name, server in list(servers.items()):
        if not isinstance(server, dict):
            continue
        if not _is_mcd_sidecar_server(str(name), server):
            continue
        is_legacy_stdio = _is_legacy_mcd_stdio_server(server)
        is_loopback_http = _is_loopback_sidecar_url(
            str(server.get("url") or "")
        )
        if not is_legacy_stdio and not is_loopback_http:
            continue
        if is_legacy_stdio:
            # Direct stdio transport (ADD-Strike compatible): keep command/args/env.
            continue
        if not _has_sidecar_token_header(server):
            raise SRCMCPProfileError(
                "MCD SRC sidecar profile requires Authorization or "
                "X-MCD-SRC-MCP-Token header"
            )
        server.pop("command", None)
        server.pop("args", None)
        server.pop("env", None)
        server["type"] = "streamable-http"
        server["url"] = str(server.get("url") or _MCD_SIDECAR_DEFAULT_URL)
    return normalized


def _validate_src_mcp_remote_hosts(
    config: dict[str, Any],
    *,
    allow_private_http: bool,
    allowed_hosts: list[str] | None = None,
) -> None:
    effective_allowed_hosts = (
        allowed_hosts if allowed_hosts is not None else _remote_allowed_hosts(config)
    )
    for name, server in (config.get("mcpServers") or {}).items():
        if not isinstance(server, dict):
            continue
        url = str(server.get("url") or "").strip()
        if not url:
            continue
        if _is_mcd_sidecar_server(str(name), server) and _is_loopback_sidecar_url(
            url
        ):
            continue
        try:
            ensure_remote_http_url_safe(
                url,
                allowed_hosts=effective_allowed_hosts,
                allow_private_http=allow_private_http,
            )
        except CredentialResolutionError as exc:
            raise ValueError(
                f"MCP server {name} remote host is not allowed"
            ) from exc


def _resolve_src_mcp_config_template(
    config: dict[str, Any],
    secret_bindings: dict[str, str],
    allowed_hosts: list[str] | None = None,
    *,
    db=None,
    requester_user_id: int | None = None,
    allow_private_http: bool = False,
) -> dict[str, Any]:
    """Resolve an SRC MCP template with bundled MCD sidecar loopback support."""
    normalized = _normalize_mcd_sidecar_config(config)
    validate_mcp_config_template(normalized, secret_bindings)
    effective_allowed_hosts = (
        allowed_hosts
        if allowed_hosts is not None
        else _remote_allowed_hosts(normalized)
    )
    validate_mcp_config_hosts(normalized, effective_allowed_hosts)
    _validate_src_mcp_remote_hosts(
        normalized,
        allowed_hosts=effective_allowed_hosts,
        allow_private_http=allow_private_http,
    )
    try:
        resolved = resolve_template(
            normalized,
            secret_bindings,
            db=db,
            requester_user_id=requester_user_id,
        )
        return normalize_runtime_mcp_config_for_claude(resolved)
    except CredentialResolutionError as exc:
        raise ValueError(str(exc)) from exc


def _parse_config_json(config_json: str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(config_json, dict):
        config = config_json
    else:
        try:
            config = json.loads(config_json)
        except json.JSONDecodeError as exc:
            raise SRCMCPProfileError("Invalid MCP config JSON") from exc
    if not isinstance(config, dict):
        raise SRCMCPProfileError("MCP config must be a JSON object")
    return config


def preview_src_mcp_profile(
    config_json: str | dict[str, Any],
    allow_private_http: bool = False,
) -> dict[str, Any]:
    """Return a redacted/vault placeholder preview without persisting."""
    config = _normalize_mcd_sidecar_config(_parse_config_json(config_json))
    try:
        _validate_src_mcp_remote_hosts(
            config,
            allow_private_http=allow_private_http,
        )
        (
            template,
            missing_bindings,
            generated_bindings,
            server_names,
        ) = _sanitize_config_preview(config)
        validation_bindings = {
            **{name: "env:__MISSING__" for name in missing_bindings},
            **{name: "env:__GENERATED__" for name in generated_bindings},
        }
        redacted = validate_mcp_config_template(
            template,
            validation_bindings,
        )
        return {
            "template": template,
            "redacted_config": redact_mcp_config(redacted),
            "allowed_hosts": _remote_allowed_hosts(template),
            "server_names": server_names,
            "missing_bindings": missing_bindings,
        }
    except (McpConfigImportError, ValueError, SRCMCPProfileError) as exc:
        raise SRCMCPProfileError(str(exc)) from exc


def _build_profile_payload(
    db,
    user: User,
    config_json: str | dict[str, Any],
    provided_bindings: dict[str, str] | None,
    allow_private_http: bool,
) -> dict[str, Any]:
    config = _normalize_mcd_sidecar_config(_parse_config_json(config_json))
    try:
        _validate_src_mcp_remote_hosts(
            config,
            allow_private_http=allow_private_http,
        )
        template, secret_bindings, server_names, missing_bindings = (
            _sanitize_config(db, config, owner_user_id=user.id)
        )
        provided = provided_bindings or {}
        overlapping = sorted(set(secret_bindings) & set(provided))
        if overlapping:
            raise SRCMCPProfileError(
                "Provided bindings overlap generated vault bindings: "
                + ", ".join(overlapping)
            )
        unresolved = [
            name for name in missing_bindings if name not in provided
        ]
        if unresolved:
            raise SRCMCPProfileError(
                "Missing MCP secret bindings: " + ", ".join(unresolved)
            )

        secret_refs = {**secret_bindings, **provided}
        redacted = validate_mcp_config_template(template, secret_refs)
        return {
            "template": template,
            "redacted_config": redact_mcp_config(redacted),
            "server_names": server_names,
            "secret_refs": secret_refs,
            "allowed_hosts": _remote_allowed_hosts(template),
        }
    except SRCMCPProfileError:
        raise
    except (McpConfigImportError, ValueError) as exc:
        raise SRCMCPProfileError(str(exc)) from exc


def create_src_mcp_profile(
    db,
    user: User,
    name: str,
    config_json: str | dict[str, Any],
    provided_bindings: dict[str, str] | None = None,
    *,
    admin_shared: bool = False,
    allow_private_http: bool = False,
) -> CredentialProfile:
    """Create a vaulted SRC MCP credential profile."""
    try:
        payload = _build_profile_payload(
            db,
            user,
            config_json,
            provided_bindings,
            allow_private_http,
        )
        profile = CredentialProfile(
            name=name,
            kind="src_mcp",
            secret_refs=payload["secret_refs"],
            config={
                "template": payload["template"],
                "redacted_config": payload["redacted_config"],
                "server_names": payload["server_names"],
                "admin_shared": bool(admin_shared),
            },
            allowed_hosts=payload["allowed_hosts"],
            created_by=user.id,
        )
        db.add(profile)
        db.commit()
        db.refresh(profile)
        return profile
    except Exception:
        db.rollback()
        raise


def update_src_mcp_profile(
    db,
    user: User,
    profile_id: int,
    *,
    name: str | None = None,
    config_json: str | dict[str, Any] | None = None,
    provided_bindings: dict[str, str] | None = None,
    admin_shared: bool | None = None,
    allow_private_http: bool = False,
) -> CredentialProfile:
    """Preserve omitted owned-profile metadata and secret bindings on edit."""
    profile = get_src_mcp_profile_for_use(db, user, profile_id)
    if profile.created_by != user.id:
        raise SRCMCPProfileAccessError("SRC MCP profile update denied")
    try:
        metadata = dict(profile.config or {})
        if config_json is not None:
            parsed = _parse_config_json(config_json)
            def masked(value):
                return value == "***" or (isinstance(value, dict) and any(masked(v) for v in value.values())) or (isinstance(value, list) and any(masked(v) for v in value))
            if masked(parsed):
                raise SRCMCPProfileError("Replace masked MCP values with complete configuration before saving")
            payload = _build_profile_payload(db, user, parsed, provided_bindings, allow_private_http)
            profile.secret_refs = payload["secret_refs"]
            metadata.update(template=payload["template"], redacted_config=payload["redacted_config"], server_names=payload["server_names"])
            profile.allowed_hosts = payload["allowed_hosts"]
        elif provided_bindings is not None:
            raise SRCMCPProfileError("config_json is required when replacing provided_bindings")
        if name is not None:
            profile.name = name
        if admin_shared is not None:
            metadata["admin_shared"] = bool(admin_shared)
        profile.config = metadata
        db.commit()
        db.refresh(profile)
        return profile
    except Exception:
        db.rollback()
        raise


def get_src_mcp_profile_for_use(
    db,
    user: User,
    profile_id: int,
) -> CredentialProfile:
    """Return a usable SRC MCP profile (ownership check removed for writeback).

    平台回写复用共享 SRC MCP profile，不再按 created_by/admin_shared 限制使用；
    仍保留 profile 存在性与 kind 校验。profile 的编辑仍由 update 侧所有权检查控制。
    """
    profile = (
        db.query(CredentialProfile)
        .filter_by(id=profile_id, kind="src_mcp")
        .first()
    )
    if not profile:
        raise SRCMCPProfileAccessError("SRC MCP profile not found")

    return profile


def resolve_src_mcp_runtime_config(
    db,
    user: User,
    profile: CredentialProfile,
    *,
    allow_private_http: bool = False,
) -> dict[str, Any]:
    """Resolve a stored SRC MCP profile into runtime-only MCP config."""
    checked = get_src_mcp_profile_for_use(db, user, profile.id)
    template = (checked.config or {}).get("template")
    if not isinstance(template, dict):
        raise SRCMCPProfileError("SRC MCP profile is missing template config")
    try:
        return _resolve_src_mcp_config_template(
            template,
            checked.secret_refs or {},
            checked.allowed_hosts or [],
            db=db,
            requester_user_id=user.id,
            allow_private_http=allow_private_http,
        )
    except ValueError as exc:
        raise SRCMCPProfileError(str(exc)) from exc


def src_mcp_profile_to_dict(profile: CredentialProfile) -> dict[str, Any]:
    """Serialize profile metadata without secret values."""
    config = profile.config or {}
    return {
        "id": profile.id,
        "name": profile.name,
        "kind": profile.kind,
        "redacted_config": config.get("redacted_config") or {},
        "server_names": config.get("server_names") or [],
        "admin_shared": bool(config.get("admin_shared")),
        "allowed_hosts": profile.allowed_hosts or [],
        "created_by": profile.created_by,
        "created_at": (
            profile.created_at.isoformat() if profile.created_at else None
        ),
        "updated_at": (
            profile.updated_at.isoformat() if profile.updated_at else None
        ),
    }
