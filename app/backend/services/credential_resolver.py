"""Credential reference resolution with redaction and host allowlists."""

from __future__ import annotations

import copy
import ipaddress
import os
import re
import socket
from typing import Any
from urllib.parse import urlparse

from backend.core.config import get_setting


class CredentialResolutionError(Exception):
    """Raised when a credential reference cannot be safely resolved."""


_SECRET_PLACEHOLDER_RE = re.compile(r"\$([A-Z_][A-Z0-9_]*)")
_SECRET_PLACEHOLDER_ONLY_RE = re.compile(r"^\$[A-Z_][A-Z0-9_]*$")
_LITERAL_PLACEHOLDER_RE = re.compile(r"^<\s*请填写\s*:[^>]+>$")
_HOSTNAME_RE = re.compile(r"^[a-z0-9.-]+$")
_ALLOWED_HOSTNAME_RE = re.compile(r"^(\*\.)?[a-z0-9.-]+$")
_BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
}


def redact_value(value: str | None) -> str:
    """Return only whether a secret-like value is present."""
    if not value:
        return ""
    return "***"


def host_allowed(host: str, allowed_hosts: list[str] | None) -> bool:
    """Return whether host matches an exact or wildcard allowlist entry.

    Empty allowlists default deny.
    """
    if not host or not allowed_hosts:
        return False

    normalized_host = host.strip().lower().rstrip(".")
    if not normalized_host or any(c in normalized_host for c in "://#@?"):
        return False
    if any(c in normalized_host for c in "/\\:"):
        return False
    if not _HOSTNAME_RE.match(normalized_host):
        return False

    for allowed in allowed_hosts:
        normalized_allowed = (allowed or "").strip().lower().rstrip(".")
        if not normalized_allowed or any(
            c in normalized_allowed for c in "://#@?"
        ):
            continue
        if any(c in normalized_allowed for c in "/\\:"):
            continue
        if not _ALLOWED_HOSTNAME_RE.match(normalized_allowed):
            continue
        if normalized_allowed.startswith("*."):
            suffix = normalized_allowed[1:]
            if (
                normalized_host.endswith(suffix)
                and normalized_host != suffix[1:]
            ):
                return True
        elif normalized_host == normalized_allowed:
            return True
    return False


def host_from_url(url: str) -> str:
    """Extract a hostname from a URL."""
    if not url:
        return ""
    parsed = urlparse(url)
    return (parsed.hostname or "").lower()


def _host_from_git_like_value(value: str) -> str:
    if "://" in value:
        return host_from_url(value)
    if "@" in value and ":" in value:
        return value.split("@", 1)[1].split(":", 1)[0].strip("[]").lower()
    return value.strip("[]").lower()


def is_private_or_local_host(host: str) -> bool:
    """Return True for loopback, private, link-local, or local metadata hosts."""
    normalized = (host or "").strip().strip("[]").lower().rstrip(".")
    if not normalized:
        return True
    if (
        normalized in _BLOCKED_HOSTNAMES
        or normalized.endswith(".localhost")
        or normalized.endswith(".local")
    ):
        return True
    try:
        ip = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def ensure_remote_host_safe(url_or_host: str) -> None:
    """Block obvious local/private remote targets before any network access."""
    host = _host_from_git_like_value(url_or_host)
    if is_private_or_local_host(host):
        raise CredentialResolutionError(
            "Remote host is not allowed for Agent Scan"
        )


def _resolve_host_ips(host: str) -> list[str]:
    """Resolve a hostname to IP strings for remote target policy checks."""
    records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for record in records:
        sockaddr = record[4]
        if not sockaddr:
            continue
        ip = str(sockaddr[0])
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    return ips


def _validate_remote_ip_policy(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_http: bool,
) -> None:
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_reserved
        or ip.is_multicast
    ):
        raise CredentialResolutionError(
            "Remote MCP host is not allowed for Agent Scan"
        )
    if ip.is_private and not allow_private_http:
        raise CredentialResolutionError(
            "Remote MCP host is not allowed for Agent Scan"
        )


def ensure_remote_http_url_safe(
    url: str,
    *,
    allowed_hosts: list[str] | None = None,
    allow_private_http: bool = False,
) -> None:
    """Validate a remote MCP HTTP/S URL before any network access."""
    parsed = urlparse(url or "")
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if scheme not in {"http", "https"} or not host:
        raise CredentialResolutionError(
            "Remote MCP URL must use http or https"
        )
    if allowed_hosts is not None and not host_allowed(host, allowed_hosts):
        raise CredentialResolutionError(
            "Remote MCP host is not allowed for Agent Scan"
        )
    if (
        host in _BLOCKED_HOSTNAMES
        or host.endswith(".localhost")
        or host.endswith(".local")
    ):
        raise CredentialResolutionError(
            "Remote MCP host is not allowed for Agent Scan"
        )
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ensure_remote_host_safe(host)
        try:
            resolved_ips = _resolve_host_ips(host)
        except OSError as exc:
            raise CredentialResolutionError(
                f"Remote MCP host could not be resolved: {host}"
            ) from exc
        if not resolved_ips:
            raise CredentialResolutionError(
                f"Remote MCP host could not be resolved: {host}"
            )
        for resolved_ip in resolved_ips:
            try:
                parsed_ip = ipaddress.ip_address(resolved_ip)
            except ValueError as exc:
                raise CredentialResolutionError(
                    f"Remote MCP host could not be resolved: {host}"
                ) from exc
            _validate_remote_ip_policy(
                parsed_ip,
                allow_private_http=allow_private_http,
            )
        return
    _validate_remote_ip_policy(ip, allow_private_http=allow_private_http)


def resolve_secret_ref(
    secret_ref: str,
    *,
    db=None,
    requester_user_id: int | None = None,
) -> str:
    """Resolve a supported secret reference without logging or redacting it."""
    if not secret_ref or ":" not in secret_ref:
        raise CredentialResolutionError(
            "Unsupported credential secret reference"
        )

    ref_type, key = secret_ref.split(":", 1)
    key = key.strip()
    if not key:
        raise CredentialResolutionError(
            "Credential secret reference key is empty"
        )

    if ref_type == "vault":
        if db is None:
            raise CredentialResolutionError(
                "Vault secret resolution requires database context"
            )
        from backend.services.agent_scan_vault import (
            AgentScanVaultError,
            resolve_vault_secret,
        )

        try:
            return resolve_vault_secret(
                db,
                secret_ref,
                requester_user_id=requester_user_id,
            )
        except AgentScanVaultError as exc:
            raise CredentialResolutionError(str(exc)) from exc

    if ref_type == "env":
        value = os.environ.get(key)
    elif ref_type == "setting":
        value = get_setting(key, "")
    else:
        raise CredentialResolutionError(
            "Unsupported credential secret reference"
        )

    if not value:
        raise CredentialResolutionError(
            "Credential secret is unavailable"
        )
    return value


def resolve_template(
    data: dict[str, Any],
    secret_bindings: dict[str, str],
    *,
    db=None,
    requester_user_id: int | None = None,
) -> dict[str, Any]:
    """Substitute $NAME placeholders in a nested template using secret refs."""
    resolved = copy.deepcopy(data)

    def visit(value: Any) -> Any:
        if isinstance(value, str):
            stripped = value.strip()
            if _LITERAL_PLACEHOLDER_RE.match(stripped):
                raise CredentialResolutionError(
                    "Literal placeholder values are not allowed"
                )

            def replace(match: re.Match[str]) -> str:
                name = match.group(1)
                secret_ref = secret_bindings.get(name)
                if not secret_ref:
                    raise CredentialResolutionError(
                        f"Missing secret binding for {name}"
                    )
                return resolve_secret_ref(
                    secret_ref,
                    db=db,
                    requester_user_id=requester_user_id,
                )

            return _SECRET_PLACEHOLDER_RE.sub(replace, value)

        if isinstance(value, dict):
            return {k: visit(v) for k, v in value.items()}
        if isinstance(value, list):
            return [visit(v) for v in value]
        return value

    return visit(resolved)


def redact_template(data: dict[str, Any]) -> dict[str, Any]:
    """Redact literal string values while preserving placeholders."""
    redacted = copy.deepcopy(data)

    def visit(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: visit(v) for k, v in value.items()}
        if isinstance(value, list):
            return [visit(item) for item in value]
        if isinstance(value, str):
            if _SECRET_PLACEHOLDER_ONLY_RE.match(value):
                return value
            return redact_value(value)
        return value

    return visit(redacted)
