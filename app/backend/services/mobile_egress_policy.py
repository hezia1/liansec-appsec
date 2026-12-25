"""Forced-egress destination policy for mobile resolver traffic."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass


@dataclass(frozen=True)
class AllowedDestination:
    host: str
    port: int
    connect_host: str
    connect_port: int
    sockaddr: tuple


_METADATA_IPS = {
    "100.100.100.200",
    "169.254.169.253",
    "169.254.169.254",
}


def _normalize_host(host: str) -> str:
    normalized = host.strip().lower().rstrip(".")
    if normalized.startswith("[") and normalized.endswith("]"):
        return normalized[1:-1]
    return normalized


def _is_blocked_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return (
        value in _METADATA_IPS
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
    )


def parse_allowed_hosts(value: str) -> dict[str, set[int]]:
    """Parse comma-separated ``host:port`` entries into an allowlist map."""

    allowed: dict[str, set[int]] = {}
    for raw_item in value.split(","):
        item = raw_item.strip()
        if not item:
            continue
        host, separator, port_text = item.rpartition(":")
        if not separator or not host or not port_text.isdigit():
            continue
        port = int(port_text)
        if port < 1 or port > 65535:
            continue
        normalized = _normalize_host(host)
        if normalized:
            allowed.setdefault(normalized, set()).add(port)
    return allowed


def resolve_allowed_destination(
    host: str,
    port: int,
    allowed_hosts: dict[str, set[int]],
) -> AllowedDestination | None:
    """Resolve and vet an allowlisted host before a proxy opens a socket."""

    if port < 1 or port > 65535:
        return None

    normalized = _normalize_host(host)
    if not normalized or _is_blocked_ip(normalized):
        return None

    allowed_ports = allowed_hosts.get(normalized)
    if not allowed_ports or port not in allowed_ports:
        return None

    try:
        results = socket.getaddrinfo(normalized, port, type=socket.SOCK_STREAM)
    except OSError:
        return None

    for _family, _socktype, _proto, _canonname, sockaddr in results:
        resolved_ip = str(sockaddr[0])
        if _is_blocked_ip(resolved_ip):
            continue
        return AllowedDestination(
            host=normalized,
            port=port,
            connect_host=resolved_ip,
            connect_port=port,
            sockaddr=sockaddr,
        )
    return None


def is_allowed_destination(
    host: str,
    port: int,
    allowed_hosts: dict[str, set[int]],
) -> bool:
    return resolve_allowed_destination(host, port, allowed_hosts) is not None


def proxy_connect_target(
    authority: str,
    allowed_hosts: dict[str, set[int]],
) -> tuple[str, int] | None:
    """Return the vetted CONNECT target as ``(resolved_ip, port)``."""

    if "://" in authority or "/" in authority:
        return None
    host, separator, port_text = authority.rpartition(":")
    if not separator or not host or not port_text.isdigit():
        return None
    resolved = resolve_allowed_destination(host, int(port_text), allowed_hosts)
    if resolved is None:
        return None
    return (resolved.connect_host, resolved.connect_port)
