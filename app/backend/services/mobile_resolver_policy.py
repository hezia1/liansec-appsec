"""Policy helpers for mobile resolver network and credential use."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, TYPE_CHECKING
from urllib.parse import urlparse

if TYPE_CHECKING:
    from backend.services.package_credential_resolver import PackageCredentialContext


@dataclass(frozen=True)
class MobileResolverCommand:
    ecosystem: str
    name: str


@dataclass(frozen=True)
class MobileResolverPolicy:
    allowed_destinations: dict[str, set[int]] = field(default_factory=dict)
    has_package_credentials: bool = False


_CREDENTIAL_ALLOWED_COMMANDS = {
    ("cocoapods", "podspec_metadata_fetch"),
    ("swiftpm", "git_metadata_fetch"),
    ("ohpm", "ohpm_metadata_fetch"),
}
_CREDENTIAL_ELIGIBLE_ECOSYSTEMS = {
    ecosystem for ecosystem, _name in _CREDENTIAL_ALLOWED_COMMANDS
}
_ALLOWLIST_SOURCE_ECOSYSTEMS = _CREDENTIAL_ELIGIBLE_ECOSYSTEMS | {
    "gradle",
    "maven",
    "maven/gradle",
}


def _host_from_url(url: str) -> str | None:
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
    except ValueError:
        return None
    if not hostname:
        return None
    return hostname.lower()


def _port_from_url(url: str) -> int:
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return 0
    if port:
        return int(port)
    return 80 if parsed.scheme == "http" else 443


def _hosts_from_csv(value: str) -> set[str]:
    return {item.strip().lower() for item in value.split(",") if item.strip()}


def _ecosystem(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip().lower()


def _add_url_destination(destinations: dict[str, set[int]], url: str) -> None:
    host = _host_from_url(url)
    port = _port_from_url(url)
    if host and port:
        destinations.setdefault(host, set()).add(port)


def build_mobile_resolver_policy(
    package_credentials: "PackageCredentialContext | Any | None",
    settings_allowed_hosts: str,
    ecosystem_default_hosts: list[str],
) -> MobileResolverPolicy:
    destinations: dict[str, set[int]] = {}
    for host in _hosts_from_csv(settings_allowed_hosts):
        destinations.setdefault(host, set()).update({80, 443})
    for host in ecosystem_default_hosts:
        if host:
            destinations.setdefault(host.lower(), set()).add(443)

    has_credentials = False
    if package_credentials is not None:
        registries = getattr(package_credentials, "registries", []) or []
        credentials = getattr(package_credentials, "credentials", []) or []
        eligible_credentials = [
            credential
            for credential in credentials
            if _ecosystem(getattr(credential, "ecosystem", None))
            in _CREDENTIAL_ELIGIBLE_ECOSYSTEMS
        ]
        has_credentials = bool(eligible_credentials)
        for registry in registries:
            if (
                _ecosystem(getattr(registry, "ecosystem", None))
                not in _ALLOWLIST_SOURCE_ECOSYSTEMS
            ):
                continue
            _add_url_destination(destinations, getattr(registry, "registry_url", ""))
        for credential in eligible_credentials:
            if (
                _ecosystem(getattr(credential, "ecosystem", None))
                not in _ALLOWLIST_SOURCE_ECOSYSTEMS
            ):
                continue
            _add_url_destination(destinations, getattr(credential, "registry_url", ""))

    return MobileResolverPolicy(
        allowed_destinations=destinations,
        has_package_credentials=has_credentials,
    )


def command_may_receive_credentials(command: MobileResolverCommand) -> bool:
    return (
        _ecosystem(getattr(command, "ecosystem", None)),
        getattr(command, "name", None),
    ) in _CREDENTIAL_ALLOWED_COMMANDS


def credential_eligible_ecosystems() -> set[str]:
    return set(_CREDENTIAL_ELIGIBLE_ECOSYSTEMS)
