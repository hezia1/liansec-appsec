"""Mobile private registry discovery helpers."""

from __future__ import annotations

import json
import re
import ipaddress
from base64 import b64encode
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit, urlunsplit

import requests

from backend.core.config import get_setting
from backend.services.credential_resolver import (
    CredentialResolutionError,
    ensure_remote_http_url_safe,
    host_allowed,
)
from backend.services.package_credential_resolver import (
    AuthContext,
    PackageCredential,
    PackageCredentialContext,
    augment_context_with_mobile_registry_credentials,
    find_auth_for_url,
    redact_package_secret_payload,
)

_URL_RE = re.compile(r"https?://[^\s\"'<>),]+")
_SWIFTPM_PACKAGE_URL_RE = re.compile(
    r"\.package\s*\(\s*(?:name\s*:\s*[\"'][^\"']+[\"']\s*,\s*)?"
    r"url\s*:\s*[\"']([^\"']+)[\"']",
    re.S,
)
_CARTHAGE_BINARY_RE = re.compile(r"^\s*binary\s+[\"']([^\"']+)[\"']", re.M)
_CARTHAGE_GIT_RE = re.compile(r"^\s*git\s+[\"']([^\"']+)[\"']", re.M)
_CARTHAGE_GITHUB_RE = re.compile(
    r"^\s*github\s+[\"']([^/\"']+)/([^\"']+)[\"']",
    re.M,
)
_POD_SOURCE_RE = re.compile(
    r"(?:source|:http)\s*=>?\s*[\"']([^\"']+)[\"']"
    r"|source\s+[\"']([^\"']+)[\"']"
)
_POD_GIT_RE = re.compile(r":git\s*=>?\s*[\"']([^\"']+)[\"']")
_JSON_URL_KEYS = frozenset({"resolved", "registry", "registryUrl", "url"})
_NETRC_FILE_NAMES = frozenset({".netrc", "_netrc"})
_SKIP_DIRS = frozenset(
    {
        ".build",
        ".git",
        ".gradle",
        "__pycache__",
        "build",
        "Carthage",
        "DerivedData",
        "dist",
        "node_modules",
        "Pods",
        "target",
        "vendor",
    }
)


@dataclass(frozen=True)
class MobileRegistryCandidate:
    ecosystem: str
    url: str
    source_file: str
    source: str = "project_file"
    kind: str = "http"


def discover_mobile_registry_candidates(
    workspace_dir: str,
) -> list[MobileRegistryCandidate]:
    """Discover mobile registry and source URLs from project files only."""

    root = Path(workspace_dir).resolve()
    candidates: list[MobileRegistryCandidate] = []
    seen: set[tuple[str, str, str]] = set()

    _discover_swiftpm(root, candidates, seen)
    _discover_cocoapods(root, candidates, seen)
    _discover_carthage(root, candidates, seen)
    _discover_ohpm(root, candidates, seen)

    return candidates


def discover_mobile_registry_credential_entries(
    workspace_dir: str,
) -> list[dict[str, str]]:
    """Discover mobile registry credentials from project-local config files."""

    root = Path(workspace_dir).resolve()
    entries: list[dict[str, str]] = []
    for path in _iter_project_files(root, {".ohpmrc"}):
        parsed_entries = _parse_key_value_lines(_read_text(path))
        registry_url = next(
            (
                value.strip()
                for key, value in parsed_entries
                if key.strip() == "registry"
            ),
            "",
        )
        for key, value in parsed_entries:
            key = key.strip()
            if not key.startswith("//") or not key.endswith(":_authToken"):
                continue
            entries.append(
                {
                    "ecosystem": "ohpm",
                    "url": registry_url or _ohpm_auth_key_to_url(key),
                    "source_file": str(path),
                    "kind": "http",
                    "auth_type": "bearer",
                    "secret": value.strip(),
                }
            )
    return entries


def augment_mobile_credential_context(
    context: PackageCredentialContext | None,
    candidates: list[MobileRegistryCandidate],
    credential_entries: list[dict[str, str]] | None = None,
) -> PackageCredentialContext:
    """Augment package credentials with mobile candidate URL credentials."""

    entries = [
        {
            "ecosystem": candidate.ecosystem,
            "url": candidate.url,
            "source_file": candidate.source_file,
            "source": candidate.source,
            "kind": candidate.kind,
        }
        for candidate in candidates
        if _url_is_parseable(candidate.url)
    ]
    entries.extend(credential_entries or [])
    return augment_context_with_mobile_registry_credentials(context, entries)


def resolve_mobile_auth(
    context: PackageCredentialContext | None,
    candidate: MobileRegistryCandidate,
) -> AuthContext | None:
    """Resolve auth for a mobile registry using explicit fallback order."""

    if context is None:
        return None

    auth = find_auth_for_url(context, candidate.ecosystem, candidate.url)
    if auth is not None:
        return auth

    if candidate.kind == "git":
        auth = find_auth_for_url(context, "git", candidate.url)
        if auth is not None:
            return auth

    return _generic_netrc_host_auth(context, candidate)


def probe_mobile_registries(
    candidates: list[MobileRegistryCandidate],
    context: PackageCredentialContext | None,
    credential_entries: list[dict[str, str]] | None = None,
) -> dict[str, object]:
    """Safely probe discovered mobile HTTP registries with redacted output."""

    enabled = _setting_bool("sca_mobile_registry_probe_enabled", True)
    max_urls = _setting_int("sca_mobile_registry_probe_max_urls", 20)
    timeout = max(1, _setting_int("sca_mobile_registry_probe_timeout", 5))
    allowed_hosts = _allowed_hosts()
    allow_private = _setting_bool(
        "sca_mobile_registry_probe_allow_private",
        False,
    )
    result: dict[str, object] = {
        "enabled": enabled,
        "candidate_count": len(candidates),
        "probed_count": 0,
        "blocked_count": 0,
        "failed_count": 0,
        "authenticated_count": 0,
        "results": [],
        "partial_reasons": [],
    }
    if not enabled:
        result["partial_reasons"] = ["probe_disabled"]
        return result

    probe_context = augment_mobile_credential_context(
        context,
        candidates,
        credential_entries=credential_entries,
    )
    results: list[dict[str, object]] = []
    partial_reasons: list[str] = []
    blocked_count = 0
    probed_count = 0
    failed_count = 0
    authenticated_count = 0

    for candidate in candidates[:max_urls]:
        if not _url_is_parseable(candidate.url):
            parts = _safe_url_parts(candidate.url)
            blocked_count += 1
            partial_reasons.append("probe_skipped_invalid_url")
            entry = _probe_result_entry(candidate, parts)
            entry.update({"status": "blocked"})
            results.append(entry)
            continue
        parts = _safe_url_parts(candidate.url)
        if parts["scheme"] not in {"http", "https"}:
            partial_reasons.append("probe_skipped_non_http_git")
            continue

        entry = _probe_result_entry(candidate, parts)
        if not _private_probe_gate(candidate, allowed_hosts, allow_private):
            blocked_count += 1
            partial_reasons.append("probe_skipped_private_allowlist_required")
            entry.update(
                {
                    "status": "blocked",
                }
            )
            results.append(entry)
            continue

        try:
            safe_url = _probe_url_without_secret(candidate.url)
            ensure_remote_http_url_safe(
                safe_url,
                allowed_hosts=allowed_hosts if allowed_hosts else None,
                allow_private_http=allow_private,
            )
            auth = resolve_mobile_auth(probe_context, candidate)
            headers = auth.headers if auth else {}
            if auth:
                authenticated_count += 1
                entry.update(
                    {
                        "auth_source": auth.source,
                        "auth_type": auth.auth_type,
                    }
                )
            response = _probe_one(safe_url, headers, timeout)
            probed_count += 1
            entry.update(
                {
                    "status": (
                        "reachable"
                        if response.status_code < 500
                        else "http_error"
                    ),
                    "http_status": response.status_code,
                }
            )
        except CredentialResolutionError:
            blocked_count += 1
            entry.update(
                {
                    "status": "blocked",
                }
            )
        except (requests.RequestException, ValueError):
            failed_count += 1
            entry.update(
                {
                    "status": "failed",
                }
            )
        results.append(entry)

    if len(candidates) > max_urls:
        partial_reasons.append("probe_max_urls_reached")

    result["probed_count"] = probed_count
    result["blocked_count"] = blocked_count
    result["failed_count"] = failed_count
    result["authenticated_count"] = authenticated_count
    result["results"] = results
    result["partial_reasons"] = sorted(set(partial_reasons))
    return result


def _setting_bool(key: str, default: bool) -> bool:
    value = str(get_setting(key, str(default).lower())).strip().lower()
    return value in {"1", "true", "yes", "on"}


def _setting_int(key: str, default: int) -> int:
    try:
        return max(0, int(str(get_setting(key, str(default))).strip()))
    except (TypeError, ValueError):
        return default


def _allowed_hosts() -> list[str]:
    raw = str(get_setting("sca_mobile_registry_probe_allowed_hosts", "") or "")
    return [part.strip().lower() for part in raw.split(",") if part.strip()]


def _safe_url_parts(url: str) -> dict[str, str]:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return {
            "scheme": "",
            "url_host": "",
            "url_path": "/",
        }
    return {
        "scheme": (parsed.scheme or "").lower(),
        "url_host": (parsed.hostname or "").lower(),
        "url_path": parsed.path or "/",
    }


def _url_is_parseable(url: str) -> bool:
    try:
        urlsplit(url)
    except ValueError:
        return False
    return True


def _probe_url_without_secret(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise CredentialResolutionError("Invalid mobile registry URL") from exc
    netloc = parsed.hostname or ""
    try:
        port = parsed.port
    except ValueError as exc:
        raise CredentialResolutionError("Invalid mobile registry URL") from exc
    if port:
        netloc = f"{netloc}:{port}"
    return urlunsplit((parsed.scheme, netloc, parsed.path or "/", "", ""))


def _private_probe_gate(
    candidate: MobileRegistryCandidate,
    allowed_hosts: list[str],
    allow_private: bool,
) -> bool:
    try:
        host = (urlsplit(candidate.url).hostname or "").lower()
    except ValueError:
        return False
    if allowed_hosts and not host_allowed(host, allowed_hosts):
        return False
    if _host_requires_private_allowlist(host):
        return bool(allow_private and allowed_hosts)
    if allow_private:
        return bool(allowed_hosts and host_allowed(host, allowed_hosts))
    return True


def _host_requires_private_allowlist(host: str) -> bool:
    if (
        host in {"localhost"}
        or host.endswith(".localhost")
        or host.endswith(".local")
    ):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_private
        or ip.is_unspecified
        or ip.is_reserved
        or ip.is_multicast
    )


def _probe_result_entry(
    candidate: MobileRegistryCandidate,
    parts: dict[str, str],
) -> dict[str, object]:
    return {
        "scheme": parts["scheme"],
        "url_host": parts["url_host"],
        "url_path": parts["url_path"],
        "auth_source": None,
        "auth_type": None,
        "status": "pending",
        "http_status": None,
    }


def _probe_one(
    url: str,
    headers: dict[str, str],
    timeout: int,
) -> requests.Response:
    response = requests.request(
        "HEAD",
        url,
        headers=headers,
        timeout=timeout,
        allow_redirects=False,
    )
    if response.status_code in {405, 501}:
        response = requests.request(
            "GET",
            url,
            headers={**headers, "Range": "bytes=0-0"},
            timeout=timeout,
            allow_redirects=False,
        )
    return response


def _discover_swiftpm(
    root: Path,
    candidates: list[MobileRegistryCandidate],
    seen: set[tuple[str, str, str]],
) -> None:
    swiftpm_files = {"Package.swift", "Package.resolved"}
    for path in _iter_project_files(root, swiftpm_files):
        text = _read_text(path)
        for url in _SWIFTPM_PACKAGE_URL_RE.findall(text):
            _add_candidate(
                candidates,
                seen,
                ecosystem="swiftpm",
                url=url,
                source_file=path,
                kind="git",
            )
        for url in _URL_RE.findall(text):
            _add_candidate(
                candidates,
                seen,
                ecosystem="swiftpm",
                url=url,
                source_file=path,
            )

    for path in _iter_project_files(root, {"registries.json"}):
        if ".swiftpm" not in _relative_parts(root, path):
            continue
        data = _json_loads_lenient(_read_text(path))
        for url in _walk_json_urls(data):
            _add_candidate(
                candidates,
                seen,
                ecosystem="swiftpm",
                url=url,
                source_file=path,
            )


def _discover_cocoapods(
    root: Path,
    candidates: list[MobileRegistryCandidate],
    seen: set[tuple[str, str, str]],
) -> None:
    for path in _iter_project_files(
        root,
        {"Podfile", "Podfile.lock"},
        (".podspec", ".podspec.json"),
    ):
        text = _read_text(path)
        for url in _POD_GIT_RE.findall(text):
            _add_candidate(
                candidates,
                seen,
                ecosystem="cocoapods",
                url=url,
                source_file=path,
                kind="git",
            )
        for match in _POD_SOURCE_RE.findall(text):
            url = next((part for part in match if part), "")
            _add_candidate(
                candidates,
                seen,
                ecosystem="cocoapods",
                url=url,
                source_file=path,
            )
        for url in _URL_RE.findall(text):
            _add_candidate(
                candidates,
                seen,
                ecosystem="cocoapods",
                url=url,
                source_file=path,
            )


def _discover_carthage(
    root: Path,
    candidates: list[MobileRegistryCandidate],
    seen: set[tuple[str, str, str]],
) -> None:
    for path in _iter_project_files(root, {"Cartfile", "Cartfile.resolved"}):
        text = _read_text(path)
        for url in _CARTHAGE_BINARY_RE.findall(text):
            _add_candidate(
                candidates,
                seen,
                ecosystem="carthage",
                url=url,
                source_file=path,
            )
        for url in _CARTHAGE_GIT_RE.findall(text):
            _add_candidate(
                candidates,
                seen,
                ecosystem="carthage",
                url=url,
                source_file=path,
                kind="git",
            )
        for owner, repo in _CARTHAGE_GITHUB_RE.findall(text):
            _add_candidate(
                candidates,
                seen,
                ecosystem="carthage",
                url=f"https://github.com/{owner}/{repo}",
                source_file=path,
                kind="git",
            )


def _discover_ohpm(
    root: Path,
    candidates: list[MobileRegistryCandidate],
    seen: set[tuple[str, str, str]],
) -> None:
    for path in _iter_project_files(
        root,
        {"oh-package.json5", "oh-package-lock.json5", ".ohpmrc"},
    ):
        text = _read_text(path)
        data = _json_loads_lenient(text)
        for url in _walk_json_urls(data):
            _add_candidate(
                candidates,
                seen,
                ecosystem="ohpm",
                url=url,
                source_file=path,
            )
        for url in _URL_RE.findall(text):
            _add_candidate(
                candidates,
                seen,
                ecosystem="ohpm",
                url=url,
                source_file=path,
            )


def _generic_netrc_host_auth(
    context: PackageCredentialContext,
    candidate: MobileRegistryCandidate,
) -> AuthContext | None:
    parsed_candidate = urlsplit(candidate.url)
    if not parsed_candidate.hostname:
        return None

    matches: list[PackageCredential] = []
    for credential in context.credentials:
        if credential.ecosystem != "generic":
            continue
        if credential.source != "project_file":
            continue
        if Path(credential.source_file).name not in _NETRC_FILE_NAMES:
            continue
        parsed_credential = urlsplit(credential.registry_url)
        if not parsed_credential.hostname:
            continue
        credential_host = parsed_credential.hostname.lower()
        candidate_host = parsed_candidate.hostname.lower()
        if credential_host != candidate_host:
            continue
        matches.append(credential)

    if not matches:
        return None

    credential = max(matches, key=lambda item: len(item.registry_url))
    if credential.auth_type != "basic" or credential.username is None:
        return None

    headers = {
        "Authorization": "Basic "
        + b64encode(
            f"{credential.username}:{credential.secret}".encode()
        ).decode()
    }
    event = redact_package_secret_payload(
        {
            "event": "mobile_generic_netrc_host_credential_match",
            "ecosystem": "generic",
            "requested_url": candidate.url,
            "registry_url": credential.registry_url,
            "source": credential.source,
            "source_file": credential.source_file,
            "auth_type": credential.auth_type,
        },
        {credential.secret, f"{credential.username}:{credential.secret}"},
    )
    context.diagnostics.setdefault("events", []).append(event)
    context.diagnostics.setdefault("selected_matches", []).append(event)
    return AuthContext(
        ecosystem="generic",
        registry_url=credential.registry_url,
        source=credential.source,
        auth_type=credential.auth_type,
        username=credential.username,
        secret=credential.secret,
        headers=headers,
        diagnostics=event,
    )


def _iter_project_files(
    root: Path,
    names: set[str],
    suffixes: tuple[str, ...] = (),
) -> Iterable[Path]:
    for path in root.rglob("*"):
        if any(part in _SKIP_DIRS for part in _relative_parts(root, path)):
            continue
        if path.is_file() and (
            path.name in names or path.name.endswith(suffixes)
        ):
            yield path


def _relative_parts(root: Path, path: Path) -> tuple[str, ...]:
    try:
        return path.relative_to(root).parts
    except ValueError:
        return path.parts


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _parse_key_value_lines(text: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")) or "=" not in line:
            continue
        key, value = line.split("=", 1)
        entries.append((key.strip(), value.strip().strip("\"'")))
    return entries


def _ohpm_auth_key_to_url(key: str) -> str:
    host_path = key.removeprefix("//").removesuffix(":_authToken")
    return f"https://{host_path.strip('/')}"


def _candidate_kind(url: str) -> str:
    if url.startswith(("git@", "ssh://")) or url.endswith(".git"):
        return "git"
    return "http"


def _add_candidate(
    candidates: list[MobileRegistryCandidate],
    seen: set[tuple[str, str, str]],
    *,
    ecosystem: str,
    url: str,
    source_file: Path,
    kind: str | None = None,
) -> None:
    cleaned = url.strip().rstrip(",")
    if not cleaned:
        return

    source_file_str = str(source_file)
    key = (ecosystem, cleaned, source_file_str)
    if key in seen:
        return

    seen.add(key)
    candidates.append(
        MobileRegistryCandidate(
            ecosystem=ecosystem,
            url=cleaned,
            source_file=source_file_str,
            kind=kind or _candidate_kind(cleaned),
        )
    )


def _json_loads_lenient(text: str):
    stripped = _strip_json5_comments(text)
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return None


def _strip_json5_comments(text: str) -> str:
    output: list[str] = []
    in_string = False
    quote = ""
    escaped = False
    i = 0
    while i < len(text):
        char = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_string:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                in_string = False
            i += 1
            continue

        if char in {'"', "'"}:
            in_string = True
            quote = char
            output.append(char)
            i += 1
            continue

        if char == "/" and nxt == "/":
            while i < len(text) and text[i] not in "\r\n":
                i += 1
            continue

        if char == "/" and nxt == "*":
            i += 2
            while i + 1 < len(text) and not (
                text[i] == "*" and text[i + 1] == "/"
            ):
                i += 1
            i += 2
            continue

        output.append(char)
        i += 1

    return "".join(output)


def _walk_json_urls(value) -> Iterable[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _JSON_URL_KEYS and isinstance(item, str):
                yield item
            yield from _walk_json_urls(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_json_urls(item)
