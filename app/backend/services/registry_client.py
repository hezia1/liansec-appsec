"""Multi-ecosystem package registry version lookup.

Supports: npm, pypi, maven, go (proxy.golang.org), cargo (crates.io).
Uses synchronous requests + ThreadPoolExecutor for batch queries (Celery-compatible).
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import quote, unquote, urlsplit

import requests

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = 5.0
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass
class VersionInfo:
    latest: str
    all_versions: list[str]
    registry_url: str


def _registry_get(
    url: str,
    timeout: float,
    headers: dict[str, str] | None = None,
):
    kwargs: dict[str, Any] = {"timeout": timeout}
    if headers is not None:
        kwargs["headers"] = headers
    return requests.get(url, **kwargs)


def _merge_headers(
    default_headers: dict[str, str] | None,
    headers: dict[str, str] | None,
) -> dict[str, str] | None:
    merged = dict(default_headers or {})
    merged.update(headers or {})
    return merged or None


def _parse_ecosystem_from_purl(purl: str) -> str | None:
    """Extract ecosystem from purl. Returns: 'npm'|'pypi'|'maven'|'go'|'cargo' or None."""
    if not purl or not purl.startswith("pkg:"):
        return None
    remainder = purl[4:]
    eco = remainder.split("/", 1)[0]
    mapping = {
        "npm": "npm",
        "pypi": "pypi",
        "maven": "maven",
        "golang": "go",
        "cargo": "cargo",
    }
    return mapping.get(eco)


def _parse_purl_parts(purl: str) -> tuple[str, str, str]:
    """Parse purl into (ecosystem, name, version)."""
    stripped = purl.split("?")[0]
    remainder = stripped[4:]
    eco, rest = remainder.split("/", 1)
    rest = unquote(rest)
    if "@" in rest:
        name, _, version = rest.rpartition("@")
    else:
        name, version = rest, ""
    return eco, name, version


def _fetch_npm(
    name: str,
    registry_url: str,
    timeout: float,
    headers: dict[str, str] | None = None,
) -> VersionInfo | None:
    encoded_name = name.replace("/", "%2f") if "/" in name else name
    url = f"{registry_url}/{encoded_name}"
    resp = _registry_get(
        url,
        timeout=timeout,
        headers=_merge_headers({"Accept": "application/json"}, headers),
    )
    if resp.status_code != 200:
        return None
    data = resp.json()
    latest = data.get("dist-tags", {}).get("latest")
    if not latest:
        return None
    versions = sorted(data.get("versions", {}).keys(), reverse=True)[:20]
    return VersionInfo(latest=latest, all_versions=versions, registry_url=url)


def _fetch_pypi(
    name: str,
    registry_url: str,
    timeout: float,
    headers: dict[str, str] | None = None,
) -> VersionInfo | None:
    url = f"{registry_url}/{name}/json"
    resp = _registry_get(url, timeout=timeout, headers=headers)
    if resp.status_code != 200:
        return None
    data = resp.json()
    latest = data.get("info", {}).get("version")
    if not latest:
        return None
    versions = sorted(data.get("releases", {}).keys(), reverse=True)[:20]
    return VersionInfo(latest=latest, all_versions=versions, registry_url=url)


def _fetch_maven(
    name: str,
    registry_url: str,
    timeout: float,
    headers: dict[str, str] | None = None,
) -> VersionInfo | None:
    parts = name.split("/", 1)
    if len(parts) != 2:
        return None
    group, artifact = parts
    url = f"{registry_url}?q=g:{quote(group)}+AND+a:{quote(artifact)}&rows=1&wt=json"
    resp = _registry_get(url, timeout=timeout, headers=headers)
    if resp.status_code != 200:
        return None
    data = resp.json()
    docs = data.get("response", {}).get("docs", [])
    if not docs:
        return None
    latest = docs[0].get("latestVersion")
    if not latest:
        return None
    return VersionInfo(latest=latest, all_versions=[latest], registry_url=url)


def _fetch_go(
    name: str,
    registry_url: str,
    timeout: float,
    headers: dict[str, str] | None = None,
) -> VersionInfo | None:
    url = f"{registry_url}/{name}/@latest"
    resp = _registry_get(url, timeout=timeout, headers=headers)
    if resp.status_code != 200:
        return None
    data = resp.json()
    version = data.get("Version")
    if not version:
        return None
    return VersionInfo(latest=version, all_versions=[version], registry_url=url)


def _fetch_cargo(
    name: str,
    registry_url: str,
    timeout: float,
    headers: dict[str, str] | None = None,
) -> VersionInfo | None:
    url = f"{registry_url}/{name}"
    resp = _registry_get(
        url,
        timeout=timeout,
        headers=_merge_headers({"User-Agent": "liansec-sca/1.0"}, headers),
    )
    if resp.status_code != 200:
        return None
    data = resp.json()
    latest = data.get("crate", {}).get("newest_version")
    if not latest:
        return None
    versions = [v.get("num", "") for v in data.get("versions", [])][:20]
    return VersionInfo(latest=latest, all_versions=versions, registry_url=url)


_DEFAULT_REGISTRIES = {
    "npm": "https://registry.npmjs.org",
    "pypi": "https://pypi.org/pypi",
    "maven": "https://search.maven.org/solrsearch/select",
    "go": "https://proxy.golang.org",
    "cargo": "https://crates.io/api/v1/crates",
}

_FETCHERS = {
    "npm": _fetch_npm,
    "pypi": _fetch_pypi,
    "maven": _fetch_maven,
    "go": _fetch_go,
    "cargo": _fetch_cargo,
}


def _ecosystem_keys(eco: str) -> tuple[str, ...]:
    if eco == "go":
        return ("go", "golang")
    return (eco,)


def _candidate_url_key(url: str) -> tuple[str, str, int | None, str] | str:
    parsed = urlsplit(url)
    if not parsed.scheme or not parsed.hostname:
        return url.rstrip("/").lower()
    try:
        port = parsed.port or _DEFAULT_PORTS.get(parsed.scheme.lower())
    except ValueError:
        port = None
    path = unquote(parsed.path or "/")
    if len(path) > 1:
        path = path.rstrip("/")
    return (
        parsed.scheme.lower(),
        parsed.hostname.rstrip(".").lower(),
        port,
        path or "/",
    )


def _candidate_url(value: Any) -> tuple[str | None, str | None, str | None]:
    if isinstance(value, str):
        return value, None, None
    if isinstance(value, dict):
        return (
            value.get("registry_url") or value.get("url"),
            value.get("scope"),
            value.get("ecosystem"),
        )
    return (
        getattr(value, "registry_url", None) or getattr(value, "url", None),
        getattr(value, "scope", None),
        getattr(value, "ecosystem", None),
    )


def _iter_candidate_values(source: Any, eco: str) -> list[Any]:
    if not source:
        return []
    if isinstance(source, dict):
        values: list[Any] = []
        for key in _ecosystem_keys(eco):
            value = source.get(key)
            if value is None:
                continue
            if isinstance(value, (list, tuple, set)):
                values.extend(value)
            else:
                values.append(value)
        return values
    if isinstance(source, (list, tuple, set)):
        return list(source)
    return [source]


def _registry_candidates(
    eco: str,
    private_registry_urls: dict[str, Any] | None,
    registry_url_candidates: Any,
) -> list[dict[str, str | None]]:
    ordered: list[dict[str, str | None]] = []
    seen: set[tuple[str, str, int | None, str] | str] = set()

    def add(value: Any, fallback_ecosystem: str | None = None) -> None:
        url, scope, candidate_ecosystem = _candidate_url(value)
        if not url:
            return
        if candidate_ecosystem and candidate_ecosystem not in _ecosystem_keys(eco):
            return
        normalized_url = str(url).strip().rstrip("/")
        if not normalized_url:
            return
        key = _candidate_url_key(normalized_url)
        if key in seen:
            return
        seen.add(key)
        ordered.append(
            {
                "url": normalized_url,
                "scope": scope,
                "ecosystem": candidate_ecosystem or fallback_ecosystem or eco,
            }
        )

    for value in _iter_candidate_values(private_registry_urls, eco):
        add(value, eco)
    for value in _iter_candidate_values(registry_url_candidates, eco):
        add(value)
    add(_DEFAULT_REGISTRIES[eco], eco)
    return ordered


def _auth_value(auth_context: Any, key: str, default: Any = None) -> Any:
    if auth_context is None:
        return default
    if isinstance(auth_context, dict):
        return auth_context.get(key, default)
    return getattr(auth_context, key, default)


def _auth_headers(auth_context: Any) -> dict[str, str] | None:
    headers = _auth_value(auth_context, "headers")
    if isinstance(headers, dict):
        return dict(headers)
    return None


def _auth_secret_present(auth_context: Any, headers: dict[str, str] | None) -> bool:
    if _auth_value(auth_context, "secret"):
        return True
    return any(
        key.lower() == "authorization" and bool(value)
        for key, value in (headers or {}).items()
    )


def _diagnostic_host_path(url: str) -> tuple[str, str]:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port:
        host = f"{host}:{port}"
    path = parsed.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return host, path


def _append_registry_diagnostic(
    diagnostics: Any,
    ecosystem: str,
    registry_url: str,
    auth_context: Any,
    headers: dict[str, str] | None,
    success: bool,
    partial_reason: str | None,
) -> None:
    if diagnostics is None:
        return
    host, path = _diagnostic_host_path(registry_url)
    entry = {
        "ecosystem": ecosystem,
        "host": host,
        "path": path,
        "credential_source": _auth_value(auth_context, "source"),
        "secret_present": _auth_secret_present(auth_context, headers),
        "success": success,
        "partial_reason": partial_reason,
    }
    if isinstance(diagnostics, list):
        diagnostics.append(entry)
    elif isinstance(diagnostics, dict):
        diagnostics.setdefault("registries", []).append(entry)


def _resolve_auth(
    auth_resolver: Callable[..., Any] | None,
    ecosystem: str,
    url: str,
    scope: str | None,
) -> tuple[Any, dict[str, str] | None, str | None]:
    if auth_resolver is None:
        return None, None, None
    try:
        auth_context = auth_resolver(ecosystem, url, scope=scope)
    except Exception as exc:
        return None, None, f"auth_resolver_error:{type(exc).__name__}"
    headers = _auth_headers(auth_context)
    return auth_context, headers, None


def fetch_latest_version(
    purl: str,
    private_registry_urls: dict[str, str] | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
    registry_url_candidates: Any = None,
    auth_resolver: Callable[..., Any] | None = None,
    diagnostics: Any = None,
) -> VersionInfo | None:
    """Fetch latest version info for a package from its registry."""
    eco = _parse_ecosystem_from_purl(purl)
    if not eco or eco not in _FETCHERS:
        return None

    _, name, _ = _parse_purl_parts(purl)
    fetcher = _FETCHERS[eco]

    for candidate in _registry_candidates(
        eco,
        private_registry_urls,
        registry_url_candidates,
    ):
        registry_url = str(candidate["url"])
        scope = candidate.get("scope")
        auth_context, headers, auth_reason = _resolve_auth(
            auth_resolver,
            eco,
            registry_url,
            scope,
        )
        try:
            result = fetcher(name, registry_url, timeout, headers=headers)
            success = result is not None
            _append_registry_diagnostic(
                diagnostics,
                eco,
                registry_url,
                auth_context,
                headers,
                success,
                None if success else auth_reason or "not_found_or_invalid_response",
            )
            if result:
                return result
        except Exception as e:
            logger.debug("Registry candidate failed for %s: %s", purl, e)
            _append_registry_diagnostic(
                diagnostics,
                eco,
                registry_url,
                auth_context,
                headers,
                False,
                auth_reason or f"request_error:{type(e).__name__}",
            )

    logger.warning("Registry lookup failed for %s", purl)
    return None


def fetch_versions_batch(
    purls: list[str],
    private_registry_urls: dict[str, str] | None = None,
    max_workers: int = 10,
    timeout: float = _DEFAULT_TIMEOUT,
    registry_url_candidates: Any = None,
    auth_resolver: Callable[..., Any] | None = None,
    diagnostics: Any = None,
) -> dict[str, VersionInfo | None]:
    """Batch fetch versions using ThreadPoolExecutor."""
    if not purls:
        return {}

    results: dict[str, VersionInfo | None] = {}

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_purl = {
            executor.submit(
                fetch_latest_version,
                purl,
                private_registry_urls,
                timeout,
                registry_url_candidates=registry_url_candidates,
                auth_resolver=auth_resolver,
                diagnostics=diagnostics,
            ): purl
            for purl in purls
        }
        for future in as_completed(future_to_purl):
            purl = future_to_purl[future]
            try:
                results[purl] = future.result()
            except Exception:
                results[purl] = None

    return results
