"""Package registry credential discovery and URL-safe lookup."""
from __future__ import annotations

import base64
import json
import os
import re
import shlex
import shutil
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python <3.11 fallback
    tomllib = None

from backend.core.config import get_setting


_DEFAULT_PORTS = {"http": 80, "https": 443}
_SOURCE_PRIORITY = {"settings": 2, "project_file": 1}
_RUNTIME_ENV_KEY = "LIANSEC_PACKAGE_CREDENTIAL_RUNTIME_DIR"
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_ENV_REF_RE = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_GRADLE_URL_RE = re.compile(
    r"\bmaven\s*\(\s*['\"]([^'\"]+)['\"]\s*\)"
    r"|\bmaven\s*\(\s*url\s*=\s*(?:uri\(\s*)?['\"]([^'\"]+)['\"]\s*\)?\s*\)"
    r"|"
    r"\burl\s*(?:=|\s)\s*(?:uri\(\s*)?['\"]([^'\"]+)['\"]\s*\)?"
    r"|\burl\s*\(\s*['\"]([^'\"]+)['\"]\s*\)"
    r"|\bsetUrl\s*\(\s*['\"]([^'\"]+)['\"]\s*\)"
)
_GRADLE_REPO_NAME_RE = re.compile(r"\bname\s*(?:=|\s)\s*['\"]([^'\"]+)['\"]")
_GRADLE_USERNAME_REF_RE = re.compile(
    r"\busername\s*(?:=)?\s*"
    r"(?:properties\.getProperty|(?:project\.)?findProperty)"
    r"\s*\(\s*['\"]([^'\"]+)['\"]"
)
_GRADLE_PASSWORD_REF_RE = re.compile(
    r"\bpassword\s*(?:=)?\s*"
    r"(?:properties\.getProperty|(?:project\.)?findProperty)"
    r"\s*\(\s*['\"]([^'\"]+)['\"]"
)
_GRADLE_USERNAME_DOLLAR_REF_RE = re.compile(
    r"\busername\s*(?:=)?\s*"
    r"(?:['\"]\$\{?([A-Za-z0-9_.-]+)\}?['\"]|\$\{?([A-Za-z0-9_.-]+)\}?)"
)
_GRADLE_PASSWORD_DOLLAR_REF_RE = re.compile(
    r"\bpassword\s*(?:=)?\s*"
    r"(?:['\"]\$\{?([A-Za-z0-9_.-]+)\}?['\"]|\$\{?([A-Za-z0-9_.-]+)\}?)"
)
_GRADLE_USERNAME_LITERAL_RE = re.compile(
    r"\busername\s*(?:=|\s)\s*['\"](?!\$)([^'\"]+)['\"]"
)
_GRADLE_PASSWORD_LITERAL_RE = re.compile(
    r"\bpassword\s*(?:=|\s)\s*['\"](?!\$)([^'\"]+)['\"]"
)


@dataclass(frozen=True)
class PackageRegistry:
    ecosystem: str
    registry_url: str
    source: str
    source_file: str
    scope: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PackageCredential:
    ecosystem: str
    registry_url: str
    username: str | None
    secret: str
    auth_type: str
    source: str
    source_file: str
    scope: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AuthContext:
    ecosystem: str
    registry_url: str
    source: str
    auth_type: str
    username: str | None
    secret: str
    headers: dict[str, str]
    diagnostics: dict[str, Any] = field(default_factory=dict)


@dataclass
class PackageCredentialContext:
    registries: list[PackageRegistry] = field(default_factory=list)
    credentials: list[PackageCredential] = field(default_factory=list)
    diagnostics: dict[str, Any] = field(default_factory=dict)

    def redacted(self) -> dict[str, Any]:
        """Return a secret-free diagnostic summary for logs/API responses."""
        secrets = _credential_secrets(self.credentials)
        payload = {
            "summary": {
                "enabled": self.diagnostics.get("enabled", True),
                "credential_count": len(self.credentials),
                "registry_count": len(self.registries),
                "selected_match_count": len(
                    self.diagnostics.get("selected_matches", [])
                ),
            },
            "sources": _redacted_sources(self),
            "registries": [
                {
                    "ecosystem": registry.ecosystem,
                    "registry_url": registry.registry_url,
                    "source": registry.source,
                    "source_file": registry.source_file,
                    "scope": registry.scope,
                }
                for registry in self.registries
            ],
            "events": self.diagnostics.get("events", []),
            "selected_matches": self.diagnostics.get("selected_matches", []),
        }
        return redact_package_secret_payload(payload, secrets)


@dataclass(frozen=True)
class _NormalizedUrl:
    scheme: str
    host: str
    port: int
    path: str

    @property
    def match_length(self) -> int:
        return len(f"{self.scheme}://{self.host}:{self.port}{self.path}")


def redact_package_secret_text(
    text: str | None,
    secrets: list[str] | set[str] | tuple[str, ...] | None = None,
) -> str:
    """Redact package-manager secrets in free-form diagnostics text."""
    if text is None:
        return ""
    redacted = str(text)
    redacted = _URL_RE.sub(
        lambda match: _redact_url_for_diagnostics(match.group(0)),
        redacted,
    )
    redacted = re.sub(
        r"(?i)(Authorization\s*[:=]\s*)Basic\s+[A-Za-z0-9+/=._~-]+",
        r"\1Basic ***",
        redacted,
    )
    redacted = re.sub(
        r"(?i)(Authorization[^A-Za-z0-9]{1,20})Basic\s+[A-Za-z0-9+/=._~-]+",
        r"\1Basic ***",
        redacted,
    )
    redacted = re.sub(
        r"(?i)(Authorization\s*[:=]\s*)Bearer\s+[A-Za-z0-9._~+/=-]+",
        r"\1Bearer ***",
        redacted,
    )
    redacted = re.sub(
        r"(?i)(Authorization[^A-Za-z0-9]{1,20})Bearer\s+[A-Za-z0-9._~+/=-]+",
        r"\1Bearer ***",
        redacted,
    )
    redacted = re.sub(
        r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+",
        r"\1***",
        redacted,
    )
    config_secret_keys = (
        r"_authToken|npmAuthToken|npmAuthIdent|_password|_auth|token"
    )
    redacted = re.sub(
        rf"(?i)(['\"](?:{config_secret_keys})['\"]\s*:\s*['\"])[^'\"]+",
        r"\1***",
        redacted,
    )
    redacted = re.sub(
        rf"(?i)((?:{config_secret_keys})\s*[:=]\s*['\"]?)[^'\"\s#;,]+",
        r"\1***",
        redacted,
    )
    for secret in secrets or []:
        if not secret:
            continue
        redacted = redacted.replace(str(secret), "***")
    return redacted


def redact_package_secret_payload(
    payload: Any,
    secrets: list[str] | set[str] | tuple[str, ...] | None = None,
) -> Any:
    """Recursively redact secrets from structured diagnostics payloads."""
    if isinstance(payload, dict):
        redacted = {}
        for key, value in payload.items():
            key_text = str(key).lower()
            if key_text in {"authorization"}:
                redacted[key] = redact_package_secret_text(
                    f"Authorization: {value}",
                    secrets,
                ).split(": ", 1)[-1]
            elif any(
                marker in key_text
                for marker in ("token", "password", "secret")
            ):
                redacted[key] = "***" if value else value
            else:
                redacted[key] = redact_package_secret_payload(value, secrets)
        return redacted
    if isinstance(payload, list):
        return [
            redact_package_secret_payload(item, secrets)
            for item in payload
        ]
    if isinstance(payload, tuple):
        return tuple(
            redact_package_secret_payload(item, secrets) for item in payload
        )
    if isinstance(payload, str):
        return redact_package_secret_text(payload, secrets)
    return payload


def find_auth_for_url(
    context: PackageCredentialContext,
    ecosystem: str,
    url: str,
    scope: str | None = None,
) -> AuthContext | None:
    """Return the best credential for *url* using normalized URL boundaries."""
    target = _normalize_url(url)
    if target is None:
        return None

    matches: list[tuple[int, int, int, PackageCredential]] = []
    for credential in context.credentials:
        if credential.ecosystem != ecosystem:
            continue
        if scope is not None and credential.scope not in {None, scope}:
            continue
        candidate = _normalize_url(credential.registry_url)
        if candidate is None or not _normalized_url_matches(candidate, target):
            continue
        matches.append(
            (
                _SOURCE_PRIORITY.get(credential.source, 0),
                candidate.match_length,
                1 if scope is not None and credential.scope == scope else 0,
                credential,
            )
        )
    if not matches:
        return None

    _source_priority, _match_len, _scope_priority, credential = max(
        matches,
        key=lambda item: item[:3],
    )
    headers = _auth_headers(credential)
    if not headers:
        return None
    match_event = redact_package_secret_payload(
        {
            "event": "package_credential_match",
            "ecosystem": credential.ecosystem,
            "requested_url": url,
            "registry_url": credential.registry_url,
            "source": credential.source,
            "source_file": credential.source_file,
            "auth_type": credential.auth_type,
            "scope": credential.scope,
            "match_length": _match_len,
        },
        _credential_secrets([credential]),
    )
    context.diagnostics.setdefault("events", []).append(match_event)
    context.diagnostics.setdefault("selected_matches", []).append(match_event)
    return AuthContext(
        ecosystem=credential.ecosystem,
        registry_url=credential.registry_url,
        source=credential.source,
        auth_type=credential.auth_type,
        username=credential.username,
        secret=credential.secret,
        headers=headers,
        diagnostics=redact_package_secret_payload(
            {
                "event": "package_credential_match",
                "ecosystem": credential.ecosystem,
                "registry_url": credential.registry_url,
                "source": credential.source,
                "source_file": credential.source_file,
                "auth_type": credential.auth_type,
                "scope": credential.scope,
                "headers": headers,
            },
            _credential_secrets([credential]),
        ),
    )


def registry_url_matches(
    candidate_url: str,
    credential_url: str,
) -> bool:
    """Return whether a requested registry URL is credential-covered."""
    candidate = _normalize_url(candidate_url)
    credential = _normalize_url(credential_url)
    if candidate is None or credential is None:
        return False
    return _normalized_url_matches(credential, candidate)


def build_package_manager_env(
    context: PackageCredentialContext,
    ecosystem: str,
    base_env: dict[str, str] | None = None,
    temp_root: str | Path | None = None,
) -> dict[str, str]:
    """Build package-manager runtime env and private config files.

    The returned env preserves *base_env* and points package managers at
    per-run config files under the configured SCA credential runtime root.
    """
    env = dict(os.environ if base_env is None else base_env)
    normalized_ecosystem = "golang" if ecosystem == "go" else ecosystem

    if normalized_ecosystem == "pypi":
        _populate_pip_env(context, env)
    elif normalized_ecosystem == "npm":
        runtime_root = _package_runtime_root(temp_root)
        env[_RUNTIME_ENV_KEY] = str(runtime_root)
        _populate_npm_env(context, env, runtime_root)
    elif normalized_ecosystem == "golang":
        runtime_root = _package_runtime_root(temp_root)
        env[_RUNTIME_ENV_KEY] = str(runtime_root)
        _populate_go_env(context, env, runtime_root)
    elif normalized_ecosystem == "cargo":
        runtime_root = _package_runtime_root(temp_root)
        env[_RUNTIME_ENV_KEY] = str(runtime_root)
        _populate_cargo_env(context, env, runtime_root)

    return env


def cleanup_package_manager_env(env: dict[str, str] | None) -> None:
    """Remove temporary package-manager credential files created for a run."""
    if not env:
        return
    runtime_dir = env.pop(_RUNTIME_ENV_KEY, "")
    if not runtime_dir:
        return
    path = Path(runtime_dir)
    if path.name.startswith("pkg-creds-"):
        shutil.rmtree(path, ignore_errors=True)


def discover_maven_repository_urls(workspace_dir: str | Path) -> list[str]:
    """Discover Maven repository URLs from Maven and Gradle project files."""
    workspace = Path(workspace_dir)
    urls: set[str] = set()
    file_names = {
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "settings.xml",
    }
    for path in _iter_existing_files(workspace, file_names):
        text = _read_text(path)
        if not text:
            continue
        if "mavenCentral()" in text:
            urls.add("https://repo.maven.apache.org/maven2")
        if "google()" in text:
            urls.add("https://dl.google.com/dl/android/maven2")
        if "gradlePluginPortal()" in text:
            urls.add("https://plugins.gradle.org/m2")
        _discover_gradle_repository_urls(text, urls)
        if path.name == "settings.xml":
            _discover_maven_settings_xml_repository_urls(text, urls)
        elif path.name == "pom.xml":
            _discover_maven_xml_repository_urls(text, urls)
    return sorted(urls)


def _discover_gradle_repository_urls(text: str, urls: set[str]) -> None:
    for body in _iter_gradle_maven_blocks(text):
        url = _extract_first_match(_GRADLE_URL_RE, body)
        if url:
            _add_valid_url(urls, url)


def _discover_maven_xml_repository_urls(text: str, urls: set[str]) -> None:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return
    for element in root.iter():
        if _xml_local_name(element.tag) not in {
            "repository",
            "pluginRepository",
            "mirror",
        }:
            continue
        for child in list(element):
            if _xml_local_name(child.tag) == "url" and child.text:
                _add_valid_url(urls, child.text.strip())


def _discover_maven_settings_xml_repository_urls(
    text: str,
    urls: set[str],
) -> None:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return
    for mirror in _xml_descendants(root, "mirror"):
        url = _xml_child_text(mirror, "url")
        if url:
            _add_valid_url(urls, url)
    for repository in _maven_settings_repository_nodes(root):
        url = _xml_child_text(repository, "url")
        if url:
            _add_valid_url(urls, url)


def _xml_local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def resolve_package_credentials(
    workspace_dir: str | Path,
    scan_runtime_env: dict[str, str] | None = None,
) -> PackageCredentialContext:
    """Discover package credentials without reading ambient env vars."""
    enabled_value = str(
        get_setting("sca_use_project_package_credentials", "true") or "true"
    )
    enabled = enabled_value.strip().lower() not in {"0", "false", "no", "off"}
    runtime_dir = get_setting(
        "sca_package_credentials_runtime_dir",
        "/app/data/.sca-runtime",
    )
    if not enabled:
        return PackageCredentialContext(
            diagnostics={
                "enabled": False,
                "runtime_dir": runtime_dir,
                "reason": "sca_use_project_package_credentials=false",
            }
        )

    workspace = Path(workspace_dir)
    runtime_env = dict(scan_runtime_env or {})
    registries: list[PackageRegistry] = []
    credentials: list[PackageCredential] = []
    events: list[dict[str, Any]] = []

    _discover_settings_maven_credentials(registries, credentials)
    _discover_gradle_maven(workspace, registries, credentials, events)
    _discover_maven_settings(workspace, registries, credentials, events)
    _discover_npmrc(workspace, runtime_env, registries, credentials)
    _discover_pip_credentials(workspace, registries, credentials)
    _discover_netrc(workspace, registries, credentials)
    _discover_gitconfig_hints(workspace, registries)
    _discover_cargo_credentials(workspace, registries, credentials)
    _discover_yarn_pnpm_hints(workspace, registries)
    for url in discover_maven_repository_urls(workspace):
        registries.append(
            PackageRegistry(
                ecosystem="maven",
                registry_url=url,
                source="project_file",
                source_file="maven_project_files",
            )
        )

    registries = _dedupe_registries(registries)
    credentials = _dedupe_credentials(credentials)
    secrets = _credential_secrets(credentials)
    diagnostics = redact_package_secret_payload(
        {
            "enabled": True,
            "runtime_dir": runtime_dir,
            "registry_count": len(registries),
            "credential_count": len(credentials),
            "registries": [
                {
                    "ecosystem": registry.ecosystem,
                    "registry_url": registry.registry_url,
                    "source": registry.source,
                    "source_file": registry.source_file,
                    "scope": registry.scope,
                }
                for registry in registries
            ],
            "credentials": [
                {
                    "ecosystem": credential.ecosystem,
                    "registry_url": credential.registry_url,
                    "source": credential.source,
                    "source_file": credential.source_file,
                    "auth_type": credential.auth_type,
                    "username": credential.username,
                    "scope": credential.scope,
                }
                for credential in credentials
            ],
            "events": events,
            "selected_matches": [],
        },
        secrets,
    )
    return PackageCredentialContext(
        registries=registries,
        credentials=credentials,
        diagnostics=diagnostics,
    )


def augment_context_with_mobile_registry_credentials(
    context: PackageCredentialContext | None,
    entries: list[dict[str, str]],
) -> PackageCredentialContext:
    """Return a copy of *context* with mobile registry credentials."""
    base = context or PackageCredentialContext()
    registries = list(base.registries)
    credentials = list(base.credentials)
    diagnostics = {
        key: list(value) if isinstance(value, list) else value
        for key, value in base.diagnostics.items()
    }
    events = diagnostics.setdefault("events", [])

    added_registries = 0
    added_credentials = 0
    for entry in entries:
        ecosystem = str(entry.get("ecosystem") or "").strip()
        url = str(entry.get("url") or "").strip()
        source_file = str(entry.get("source_file") or "")
        kind = str(entry.get("kind") or "").strip()
        source = str(entry.get("source") or "project_file")
        if not ecosystem or not url:
            continue

        registry_url = _mobile_registry_url_from_url(url)
        if _normalize_url(registry_url) is None:
            continue

        target_ecosystems = [ecosystem]
        if kind == "git" and ecosystem != "git":
            target_ecosystems.append("git")

        for target_ecosystem in target_ecosystems:
            registry = PackageRegistry(
                ecosystem=target_ecosystem,
                registry_url=registry_url,
                source=source,
                source_file=source_file,
            )
            registries.append(registry)
            added_registries += 1
            credential = _mobile_credential_from_entry(
                target_ecosystem,
                registry_url,
                source,
                source_file,
                entry,
            )
            if credential is not None:
                credentials.append(credential)
                added_credentials += 1

    registries = _dedupe_registries(registries)
    credentials = _dedupe_credentials(credentials)
    events.append(
        redact_package_secret_payload(
            {
                "event": "mobile_registry_credentials_augmented",
                "entry_count": len(entries),
                "added_registry_count": added_registries,
                "added_credential_count": added_credentials,
            },
            _credential_secrets(credentials),
        )
    )
    return PackageCredentialContext(
        registries=registries,
        credentials=credentials,
        diagnostics=diagnostics,
    )


def _normalize_url(url: str | None) -> _NormalizedUrl | None:
    if not url:
        return None
    value = str(url).strip()
    if value.startswith("//"):
        value = f"https:{value}"
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = parsed.hostname.rstrip(".").lower()
    try:
        port = parsed.port or _DEFAULT_PORTS[parsed.scheme]
    except ValueError:
        return None
    path = re.sub(r"/+", "/", unquote(parsed.path or "/"))
    if not path.startswith("/"):
        path = f"/{path}"
    if len(path) > 1:
        path = path.rstrip("/")
    return _NormalizedUrl(
        scheme=parsed.scheme.lower(),
        host=host,
        port=port,
        path=path,
    )


def _normalized_url_matches(
    candidate: _NormalizedUrl,
    target: _NormalizedUrl,
) -> bool:
    if (
        candidate.scheme != target.scheme
        or candidate.host != target.host
        or candidate.port != target.port
    ):
        return False
    if candidate.path == "/":
        return True
    return target.path == candidate.path or target.path.startswith(
        f"{candidate.path}/"
    )


def _auth_headers(credential: PackageCredential) -> dict[str, str]:
    if credential.auth_type in {"bearer", "token"} and credential.secret:
        return {"Authorization": f"Bearer {credential.secret}"}
    if credential.auth_type == "basic" and credential.username is not None:
        token = base64.b64encode(
            f"{credential.username}:{credential.secret}".encode()
        ).decode()
        return {"Authorization": f"Basic {token}"}
    return {}


def _package_runtime_root(temp_root: str | Path | None = None) -> Path:
    if temp_root is not None:
        root = Path(temp_root)
    else:
        root = Path(
            get_setting(
                "sca_package_credentials_runtime_dir",
                "/app/data/.sca-runtime",
            )
            or "/app/data/.sca-runtime"
        )
    try:
        root.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="pkg-creds-", dir=str(root)))
    except OSError:
        return Path(tempfile.mkdtemp(prefix="pkg-creds-"))


def _populate_pip_env(
    context: PackageCredentialContext,
    env: dict[str, str],
) -> None:
    urls = _ecosystem_registry_urls(context, {"pypi"})
    if not urls:
        urls = [
            credential.registry_url
            for credential in context.credentials
            if credential.ecosystem == "pypi"
        ]
    indexed_urls = [
        _pypi_url_with_matched_auth(context, url)
        for url in _dedupe_url_values(urls)
    ]
    if not indexed_urls:
        return
    env["PIP_INDEX_URL"] = indexed_urls[0]
    if len(indexed_urls) > 1:
        env["PIP_EXTRA_INDEX_URL"] = " ".join(indexed_urls[1:])


def _pypi_url_with_matched_auth(
    context: PackageCredentialContext,
    url: str,
) -> str:
    auth = find_auth_for_url(context, "pypi", url)
    if auth and auth.auth_type == "basic" and auth.username is not None:
        return _url_with_basic_auth(url, auth.username, auth.secret)
    return _strip_url_userinfo(url)


def _populate_npm_env(
    context: PackageCredentialContext,
    env: dict[str, str],
    runtime_root: Path,
) -> None:
    lines: list[str] = []
    for registry in context.registries:
        if registry.ecosystem != "npm":
            continue
        registry_url = _strip_url_userinfo(registry.registry_url)
        if registry.scope:
            lines.append(f"{registry.scope}:registry={registry_url}")
        else:
            lines.append(f"registry={registry_url}")

    for credential in context.credentials:
        if credential.ecosystem != "npm" or not credential.secret:
            continue
        registry_url = _strip_url_userinfo(credential.registry_url)
        key = _npm_registry_config_key(registry_url)
        if credential.auth_type in {"bearer", "token"}:
            lines.append(f"{key}_authToken={credential.secret}")
        elif (
            credential.auth_type == "basic"
            and credential.username is not None
        ):
            encoded = base64.b64encode(credential.secret.encode()).decode()
            lines.append(f"{key}username={credential.username}")
            lines.append(f"{key}_password={encoded}")

    if not lines:
        return
    npmrc_path = runtime_root / "npmrc"
    npmrc_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(npmrc_path, 0o600)
    env["NPM_CONFIG_USERCONFIG"] = str(npmrc_path)


def _populate_go_env(
    context: PackageCredentialContext,
    env: dict[str, str],
    runtime_root: Path,
) -> None:
    go_ecosystems = {"go", "golang", "generic"}
    home_path = runtime_root / "go-home"
    netrc_lines: list[str] = []
    gitconfig_lines: list[str] = []

    for credential in context.credentials:
        if credential.ecosystem not in go_ecosystems:
            continue
        parsed = urlsplit(_strip_url_userinfo(credential.registry_url))
        if not parsed.hostname or credential.auth_type != "basic":
            continue
        if credential.username is None:
            continue
        netrc_lines.append(
            f"machine {parsed.hostname} login {credential.username} "
            f"password {credential.secret or ''}\n"
        )
        if credential.ecosystem in {"go", "golang"}:
            safe_base = _url_origin_and_path(credential.registry_url)
            authed_base = _url_with_basic_auth(
                safe_base,
                credential.username,
                credential.secret,
            )
            gitconfig_lines.append(
                f'[url "{_ensure_trailing_slash(authed_base)}"]\n'
                f"\tinsteadOf = {_ensure_trailing_slash(safe_base)}\n"
            )

    if netrc_lines:
        home_path.mkdir(parents=True, exist_ok=True)
        netrc_path = home_path / ".netrc"
        netrc_path.write_text("".join(netrc_lines), encoding="utf-8")
        os.chmod(netrc_path, 0o600)
        env["HOME"] = str(home_path)
        env["NETRC"] = str(netrc_path)

    if gitconfig_lines:
        gitconfig_path = runtime_root / "gitconfig"
        gitconfig_path.write_text("".join(gitconfig_lines), encoding="utf-8")
        os.chmod(gitconfig_path, 0o600)
        env["GIT_CONFIG_GLOBAL"] = str(gitconfig_path)

    routing = _go_routing_values(context)
    for key, values in routing.items():
        if values:
            env[key] = _merge_csv_env(env.get(key), values)


def _populate_cargo_env(
    context: PackageCredentialContext,
    env: dict[str, str],
    runtime_root: Path,
) -> None:
    cargo_home = runtime_root / "cargo-home"
    config_sections: list[str] = []
    credential_sections: list[str] = []

    for registry in context.registries:
        if registry.ecosystem != "cargo":
            continue
        scope = registry.scope or "liansec"
        if scope.startswith("source_registry:"):
            source_name = scope.split(":", 1)[1]
            config_sections.append(
                f"[source.{source_name}]\n"
                f'registry = "{registry.registry_url}"\n'
            )
        elif scope.startswith("source_replace:"):
            source_name = scope.split(":", 1)[1]
            config_sections.append(
                f"[source.{source_name}]\n"
                f'replace-with = "{registry.registry_url}"\n'
            )
        else:
            config_sections.append(
                f"[registries.{scope}]\n"
                f'index = "{registry.registry_url}"\n'
            )

    for credential in context.credentials:
        if (
            credential.ecosystem != "cargo"
            or credential.auth_type not in {"bearer", "token"}
            or not credential.secret
        ):
            continue
        registry_name = credential.scope or "liansec"
        credential_sections.append(
            f"[registries.{registry_name}]\n"
            f'token = "{credential.secret}"\n'
        )

    if not config_sections and not credential_sections:
        return
    cargo_home.mkdir(parents=True, exist_ok=True)
    if config_sections:
        (cargo_home / "config.toml").write_text(
            "\n".join(config_sections),
            encoding="utf-8",
        )
    if credential_sections:
        credentials_path = cargo_home / "credentials.toml"
        credentials_path.write_text(
            "\n".join(credential_sections),
            encoding="utf-8",
        )
        os.chmod(credentials_path, 0o600)
    env["CARGO_HOME"] = str(cargo_home)


def _ecosystem_registry_urls(
    context: PackageCredentialContext,
    ecosystems: set[str],
) -> list[str]:
    return [
        registry.registry_url
        for registry in context.registries
        if registry.ecosystem in ecosystems
    ]


def _dedupe_url_values(urls: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for url in urls:
        safe_url = _strip_url_userinfo(url)
        key = _normalized_key(safe_url)
        if key in seen:
            continue
        seen.add(key)
        result.append(safe_url)
    return result


def _url_with_basic_auth(
    url: str,
    username: str | None,
    secret: str | None,
) -> str:
    parsed = urlsplit(_strip_url_userinfo(url))
    if not parsed.hostname or username is None:
        return _strip_url_userinfo(url)
    userinfo = quote(username, safe="")
    if secret is not None:
        userinfo = f"{userinfo}:{quote(secret, safe='')}"
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port:
        host = f"{host}:{port}"
    return urlunsplit(
        (
            parsed.scheme,
            f"{userinfo}@{host}",
            parsed.path,
            parsed.query,
            parsed.fragment,
        )
    )


def _npm_registry_config_key(url: str) -> str:
    parsed = urlsplit(_strip_url_userinfo(url))
    if not parsed.netloc:
        return f"{url.rstrip('/')}/:"
    path = parsed.path or "/"
    if not path.endswith("/"):
        path = f"{path}/"
    return f"//{parsed.netloc}{path}:"


def _url_origin_and_path(url: str) -> str:
    parsed = urlsplit(_strip_url_userinfo(url))
    if not parsed.hostname:
        return _strip_url_userinfo(url)
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port:
        host = f"{host}:{port}"
    return urlunsplit((parsed.scheme or "https", host, parsed.path, "", ""))


def _ensure_trailing_slash(value: str) -> str:
    return value if value.endswith("/") else f"{value}/"


def _go_routing_values(
    context: PackageCredentialContext,
) -> dict[str, list[str]]:
    scoped: dict[str, list[str]] = {
        "GOPRIVATE": [],
        "GONOPROXY": [],
        "GONOSUMDB": [],
    }
    generic_patterns: list[str] = []
    for registry in context.registries:
        if registry.ecosystem not in {"go", "golang"}:
            continue
        if registry.scope in scoped:
            scoped[registry.scope].append(registry.registry_url)
        else:
            pattern = _go_private_pattern(registry.registry_url)
            if pattern:
                generic_patterns.append(pattern)
    for key, values in scoped.items():
        if values:
            scoped[key] = _dedupe_csv_values(values)
        else:
            scoped[key] = _dedupe_csv_values(generic_patterns)
    return scoped


def _go_private_pattern(url: str) -> str | None:
    parsed = urlsplit(_strip_url_userinfo(url))
    if not parsed.hostname:
        return None
    path = (parsed.path or "").strip("/")
    return f"{parsed.hostname}/{path}" if path else parsed.hostname


def _merge_csv_env(current: str | None, values: list[str]) -> str:
    return ",".join(_dedupe_csv_values([*(current or "").split(","), *values]))


def _dedupe_csv_values(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        item = value.strip()
        if not item or item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result


def _discover_settings_maven_credentials(
    registries: list[PackageRegistry],
    credentials: list[PackageCredential],
) -> None:
    try:
        raw = get_setting("maven_repo_credentials", "[]") or "[]"
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return
    if not isinstance(parsed, list):
        return
    for item in parsed:
        if not isinstance(item, dict):
            continue
        url = _strip_url_userinfo(str(item.get("url") or "").strip())
        if _normalize_url(url) is None:
            continue
        registry = PackageRegistry(
            ecosystem="maven",
            registry_url=url,
            source="settings",
            source_file="settings:maven_repo_credentials",
            scope=str(item.get("label") or "") or None,
        )
        registries.append(registry)
        username = str(item.get("username") or "")
        password = str(item.get("password") or "")
        token = str(item.get("token") or "")
        if username:
            credentials.append(
                PackageCredential(
                    ecosystem="maven",
                    registry_url=url,
                    username=username,
                    secret=password,
                    auth_type="basic",
                    source="settings",
                    source_file="settings:maven_repo_credentials",
                    scope=registry.scope,
                )
            )
        elif token:
            credentials.append(
                PackageCredential(
                    ecosystem="maven",
                    registry_url=url,
                    username=None,
                    secret=token,
                    auth_type="bearer",
                    source="settings",
                    source_file="settings:maven_repo_credentials",
                    scope=registry.scope,
                )
            )


def _discover_npmrc(
    workspace: Path,
    runtime_env: dict[str, str],
    registries: list[PackageRegistry],
    credentials: list[PackageCredential],
) -> None:
    for path in _iter_existing_files(workspace, {".npmrc"}):
        entries = _parse_key_value_lines(_read_text(path))
        auth_parts: dict[str, dict[str, str]] = {}
        declared_registry_urls: list[str] = []
        for key, value in entries:
            if key != "registry" and not key.endswith(":registry"):
                continue
            npm_scope = key[:-9] if key.endswith(":registry") else None
            registry_url = _strip_url_userinfo(value.strip())
            registry = PackageRegistry(
                ecosystem="npm",
                registry_url=registry_url,
                source="project_file",
                source_file=str(path),
                scope=npm_scope,
            )
            if _normalize_url(registry.registry_url):
                registries.append(registry)
                declared_registry_urls.append(registry_url)

        for key, value in entries:
            auth_match = re.match(r"^(//.+):([^:]+)$", key)
            if not auth_match:
                continue
            registry_url = _npm_auth_key_to_url(
                auth_match.group(1),
                declared_registry_urls,
            )
            auth_parts.setdefault(
                registry_url,
                {},
            )[auth_match.group(2)] = value.strip()

        for registry_url, parts in auth_parts.items():
            registry_url = _strip_url_userinfo(registry_url)
            registry = PackageRegistry(
                ecosystem="npm",
                registry_url=registry_url,
                source="project_file",
                source_file=str(path),
            )
            registries.append(registry)
            raw_token = parts.get("_authToken")
            token = (
                _resolve_runtime_token(raw_token, runtime_env)
                if raw_token
                else None
            )
            if token:
                credentials.append(
                    PackageCredential(
                        ecosystem="npm",
                        registry_url=registry_url,
                        username=None,
                        secret=token,
                        auth_type="bearer",
                        source="project_file",
                        source_file=str(path),
                    )
                )
                continue
            username = parts.get("username")
            password = _decode_npm_password(
                parts.get("_password") or parts.get("password")
            )
            if not username and parts.get("_auth"):
                decoded = _safe_b64decode(parts["_auth"])
                if ":" in decoded:
                    username, password = decoded.split(":", 1)
            if username is not None:
                credentials.append(
                    PackageCredential(
                        ecosystem="npm",
                        registry_url=registry_url,
                        username=username,
                        secret=password or "",
                        auth_type="basic",
                        source="project_file",
                        source_file=str(path),
                    )
                )


def _discover_gradle_maven(
    workspace: Path,
    registries: list[PackageRegistry],
    credentials: list[PackageCredential],
    events: list[dict[str, Any]],
) -> None:
    properties = _read_gradle_properties(workspace)
    file_names = {
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    }
    for path in _iter_existing_files(workspace, file_names):
        text = _read_text(path)
        if not text:
            continue
        source_file = _relative_source_file(workspace, path)
        for body in _iter_gradle_maven_blocks(text):
            raw_url = _extract_first_match(_GRADLE_URL_RE, body)
            url = _strip_url_userinfo(raw_url or "")
            if not url or _normalize_url(url) is None:
                continue
            registries.append(
                PackageRegistry(
                    ecosystem="maven",
                    registry_url=url,
                    source="project_file",
                    source_file=source_file,
                )
            )

            username, user_ref = _resolve_gradle_credential_value(
                body,
                properties,
                _GRADLE_USERNAME_REF_RE,
                _GRADLE_USERNAME_DOLLAR_REF_RE,
                _GRADLE_USERNAME_LITERAL_RE,
            )
            password, pass_ref = _resolve_gradle_credential_value(
                body,
                properties,
                _GRADLE_PASSWORD_REF_RE,
                _GRADLE_PASSWORD_DOLLAR_REF_RE,
                _GRADLE_PASSWORD_LITERAL_RE,
            )
            repo_name = _extract_first_match(_GRADLE_REPO_NAME_RE, body)
            if _uses_password_credentials(body) and repo_name:
                if not username and not user_ref:
                    user_ref = f"{repo_name}Username"
                    username = properties.get(user_ref)
                if not password and not pass_ref:
                    pass_ref = f"{repo_name}Password"
                    password = properties.get(pass_ref)

            if username is not None and password is not None:
                credentials.append(
                    PackageCredential(
                        ecosystem="maven",
                        registry_url=url,
                        username=username,
                        secret=password,
                        auth_type="basic",
                        source="project_file",
                        source_file=source_file,
                    )
                )
                events.append(
                    {
                        "event": "package_credential_discovery",
                        "ecosystem": "maven",
                        "source": "project_file",
                        "source_file": source_file,
                        "registry_url": url,
                        "auth_type": "basic",
                        "username_present": True,
                        "secret_present": bool(password),
                        "success": True,
                    }
                )
            elif user_ref or pass_ref:
                events.append(
                    {
                        "event": "package_credential_discovery",
                        "ecosystem": "maven",
                        "source": "project_file",
                        "source_file": source_file,
                        "registry_url": url,
                        "credential_reference": (
                            f"{user_ref or ''}/{pass_ref or ''}".strip("/")
                        ),
                        "success": False,
                        "partial_reason": "credential_reference_unresolved",
                    }
                )


def _discover_maven_settings(
    workspace: Path,
    registries: list[PackageRegistry],
    credentials: list[PackageCredential],
    events: list[dict[str, Any]],
) -> None:
    for path in _iter_existing_files(workspace, {"settings.xml"}):
        text = _read_text(path)
        if not text:
            continue
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            continue
        source_file = _relative_source_file(workspace, path)
        servers = _parse_maven_settings_servers(root)

        for mirror in _xml_descendants(root, "mirror"):
            mirror_id = _xml_child_text(mirror, "id")
            url = _xml_child_text(mirror, "url")
            if not url or _normalize_url(url) is None:
                continue
            _append_maven_settings_registry_and_credential(
                url,
                mirror_id,
                servers,
                source_file,
                registries,
                credentials,
                events,
            )

        for repository in _maven_settings_repository_nodes(root):
            repository_id = _xml_child_text(repository, "id")
            url = _xml_child_text(repository, "url")
            if not url or _normalize_url(url) is None:
                continue
            _append_maven_settings_registry_and_credential(
                url,
                repository_id,
                servers,
                source_file,
                registries,
                credentials,
                events,
            )


def _read_gradle_properties(workspace: Path) -> dict[str, str]:
    properties: dict[str, str] = {}
    for path in sorted(_iter_existing_files(workspace, {"gradle.properties"})):
        for key, value in _parse_key_value_lines(_read_text(path)):
            properties[key] = value
    return properties


def _iter_gradle_maven_blocks(text: str) -> list[str]:
    blocks: list[str] = []
    for match in re.finditer(r"\bmaven\s*(?:\(([^{}]*)\)\s*)?\{", text):
        start = match.end()
        depth = 1
        index = start
        quote: str | None = None
        escaped = False
        while index < len(text) and depth:
            char = text[index]
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
            elif char in {"'", '"'}:
                quote = char
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            index += 1
        if depth == 0:
            args = match.group(1) or ""
            blocks.append(f"maven({args})\n{text[start:index - 1]}")
    return blocks


def _resolve_gradle_credential_value(
    body: str,
    properties: dict[str, str],
    property_ref_pattern: re.Pattern[str],
    dollar_ref_pattern: re.Pattern[str],
    literal_pattern: re.Pattern[str],
) -> tuple[str | None, str | None]:
    reference = _extract_first_match(property_ref_pattern, body)
    if reference is None:
        reference = _extract_first_match(dollar_ref_pattern, body)
    if reference is not None:
        return properties.get(reference), reference
    literal = _extract_first_match(literal_pattern, body)
    if literal is not None:
        return literal, None
    return None, None


def _uses_password_credentials(body: str) -> bool:
    return bool(
        re.search(r"\bcredentials\s*\([^)]*PasswordCredentials[^)]*\)", body)
    )


def _parse_maven_settings_servers(
    root: ET.Element,
) -> dict[str, dict[str, str]]:
    servers: dict[str, dict[str, str]] = {}
    for server in _xml_descendants(root, "server"):
        server_id = _xml_child_text(server, "id")
        if not server_id:
            continue
        servers[server_id] = {
            "username": _xml_child_text(server, "username"),
            "password": _xml_child_text(server, "password"),
        }
    return servers


def _maven_settings_repository_nodes(root: ET.Element) -> list[ET.Element]:
    repositories: list[ET.Element] = []
    active_profile_ids = {
        (active_profile.text or "").strip()
        for active_profile in _xml_descendants(root, "activeProfile")
        if (active_profile.text or "").strip()
    }
    for profile in _xml_child_descendants(root, "profiles", "profile"):
        profile_id = _xml_child_text(profile, "id")
        if (
            profile_id not in active_profile_ids
            and not _maven_profile_active_by_default(profile)
        ):
            continue
        repositories.extend(
            _xml_child_descendants(profile, "repositories", "repository")
        )
        repositories.extend(
            _xml_child_descendants(
                profile,
                "pluginRepositories",
                "pluginRepository",
            )
        )
    repositories.extend(
        _xml_child_descendants(root, "repositories", "repository")
    )
    repositories.extend(
        _xml_child_descendants(
            root,
            "pluginRepositories",
            "pluginRepository",
        )
    )
    return repositories


def _maven_profile_active_by_default(profile: ET.Element) -> bool:
    for activation in _xml_children(profile, "activation"):
        value = _xml_child_text(activation, "activeByDefault")
        if value.strip().lower() == "true":
            return True
    return False


def _append_maven_settings_registry_and_credential(
    url: str,
    server_id: str,
    servers: dict[str, dict[str, str]],
    source_file: str,
    registries: list[PackageRegistry],
    credentials: list[PackageCredential],
    events: list[dict[str, Any]],
) -> None:
    url = _strip_url_userinfo(url)
    registries.append(
        PackageRegistry(
            ecosystem="maven",
            registry_url=url,
            source="project_file",
            source_file=source_file,
            scope=server_id or None,
        )
    )
    server = servers.get(server_id)
    if not server:
        return
    username = server.get("username") or ""
    password = server.get("password") or ""
    credentials.append(
        PackageCredential(
            ecosystem="maven",
            registry_url=url,
            username=username,
            secret=password,
            auth_type="basic",
            source="project_file",
            source_file=source_file,
            scope=server_id or None,
        )
    )
    events.append(
        {
            "event": "package_credential_discovery",
            "ecosystem": "maven",
            "source": "project_file",
            "source_file": source_file,
            "registry_url": url,
            "auth_type": "basic",
            "scope": server_id or None,
            "username_present": bool(username),
            "secret_present": bool(password),
            "success": True,
        }
    )


def _xml_descendants(element: ET.Element, name: str) -> list[ET.Element]:
    return [
        child
        for child in element.iter()
        if _xml_local_name(child.tag) == name
    ]


def _xml_children(element: ET.Element, name: str) -> list[ET.Element]:
    return [
        child
        for child in list(element)
        if _xml_local_name(child.tag) == name
    ]


def _xml_child_descendants(
    element: ET.Element,
    parent_name: str,
    child_name: str,
) -> list[ET.Element]:
    result: list[ET.Element] = []
    for parent in _xml_children(element, parent_name):
        result.extend(_xml_children(parent, child_name))
    return result


def _xml_child_text(element: ET.Element, name: str) -> str:
    for child in _xml_children(element, name):
        return (child.text or "").strip()
    return ""


def _extract_first_match(pattern: re.Pattern[str], text: str) -> str | None:
    match = pattern.search(text)
    if not match:
        return None
    return next((group for group in match.groups() if group), None)


def _discover_pip_credentials(
    workspace: Path,
    registries: list[PackageRegistry],
    credentials: list[PackageCredential],
) -> None:
    file_names = {
        "pip.conf",
        "pip.ini",
        "requirements.txt",
        "requirements-dev.txt",
        "requirements.lock",
    }
    for path in _iter_existing_files(workspace, file_names):
        for url in _URL_RE.findall(_read_text(path)):
            credential = _credential_from_url(
                "pypi",
                url,
                "project_file",
                str(path),
            )
            registry_url = _strip_url_userinfo(url)
            if _normalize_url(registry_url):
                registries.append(
                    PackageRegistry(
                        ecosystem="pypi",
                        registry_url=registry_url,
                        source="project_file",
                        source_file=str(path),
                    )
                )
            if credential:
                credentials.append(credential)


def _discover_netrc(
    workspace: Path,
    registries: list[PackageRegistry],
    credentials: list[PackageCredential],
) -> None:
    for path in _iter_existing_files(workspace, {".netrc", "_netrc"}):
        try:
            tokens = shlex.split(_read_text(path), comments=True)
        except ValueError:
            continue
        i = 0
        while i < len(tokens):
            if tokens[i] != "machine" or i + 1 >= len(tokens):
                i += 1
                continue
            host = tokens[i + 1]
            login = None
            password = None
            i += 2
            while i < len(tokens) and tokens[i] != "machine":
                if tokens[i] == "login" and i + 1 < len(tokens):
                    login = tokens[i + 1]
                    i += 2
                elif tokens[i] == "password" and i + 1 < len(tokens):
                    password = tokens[i + 1]
                    i += 2
                else:
                    i += 1
            if login:
                registry = PackageRegistry(
                    ecosystem="generic",
                    registry_url=f"https://{host}",
                    source="project_file",
                    source_file=str(path),
                )
                registries.append(registry)
                credentials.append(
                    PackageCredential(
                        ecosystem="generic",
                        registry_url=registry.registry_url,
                        username=login,
                        secret=password or "",
                        auth_type="basic",
                        source="project_file",
                        source_file=str(path),
                    )
                )


def _discover_gitconfig_hints(
    workspace: Path,
    registries: list[PackageRegistry],
) -> None:
    for path in _iter_existing_files(workspace, {".gitconfig"}):
        for url in _URL_RE.findall(_read_text(path)):
            cleaned = _strip_url_userinfo(url)
            if _normalize_url(cleaned):
                registries.append(
                    PackageRegistry(
                        ecosystem="golang",
                        registry_url=cleaned,
                        source="project_file",
                        source_file=str(path),
                    )
                )


def _discover_cargo_credentials(
    workspace: Path,
    registries: list[PackageRegistry],
    credentials: list[PackageCredential],
) -> None:
    cargo_dir = workspace / ".cargo"
    config_data: dict[str, Any] = {}
    credential_data: dict[str, Any] = {}
    for config_name in ("config.toml", "config"):
        loaded = _load_toml(cargo_dir / config_name)
        if loaded:
            config_data.update(loaded)
    for credential_name in ("credentials.toml", "credentials"):
        loaded = _load_toml(cargo_dir / credential_name)
        if loaded:
            credential_data.update(loaded)

    registry_urls: dict[str, str] = {}
    registries_table = config_data.get("registries")
    if isinstance(registries_table, dict):
        for name, item in registries_table.items():
            if isinstance(item, dict):
                url = item.get("index") or item.get("registry")
                if isinstance(url, str):
                    url = _strip_url_userinfo(url)
                if isinstance(url, str) and _normalize_url(url):
                    registry_urls[str(name)] = url
                    registries.append(
                        PackageRegistry(
                            ecosystem="cargo",
                            registry_url=url,
                            source="project_file",
                            source_file=str(cargo_dir / "config.toml"),
                            scope=str(name),
                        )
                    )

    credential_registries = credential_data.get("registries")
    if isinstance(credential_registries, dict):
        for name, item in credential_registries.items():
            if not isinstance(item, dict):
                continue
            token = item.get("token")
            url = registry_urls.get(str(name))
            if not token or not url:
                continue
            registry = PackageRegistry(
                ecosystem="cargo",
                registry_url=url,
                source="project_file",
                source_file=str(cargo_dir / "config.toml"),
                scope=str(name),
            )
            credentials.append(
                PackageCredential(
                    ecosystem="cargo",
                    registry_url=url,
                    username=None,
                    secret=str(token),
                    auth_type="bearer",
                    source="project_file",
                    source_file=str(cargo_dir / "credentials.toml"),
                    scope=str(name),
                )
            )

    default_token = credential_data.get("registry", {})
    if isinstance(default_token, dict) and default_token.get("token"):
        registry = PackageRegistry(
            ecosystem="cargo",
            registry_url="https://github.com/rust-lang/crates.io-index",
            source="project_file",
            source_file=str(cargo_dir / "credentials.toml"),
            scope="crates-io",
        )
        registries.append(registry)
        credentials.append(
            PackageCredential(
                ecosystem="cargo",
                registry_url=registry.registry_url,
                username=None,
                secret=str(default_token["token"]),
                auth_type="bearer",
                source="project_file",
                source_file=str(cargo_dir / "credentials.toml"),
                scope="crates-io",
            )
        )


def _discover_yarn_pnpm_hints(
    workspace: Path,
    registries: list[PackageRegistry],
) -> None:
    file_names = {
        ".yarnrc",
        ".yarnrc.yml",
        "pnpm-workspace.yaml",
        "pnpm-workspace.yml",
    }
    for path in _iter_existing_files(workspace, file_names):
        text = _read_text(path)
        for url in _URL_RE.findall(text):
            cleaned = _strip_url_userinfo(url)
            if _normalize_url(cleaned):
                registries.append(
                    PackageRegistry(
                        ecosystem="npm",
                        registry_url=cleaned,
                        source="project_file",
                        source_file=str(path),
                    )
                )


def _credential_from_url(
    ecosystem: str,
    url: str,
    source: str,
    source_file: str,
) -> PackageCredential | None:
    parsed = urlsplit(url)
    if not parsed.hostname or parsed.username is None:
        return None
    username = unquote(parsed.username)
    if parsed.password is None:
        return PackageCredential(
            ecosystem=ecosystem,
            registry_url=_strip_url_userinfo(url),
            username=None,
            secret=username,
            auth_type="bearer",
            source=source,
            source_file=source_file,
        )
    password = unquote(parsed.password)
    return PackageCredential(
        ecosystem=ecosystem,
        registry_url=_strip_url_userinfo(url),
        username=username,
        secret=password,
        auth_type="basic",
        source=source,
        source_file=source_file,
    )


def _mobile_credential_from_entry(
    ecosystem: str,
    registry_url: str,
    source: str,
    source_file: str,
    entry: dict[str, str],
) -> PackageCredential | None:
    secret = str(entry.get("secret") or "")
    if secret:
        username = entry.get("username")
        return PackageCredential(
            ecosystem=ecosystem,
            registry_url=registry_url,
            username=str(username) if username else None,
            secret=secret,
            auth_type=str(entry.get("auth_type") or "bearer"),
            source=source,
            source_file=source_file,
        )

    parsed = urlsplit(str(entry.get("url") or ""))
    if not parsed.hostname or parsed.username is None:
        return None
    username = unquote(parsed.username)
    if parsed.password is None:
        return PackageCredential(
            ecosystem=ecosystem,
            registry_url=registry_url,
            username=None,
            secret=username,
            auth_type="bearer",
            source=source,
            source_file=source_file,
        )
    return PackageCredential(
        ecosystem=ecosystem,
        registry_url=registry_url,
        username=username,
        secret=unquote(parsed.password),
        auth_type="basic",
        source=source,
        source_file=source_file,
    )


def _mobile_registry_url_from_url(url: str) -> str:
    value = str(url).strip()
    if value.startswith("//"):
        value = f"https:{value}"
    parsed = urlsplit(value)
    if not parsed.hostname:
        return _strip_url_userinfo(value).split("?", 1)[0].split("#", 1)[0]
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        host = parsed.netloc.rsplit("@", 1)[-1]
    else:
        if port:
            host = f"{host}:{port}"
    return urlunsplit((parsed.scheme or "https", host, parsed.path, "", ""))


def _strip_url_userinfo(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url.split("?", 1)[0].split("#", 1)[0]
    if not parsed.hostname:
        return url
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        safe_netloc = parsed.netloc.rsplit("@", 1)[-1]
        return urlunsplit(
            (
                parsed.scheme,
                safe_netloc,
                parsed.path,
                parsed.query,
                parsed.fragment,
            )
        )
    if port:
        host = f"{host}:{port}"
    return urlunsplit(
        (parsed.scheme, host, parsed.path, parsed.query, parsed.fragment)
    )


def _redact_url_for_diagnostics(url: str) -> str:
    """Strip URL auth material and signed query data for diagnostics."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url.split("?", 1)[0].split("#", 1)[0]
    if not parsed.hostname:
        return _strip_url_userinfo(url).split("?", 1)[0].split("#", 1)[0]
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        host = parsed.netloc.rsplit("@", 1)[-1]
    else:
        if port:
            host = f"{host}:{port}"
    return urlunsplit((parsed.scheme, host, parsed.path, "", ""))


def _parse_key_value_lines(text: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")) or "=" not in line:
            continue
        key, value = line.split("=", 1)
        entries.append((key.strip(), value.strip().strip("\"'")))
    return entries


def _npm_auth_key_to_url(
    key: str,
    declared_registry_urls: list[str] | None = None,
) -> str:
    path = key[2:] if key.startswith("//") else key
    stripped = path.rstrip("/")
    for registry_url in declared_registry_urls or []:
        declared = _normalize_url(registry_url)
        if declared is None:
            continue
        for scheme in ("http", "https"):
            candidate = _normalize_url(f"{scheme}://{stripped}")
            if candidate is None:
                continue
            if (
                candidate.host == declared.host
                and candidate.port == declared.port
                and candidate.path == declared.path
            ):
                return registry_url.rstrip("/")
    return f"https://{stripped}"


def _resolve_runtime_token(
    value: str | None,
    runtime_env: dict[str, str],
) -> str | None:
    if not value:
        return None
    match = _ENV_REF_RE.match(value.strip())
    if match:
        return runtime_env.get(match.group(1))
    return value


def _decode_npm_password(value: str | None) -> str | None:
    if value is None:
        return None
    decoded = _safe_b64decode(value)
    return decoded or value


def _safe_b64decode(value: str) -> str:
    try:
        return base64.b64decode(value).decode()
    except Exception:
        return ""


def _credential_secrets(credentials: list[PackageCredential]) -> set[str]:
    secrets: set[str] = set()
    for credential in credentials:
        if credential.secret:
            secrets.add(credential.secret)
        if credential.username and credential.secret is not None:
            secrets.add(f"{credential.username}:{credential.secret}")
            secrets.add(
                base64.b64encode(
                    f"{credential.username}:{credential.secret}".encode()
                ).decode()
            )
    return secrets


def _redacted_sources(
    context: PackageCredentialContext,
) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str]] = set()
    sources: list[dict[str, Any]] = []
    for registry in context.registries:
        key = (registry.ecosystem, registry.source, registry.source_file)
        if key in seen:
            continue
        seen.add(key)
        related_credentials = [
            credential
            for credential in context.credentials
            if credential.ecosystem == registry.ecosystem
            and credential.source == registry.source
            and credential.source_file == registry.source_file
        ]
        sources.append(
            {
                "ecosystem": registry.ecosystem,
                "source": registry.source,
                "source_file": registry.source_file,
                "username_present": any(
                    credential.username is not None
                    for credential in related_credentials
                ),
                "secret_present": any(
                    bool(credential.secret)
                    for credential in related_credentials
                ),
            }
        )
    for credential in context.credentials:
        key = (credential.ecosystem, credential.source, credential.source_file)
        if key in seen:
            continue
        seen.add(key)
        sources.append(
            {
                "ecosystem": credential.ecosystem,
                "source": credential.source,
                "source_file": credential.source_file,
                "username_present": credential.username is not None,
                "secret_present": bool(credential.secret),
            }
        )
    return sources


def _iter_existing_files(workspace: Path, file_names: set[str]):
    if not workspace.exists():
        return
    if workspace.is_file() and workspace.name in file_names:
        yield workspace
        return
    for path in workspace.rglob("*"):
        if path.is_file() and path.name in file_names:
            yield path


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _relative_source_file(workspace: Path, path: Path) -> str:
    try:
        return str(path.relative_to(workspace))
    except ValueError:
        return str(path)


def _load_toml(path: Path) -> dict[str, Any]:
    if tomllib is None or not path.exists():
        return {}
    try:
        return tomllib.loads(_read_text(path))
    except tomllib.TOMLDecodeError:
        return {}


def _add_valid_url(urls: set[str], url: str) -> None:
    cleaned = _strip_url_userinfo(url.strip())
    if _normalize_url(cleaned):
        urls.add(cleaned)


def _dedupe_registries(
    registries: list[PackageRegistry],
) -> list[PackageRegistry]:
    seen: set[tuple[str, str, str, str | None]] = set()
    result: list[PackageRegistry] = []
    for registry in registries:
        key = (
            registry.ecosystem,
            _normalized_key(registry.registry_url),
            registry.source,
            registry.scope,
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(registry)
    return result


def _dedupe_credentials(
    credentials: list[PackageCredential],
) -> list[PackageCredential]:
    seen: set[tuple[str, str, str, str, str | None, str | None]] = set()
    result: list[PackageCredential] = []
    for credential in credentials:
        key = (
            credential.ecosystem,
            _normalized_key(credential.registry_url),
            credential.source,
            credential.auth_type,
            credential.username,
            credential.scope,
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(credential)
    return result


def _normalized_key(url: str) -> str:
    normalized = _normalize_url(url)
    if normalized is None:
        return url
    return (
        f"{normalized.scheme}://{normalized.host}:{normalized.port}"
        f"{normalized.path}"
    )
