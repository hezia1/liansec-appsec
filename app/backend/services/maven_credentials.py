"""Maven repository credential management.

Provides credential lookup, authenticated HTTP requests, and settings.xml
generation for Maven/Gradle builds that need to access private repositories
(Nexus, Artifactory, etc.).

Credentials are stored in the `maven_repo_credentials` Setting as a JSON
array: [{"url": "https://nexus.example.com", "username": "user",
"password": "token"}]

URL matching uses normalized scheme/host/default-port/path-boundary matching.
"""
from __future__ import annotations

import json
import logging
import os
from base64 import b64encode
from typing import Optional
from urllib.parse import urlsplit
from urllib.error import URLError
from urllib.request import Request, urlopen

from backend.services.package_credential_resolver import (
    _strip_url_userinfo,
    registry_url_matches,
)

logger = logging.getLogger(__name__)

_MAVEN_SETTINGS_DIR = "/app/data/.m2"
_MAVEN_SETTINGS_PATH = os.path.join(_MAVEN_SETTINGS_DIR, "settings.xml")
_SOURCE_PRIORITY = {"settings": 2, "project_file": 1}


def get_maven_credentials() -> list[dict]:
    """Load maven_repo_credentials from Settings."""
    try:
        from backend.core.config import get_setting
        raw = get_setting("maven_repo_credentials", "[]")
        creds = json.loads(raw)
        if isinstance(creds, list):
            return [c for c in creds if c.get("url")]
    except Exception as e:
        logger.debug("Failed to load maven_repo_credentials: %s", e)
    return []


def find_credential_for_url(
    url: str,
    creds: list[dict] | None = None,
) -> Optional[dict]:
    """Find matching credential for a URL using normalized boundaries.

    Settings credentials win over project-file credentials. Within the same
    source, the longest normalized registry URL wins.
    """
    if creds is None:
        creds = [
            {**c, "source": c.get("source") or "settings"}
            for c in get_maven_credentials()
        ]
    if not creds:
        return None

    best: Optional[dict] = None
    best_rank: tuple[int, int] = (-1, -1)
    for c in creds:
        prefix = str(c.get("url") or "").strip()
        if (
            not prefix
            or _has_userinfo(prefix)
            or _has_userinfo(url)
            or not registry_url_matches(url, prefix)
        ):
            continue
        source_priority = _SOURCE_PRIORITY.get(str(c.get("source") or ""), 0)
        rank = (source_priority, _registry_match_length(prefix))
        if rank > best_rank:
            best = c
            best_rank = rank
    return best


def urlopen_with_auth(
    url: str,
    timeout: int = 15,
    creds: list[dict] | None = None,
) -> bytes | None:
    """Fetch a URL, injecting Basic Auth if credentials match.

    Returns response body bytes or None on failure.
    """
    cred = find_credential_for_url(url, creds)
    req = Request(url)
    if cred and cred.get("username"):
        token = b64encode(
            f"{cred['username']}:{_credential_password(cred)}".encode()
        ).decode()
        req.add_header("Authorization", f"Basic {token}")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except (URLError, OSError):
        return None


def generate_maven_settings_xml(
    repo_urls: list[str] | None = None,
    settings_dir: str | None = None,
    credentials: list[dict] | None = None,
) -> str | None:
    """Generate a Maven settings.xml with credentials for known repos.

    If repo_urls is provided, only generates entries for those repos.
    Otherwise generates entries for all configured credentials.
    If credentials is provided, uses those explicit credentials instead of
    loading Settings.
    If settings_dir is provided, writes settings.xml there. Otherwise preserves
    the legacy default path.

    Returns the path to the generated settings.xml, or None if no credentials.
    """
    creds = credentials if credentials is not None else get_maven_credentials()
    if not creds:
        return None

    servers = []
    mirrors = []
    matched_creds = _effective_credentials_for_repo_urls(repo_urls, creds)

    for i, c in enumerate(matched_creds):
        prefix = _safe_repo_url(c.get("url"))
        if not prefix:
            continue
        server_id = f"liansec-repo-{i}"

        servers.append(
            f"    <server>\n"
            f"      <id>{_xml_escape(server_id)}</id>\n"
            "      <username>"
            f"{_xml_escape(c.get('username', ''))}</username>\n"
            "      <password>"
            f"{_xml_escape(_credential_password(c))}</password>\n"
            f"    </server>"
        )

        # Mirror: route all traffic matching this prefix through this server
        # Use mirrorOf=* for a single credential, common with one Nexus.
        # Otherwise use mirrorOf=external:* to catch all external repos
        mirror_of = "*" if len(matched_creds) == 1 else "external:*"
        mirrors.append(
            f"    <mirror>\n"
            f"      <id>{_xml_escape(server_id)}</id>\n"
            f"      <mirrorOf>{mirror_of}</mirrorOf>\n"
            f"      <url>{_xml_escape(prefix)}</url>\n"
            f"    </mirror>"
        )

    settings_root = settings_dir or _MAVEN_SETTINGS_DIR
    settings_path = os.path.join(settings_root, "settings.xml")
    if not servers:
        if os.path.isfile(settings_path):
            return settings_path
        return None

    settings_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<settings>\n"
        "  <servers>\n"
        + "\n".join(servers)
        + "\n  </servers>\n"
        "  <mirrors>\n"
        + "\n".join(mirrors)
        + "\n  </mirrors>\n"
        "</settings>\n"
    )

    os.makedirs(settings_root, exist_ok=True)
    with open(settings_path, "w") as f:
        f.write(settings_xml)
    os.chmod(settings_path, 0o600)

    logger.info(
        "Generated Maven settings.xml with %d server(s) at %s",
        len(servers),
        settings_path,
    )
    return settings_path


def generate_gradle_properties(
    repo_urls: list[str] | None = None,
    credentials: list[dict] | None = None,
) -> dict[str, str]:
    """Generate Gradle-compatible credential properties.

    Returns dict of property key -> value to write into gradle.properties.
    Gradle build files reference these as project.findProperty("key").

    Also returns the properties as env vars for injection.
    """
    creds = credentials if credentials is not None else get_maven_credentials()
    if not creds:
        return {}

    props = {}
    for i, c in enumerate(_effective_credentials_for_repo_urls(repo_urls, creds)):
        prefix = _safe_repo_url(c.get("url"))
        if not prefix:
            continue
        # Use index-based keys that are stable
        props[f"liansecRepoUsername{i}"] = c.get("username", "")
        props[f"liansecRepoPassword{i}"] = _credential_password(c)

    return props


def generate_gradle_init_script(
    gradle_home: str,
    repo_urls: list[str] | None = None,
    credentials: list[dict] | None = None,
) -> str | None:
    """Write an init.gradle that injects credentials for matching repos."""
    creds = credentials if credentials is not None else get_maven_credentials()
    if not creds:
        return None

    init_script_parts = [
        "import java.net.URI\n"
        "import java.util.Locale\n"
        "import org.gradle.api.artifacts.repositories.MavenArtifactRepository\n\n"
        "def liansecNormalizeUri = { raw ->\n"
        "  try {\n"
        "    URI uri = raw instanceof URI ? raw : new URI(raw.toString())\n"
        "    if (!uri.scheme || !uri.host || uri.userInfo != null) {\n"
        "      return null\n"
        "    }\n"
        "    def scheme = uri.scheme.toLowerCase(Locale.ROOT)\n"
        "    if (!(scheme in ['http', 'https'])) {\n"
        "      return null\n"
        "    }\n"
        "    int port = uri.port >= 0 ? uri.port : "
        "(scheme == 'https' ? 443 : 80)\n"
        "    def host = uri.host.toLowerCase(Locale.ROOT).replaceAll(/\\.$/, '')\n"
        "    def path = (uri.path ?: '/').replaceAll('/+', '/')\n"
        "    if (!path.startsWith('/')) {\n"
        "      path = '/' + path\n"
        "    }\n"
        "    if (path.length() > 1 && path.endsWith('/')) {\n"
        "      path = path.substring(0, path.length() - 1)\n"
        "    }\n"
        "    return [scheme: scheme, host: host, port: port, path: path]\n"
        "  } catch (Exception ignored) {\n"
        "    return null\n"
        "  }\n"
        "}\n\n"
        "def liansecUriMatches = { credentialUrl, repoUrl ->\n"
        "  def candidate = liansecNormalizeUri(credentialUrl)\n"
        "  def target = liansecNormalizeUri(repoUrl)\n"
        "  if (candidate == null || target == null) {\n"
        "    return false\n"
        "  }\n"
        "  if (candidate.scheme != target.scheme || "
        "candidate.host != target.host || candidate.port != target.port) {\n"
        "    return false\n"
        "  }\n"
        "  if (candidate.path == '/') {\n"
        "    return true\n"
        "  }\n"
        "  return target.path == candidate.path || "
        "target.path.startsWith(candidate.path + '/')\n"
        "}\n\n"
        "allprojects {\n  repositories {\n    all { repo ->\n"
    ]
    matched_creds = _effective_credentials_for_repo_urls(repo_urls, creds)
    for c in matched_creds:
        prefix = _safe_repo_url(c.get("url"))
        username = c.get("username", "")
        password = _credential_password(c)
        if not prefix:
            continue
        if not username:
            continue
        init_script_parts.append(
            f'      if (repo instanceof MavenArtifactRepository && '
            f'liansecUriMatches("{_groovy_escape(prefix)}", repo.url)) {{\n'
            f'        repo.credentials {{\n'
            f'          username = "{_groovy_escape(username)}"\n'
            f'          password = "{_groovy_escape(password)}"\n'
            f'        }}\n'
            f'      }}\n'
        )

    if len(init_script_parts) == 1:
        return None

    init_script_parts.append('    }\n  }\n}\n')

    os.makedirs(gradle_home, exist_ok=True)
    init_path = os.path.join(gradle_home, "init.gradle")
    with open(init_path, "w") as f:
        f.write("".join(init_script_parts))
    os.chmod(init_path, 0o600)

    logger.info(
        "Generated Gradle init.gradle with credentials at %s",
        init_path,
    )
    return init_path


def inject_gradle_credentials(
    gradle_home: str,
    repo_urls: list[str] | None = None,
    credentials: list[dict] | None = None,
) -> None:
    """Write credential properties into gradle.properties.

    Also writes an init.gradle that injects credentials for all repositories
    matching the configured URLs — this works without modifying the project's
    build.gradle.
    """
    generate_gradle_init_script(
        gradle_home,
        repo_urls=repo_urls,
        credentials=credentials,
    )


def _registry_match_length(registry_url: str) -> int:
    normalized = _local_normalize_url(registry_url)
    if normalized is None:
        return len(str(registry_url or "").rstrip("/"))
    scheme, host, port, path = normalized
    return len(f"{scheme}://{host}:{port}{path}")


def _effective_credentials_for_repo_urls(
    repo_urls: list[str] | None,
    creds: list[dict],
) -> list[dict]:
    """Return the selected Maven credential for each repo URL.

    The generated Maven/Gradle config must mirror find_credential_for_url()
    priority: Settings credentials outrank project-file credentials, then the
    longest matching registry wins. Without repo URLs, keep valid credentials in
    input order because there is no target URL to rank against.
    """
    if not repo_urls:
        return [c for c in creds if _safe_repo_url(c.get("url"))]

    selected: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    safe_repo_urls = [
        safe_url
        for raw_url in repo_urls
        if (safe_url := _safe_repo_url(raw_url))
    ]
    safe_creds = [
        {**c, "url": safe_url}
        for c in creds
        if (safe_url := _safe_repo_url(c.get("url")))
    ]
    for repo_url in safe_repo_urls:
        match = find_credential_for_url(repo_url, safe_creds)
        if not match:
            continue
        key = (
            str(match.get("url") or ""),
            str(match.get("username") or ""),
            _credential_password(match),
            str(match.get("source") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        selected.append(match)
    return selected


def _safe_repo_url(url: object) -> str:
    value = str(url or "").strip()
    if not value:
        return ""
    try:
        value = _strip_url_userinfo(value)
    except Exception:
        return ""
    if _local_normalize_url(value) is None:
        return ""
    return value.rstrip("/")


def _has_userinfo(url: str) -> bool:
    try:
        parsed = urlsplit(str(url or ""))
    except Exception:
        return True
    return bool(parsed.username or parsed.password)


def _local_normalize_url(url: str) -> tuple[str, str, int, str] | None:
    try:
        parsed = urlsplit(str(url or "").strip())
    except Exception:
        return None
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        return None
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError:
        return None
    path = parsed.path or "/"
    while "//" in path:
        path = path.replace("//", "/")
    if not path.startswith("/"):
        path = f"/{path}"
    if len(path) > 1:
        path = path.rstrip("/")
    return (
        parsed.scheme.lower(),
        parsed.hostname.rstrip(".").lower(),
        port,
        path,
    )


def _xml_escape(s: str) -> str:
    """Escape XML special characters."""
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _credential_password(credential: dict) -> str:
    """Return the password field used by legacy and package credentials."""
    return str(credential.get("password", credential.get("secret", "")) or "")


def _groovy_escape(s: str) -> str:
    """Escape characters for Groovy string literals."""
    return json.dumps(s)[1:-1].replace("$", "\\$")
