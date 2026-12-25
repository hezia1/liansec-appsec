"""Shared Java SCA resolver runtime profile."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from backend.core.ca_bundle import ensure_ca_bundle
from backend.core.config import get_setting
from backend.services.maven_credentials import (
    find_credential_for_url,
    generate_gradle_init_script,
    generate_maven_settings_xml,
    get_maven_credentials,
)
from backend.services.package_credential_resolver import PackageCredentialContext

logger = logging.getLogger(__name__)

_DEFAULT_GRADLE_HOME = "/app/data/.gradle"
_DEFAULT_MAVEN_HOME = "/app/data/.m2"
_CERTS_DIR = "/app/certs"


@dataclass(frozen=True)
class JavaResolverContext:
    enabled: bool
    gradle_home: str
    maven_home: str
    env: dict[str, str] = field(default_factory=dict)
    maven_settings_path: str | None = None
    gradle_init_path: str | None = None
    credentials_summary: list[dict] = field(default_factory=list)
    proxy_configured: bool = False
    custom_ca_configured: bool = False
    resolver_home_mode: str = "managed"
    gradle_home_forced: bool = True
    maven_repo_local_forced: bool = True
    _temp_dirs: tuple[tempfile.TemporaryDirectory, ...] = field(
        default_factory=tuple,
        repr=False,
        compare=False,
    )

    def cleanup(self) -> None:
        """Remove scan-local resolver homes that contain project credentials."""
        for temp_dir in self._temp_dirs:
            try:
                temp_dir.cleanup()
            except Exception:
                logger.debug("Failed to cleanup Java resolver temp dir")

    def __del__(self) -> None:
        self.cleanup()

    def diagnostic_summary(self) -> dict:
        return {
            "enabled": self.enabled,
            "gradle_home": self.gradle_home,
            "maven_home": self.maven_home,
            "credential_matches": len(self.credentials_summary),
            "credentials": self.credentials_summary,
            "proxy_configured": self.proxy_configured,
            "custom_ca_configured": self.custom_ca_configured,
            "resolver_home_mode": self.resolver_home_mode,
            "gradle_home_forced": self.gradle_home_forced,
            "maven_repo_local_forced": self.maven_repo_local_forced,
        }


def _setting_bool(key: str, default: bool) -> bool:
    value = get_setting(key, "true" if default else "false")
    if isinstance(value, bool):
        return value

    text = str(value or "").strip().lower()
    if text in {"1", "true", "yes", "y", "on"}:
        return True
    if text in {"0", "false", "no", "n", "off"}:
        return False
    return default


def _maven_credentials_from_context(
    credential_context: PackageCredentialContext | None,
) -> list[dict] | None:
    """Convert PackageCredentialContext Maven entries for legacy helpers."""
    if credential_context is None:
        return None

    credentials: list[dict] = []
    for credential in credential_context.credentials:
        if credential.ecosystem != "maven":
            continue
        credentials.append(
            {
                "url": credential.registry_url,
                "username": credential.username or "",
                "password": credential.secret,
                "source": credential.source,
                "source_file": credential.source_file,
                "label": credential.scope or "",
                "auth_type": credential.auth_type,
            }
        )
    return credentials


def _maven_credentials_for_context(
    credential_context: PackageCredentialContext | None,
) -> list[dict] | None:
    credentials = _maven_credentials_from_context(credential_context)
    if credentials is not None:
        return credentials
    return get_maven_credentials()


def _has_project_maven_credentials(
    credential_context: PackageCredentialContext | None,
) -> bool:
    """Return True when Maven credentials came from the scanned project."""
    if credential_context is None:
        return False
    return any(
        credential.ecosystem == "maven" and credential.source != "settings"
        for credential in credential_context.credentials
    )


def _credential_summary(
    repo_urls: list[str] | None,
    credential_context: PackageCredentialContext | None = None,
) -> list[dict]:
    if credential_context is not None:
        redacted = credential_context.redacted()
        return [
            source
            for source in redacted.get("sources", [])
            if source.get("ecosystem") == "maven"
        ]

    creds = get_maven_credentials()
    summary = []
    for cred in creds:
        credential_url = str(cred.get("url") or "").rstrip("/")
        if not credential_url:
            continue
        if repo_urls and not any(
            find_credential_for_url(repo_url, [cred]) for repo_url in repo_urls
        ):
            continue

        parsed = urlparse(credential_url)
        summary.append(
            {
                "url_host": parsed.netloc,
                "url_path": parsed.path,
                "username_present": bool(cred.get("username")),
            }
        )
    return summary


def _build_java_truststore(ca_bundle: str, maven_home: str) -> str | None:
    """Convert the platform PEM bundle into a Java-compatible PKCS12 store."""
    keytool = shutil.which("keytool")
    if not keytool:
        logger.info(
            "Skipping Java truststore generation: no keytool"
        )
        return None
    if not os.path.isfile(ca_bundle):
        logger.info(
            "Skipping Java truststore generation: missing CA bundle %s",
            ca_bundle,
        )
        return None

    truststore_path = os.path.join(maven_home, "liansec-java-truststore.p12")
    tmp_truststore_path = f"{truststore_path}.tmp"
    if os.path.exists(tmp_truststore_path):
        os.unlink(tmp_truststore_path)

    try:
        result = subprocess.run(
            [
                keytool,
                "-importcert",
                "-noprompt",
                "-storetype",
                "PKCS12",
                "-storepass",
                "changeit",
                "-keystore",
                tmp_truststore_path,
                "-alias",
                "liansec-platform-ca",
                "-file",
                ca_bundle,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception as exc:
        logger.warning("Failed to generate Java truststore: %s", exc)
        return None

    if result.returncode != 0:
        stderr = (result.stderr or "").strip().replace("\n", " ")
        logger.warning(
            "Java truststore generation failed: %s",
            stderr[-500:],
        )
        if os.path.exists(tmp_truststore_path):
            os.unlink(tmp_truststore_path)
        return None

    if not os.path.isfile(tmp_truststore_path):
        return None

    os.replace(tmp_truststore_path, truststore_path)
    return truststore_path if os.path.isfile(truststore_path) else None


def _append_opt(env: dict[str, str], key: str, value: str) -> None:
    env[key] = f"{env.get(key, '')} {value}".strip()


def _mounted_ca_certs_present() -> bool:
    try:
        return any(Path(_CERTS_DIR).glob("*.crt"))
    except OSError:
        return False


def _home_outside_workspace(
    configured_home: str,
    default_home: str,
    workspace_path: Path,
    setting_key: str,
) -> str:
    try:
        configured_path = Path(configured_home).resolve()
        if not configured_path.is_relative_to(workspace_path):
            return configured_home
    except OSError:
        logger.warning(
            "Unable to resolve Java resolver home from %s: %s",
            setting_key,
            configured_home,
        )
        return configured_home

    logger.warning(
        "Java resolver home from %s is inside workspace; using %s",
        setting_key,
        default_home,
    )
    try:
        default_path = Path(default_home).resolve()
        if default_path.is_relative_to(workspace_path):
            logger.warning(
                "Default Java resolver home for %s is also inside workspace",
                setting_key,
            )
            raise ValueError(
                f"{setting_key} resolves inside workspace and no safe "
                "default Java resolver home is available"
            )
    except OSError:
        logger.warning(
            "Unable to resolve default Java resolver home for %s: %s",
            setting_key,
            default_home,
        )
    return default_home


def build_java_resolver_context(
    workspace_dir: str,
    repo_urls: list[str] | None = None,
    package_credentials: PackageCredentialContext | None = None,
) -> JavaResolverContext:
    enabled = _setting_bool("java_resolver_enabled", True)
    gradle_home = str(
        get_setting("java_resolver_gradle_home", _DEFAULT_GRADLE_HOME)
        or _DEFAULT_GRADLE_HOME
    )
    maven_home = str(
        get_setting("java_resolver_maven_home", _DEFAULT_MAVEN_HOME)
        or _DEFAULT_MAVEN_HOME
    )
    proxy_url = str(get_setting("java_resolver_proxy_url", "") or "").strip()
    custom_ca = str(get_setting("custom_ca_cert", "") or "").strip()
    env = dict(os.environ)

    if not enabled:
        return JavaResolverContext(
            enabled=False,
            gradle_home=gradle_home,
            maven_home=maven_home,
            env=env,
            resolver_home_mode="disabled",
            gradle_home_forced=False,
            maven_repo_local_forced=False,
        )

    workspace_path = Path(workspace_dir).resolve()
    project_maven_credentials = _has_project_maven_credentials(
        package_credentials
    )
    maven_credentials = _maven_credentials_for_context(package_credentials)
    custom_ca_requested = bool(custom_ca or _mounted_ca_certs_present())
    managed_runtime_required = bool(
        project_maven_credentials
        or maven_credentials
        or proxy_url
        or custom_ca_requested
    )
    temp_dirs: tuple[tempfile.TemporaryDirectory, ...] = ()

    if managed_runtime_required:
        gradle_home = _home_outside_workspace(
            gradle_home,
            _DEFAULT_GRADLE_HOME,
            workspace_path,
            "java_resolver_gradle_home",
        )
        maven_home = _home_outside_workspace(
            maven_home,
            _DEFAULT_MAVEN_HOME,
            workspace_path,
            "java_resolver_maven_home",
        )

        if project_maven_credentials:
            runtime_root = str(
                get_setting(
                    "sca_package_credentials_runtime_dir",
                    "/app/data/.sca-runtime",
                )
                or "/app/data/.sca-runtime"
            )
            runtime_root = _home_outside_workspace(
                runtime_root,
                "/app/data/.sca-runtime",
                workspace_path,
                "sca_package_credentials_runtime_dir",
            )
            Path(runtime_root).mkdir(parents=True, exist_ok=True)
            gradle_tmp = tempfile.TemporaryDirectory(
                prefix="java-gradle-",
                dir=runtime_root,
            )
            maven_tmp = tempfile.TemporaryDirectory(
                prefix="java-maven-",
                dir=runtime_root,
            )
            temp_dirs = (gradle_tmp, maven_tmp)
            gradle_home = gradle_tmp.name
            maven_home = maven_tmp.name

        Path(gradle_home).mkdir(parents=True, exist_ok=True)
        Path(maven_home).mkdir(parents=True, exist_ok=True)

        env["GRADLE_USER_HOME"] = gradle_home
        _append_opt(
            env,
            "MAVEN_OPTS",
            f"-Dmaven.repo.local={os.path.join(maven_home, 'repository')}",
        )
    else:
        gradle_home = str(env.get("GRADLE_USER_HOME") or "")
        maven_home = ""

    custom_ca_configured = False
    if custom_ca_requested:
        ensure_ca_bundle()
        ca_bundle = os.environ.get("SSL_CERT_FILE")
        if ca_bundle:
            env["SSL_CERT_FILE"] = ca_bundle
            env["REQUESTS_CA_BUNDLE"] = ca_bundle
            truststore_path = _build_java_truststore(ca_bundle, maven_home)
            if truststore_path:
                custom_ca_configured = True
                truststore_opts = (
                    f"-Djavax.net.ssl.trustStore={truststore_path} "
                    "-Djavax.net.ssl.trustStorePassword=changeit "
                    "-Djavax.net.ssl.trustStoreType=PKCS12"
                )
                _append_opt(env, "MAVEN_OPTS", truststore_opts)
                _append_opt(env, "GRADLE_OPTS", truststore_opts)

    proxy_configured = bool(proxy_url)
    if proxy_configured:
        env["HTTP_PROXY"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url

    maven_settings_path = None
    gradle_init_path = None
    if managed_runtime_required:
        maven_settings_path = generate_maven_settings_xml(
            repo_urls=repo_urls,
            settings_dir=maven_home,
            credentials=maven_credentials,
        )
        gradle_init_path = generate_gradle_init_script(
            gradle_home=gradle_home,
            repo_urls=repo_urls,
            credentials=maven_credentials,
        )

    return JavaResolverContext(
        enabled=True,
        gradle_home=gradle_home,
        maven_home=maven_home,
        env=env,
        maven_settings_path=maven_settings_path,
        gradle_init_path=gradle_init_path,
        credentials_summary=_credential_summary(repo_urls, package_credentials),
        proxy_configured=proxy_configured,
        custom_ca_configured=custom_ca_configured,
        resolver_home_mode="managed" if managed_runtime_required else "ambient",
        gradle_home_forced=managed_runtime_required,
        maven_repo_local_forced=managed_runtime_required,
        _temp_dirs=temp_dirs,
    )
