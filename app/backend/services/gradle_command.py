"""Gradle command selection for SCA dependency resolution."""
from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path


_GRADLE_DIST_RE = re.compile(r"gradle-([0-9][0-9A-Za-z_.-]*)-(?:all|bin)\.zip")


@dataclass(frozen=True)
class GradleCommandCandidate:
    path: str
    source: str
    version: str | None = None
    wrapper_path: str | None = None
    distribution_url: str | None = None
    java_home: str | None = None


def gradle_command_candidates(workspace_dir: str) -> list[GradleCommandCandidate]:
    """Return image-first Gradle command candidates for a project.

    When a project pins a wrapper distribution version and the worker image
    already has that Gradle version, prefer the image binary to avoid wrapper
    network bootstrap. The project wrapper remains a fallback so uncommon
    versions can still resolve when customer policy allows the download.
    """
    wrapper_path, distribution_url, wrapper_version = _gradle_wrapper_info(
        workspace_dir
    )
    candidates: list[GradleCommandCandidate] = []

    matching_image_gradle = _find_image_gradle(wrapper_version, allow_default=False)
    if matching_image_gradle and matching_image_gradle != wrapper_path:
        candidates.append(
            _image_candidate(
                matching_image_gradle,
                wrapper_path,
                distribution_url,
                wrapper_version,
            )
        )

    if wrapper_path and wrapper_path not in {candidate.path for candidate in candidates}:
        candidates.append(
            GradleCommandCandidate(
                path=wrapper_path,
                source="wrapper",
                version=wrapper_version,
                wrapper_path=wrapper_path,
                distribution_url=distribution_url,
                java_home=_java_home_for_gradle(wrapper_version),
            )
        )

    default_image_gradle = _find_image_gradle(wrapper_version, allow_default=True)
    if (
        default_image_gradle
        and default_image_gradle not in {candidate.path for candidate in candidates}
    ):
        candidates.append(
            _image_candidate(
                default_image_gradle,
                wrapper_path,
                distribution_url,
                wrapper_version,
            )
        )

    return candidates


def gradle_env_for_candidate(
    base_env: dict[str, str] | None,
    candidate: GradleCommandCandidate,
) -> dict[str, str] | None:
    """Return an env adjusted for the selected local Gradle/JDK candidate."""
    if base_env is None:
        env = os.environ.copy()
    else:
        env = dict(base_env)
    if candidate.java_home:
        env["JAVA_HOME"] = candidate.java_home
        env["PATH"] = (
            f"{candidate.java_home}/bin:"
            f"{env.get('PATH', os.environ.get('PATH', ''))}"
        )
    return env


def gradle_runtime_diagnostic(env: dict[str, str] | None) -> dict:
    """Return a credential-safe Gradle runtime environment summary."""
    effective_env = env or os.environ
    gradle_home = effective_env.get("GRADLE_USER_HOME")
    ssl_cert_file = effective_env.get("SSL_CERT_FILE")
    requests_ca_bundle = effective_env.get("REQUESTS_CA_BUNDLE")
    gradle_opts = str(effective_env.get("GRADLE_OPTS") or "")
    java_opts = str(effective_env.get("JAVA_OPTS") or "")
    java_tool_options = str(effective_env.get("JAVA_TOOL_OPTIONS") or "")

    init_gradle = None
    gradle_properties = None
    init_d_files: list[str] = []
    if gradle_home:
        gradle_home_path = Path(gradle_home)
        init_gradle = gradle_home_path / "init.gradle"
        gradle_properties = gradle_home_path / "gradle.properties"
        init_d = gradle_home_path / "init.d"
        if init_d.is_dir():
            try:
                init_d_files = sorted(
                    child.name for child in init_d.iterdir() if child.is_file()
                )[:20]
            except OSError:
                init_d_files = []

    return {
        "java_home": effective_env.get("JAVA_HOME"),
        "gradle_user_home": gradle_home,
        "gradle_user_home_exists": (
            os.path.isdir(gradle_home) if gradle_home else False
        ),
        "gradle_init_gradle_exists": (
            init_gradle.is_file() if init_gradle else False
        ),
        "gradle_properties_exists": (
            gradle_properties.is_file() if gradle_properties else False
        ),
        "gradle_init_d_files": init_d_files,
        "gradle_opts_present": bool(gradle_opts),
        "gradle_opts_has_truststore": "javax.net.ssl.trustStore" in gradle_opts,
        "java_opts_present": bool(java_opts),
        "java_opts_has_truststore": "javax.net.ssl.trustStore" in java_opts,
        "java_tool_options_present": bool(java_tool_options),
        "java_tool_options_has_truststore": (
            "javax.net.ssl.trustStore" in java_tool_options
        ),
        "ssl_cert_file": ssl_cert_file,
        "ssl_cert_file_exists": (
            os.path.isfile(ssl_cert_file) if ssl_cert_file else False
        ),
        "requests_ca_bundle": requests_ca_bundle,
        "requests_ca_bundle_exists": (
            os.path.isfile(requests_ca_bundle)
            if requests_ca_bundle
            else False
        ),
        "http_proxy_present": bool(effective_env.get("HTTP_PROXY")),
        "https_proxy_present": bool(effective_env.get("HTTPS_PROXY")),
        "no_proxy_present": bool(effective_env.get("NO_PROXY")),
    }


def gradle_candidate_diagnostic(candidate: GradleCommandCandidate) -> dict:
    """Return redaction-safe command-selection diagnostic fields."""
    return {
        "command_source": candidate.source,
        "gradle_version": candidate.version,
        "project_wrapper": candidate.wrapper_path,
        "wrapper_distribution_url": candidate.distribution_url,
        "wrapper_bypassed": candidate.source == "image",
        "java_home": candidate.java_home,
    }


def _gradle_wrapper_info(
    workspace_dir: str,
) -> tuple[str | None, str | None, str | None]:
    for name in ("gradlew", "gradlew.bat"):
        wrapper = Path(workspace_dir) / name
        if not wrapper.is_file():
            continue
        if name == "gradlew":
            _normalize_unix_wrapper_line_endings(wrapper)
        distribution_url = _read_distribution_url(
            Path(workspace_dir)
            / "gradle"
            / "wrapper"
            / "gradle-wrapper.properties"
        )
        return str(wrapper), distribution_url, _version_from_distribution_url(
            distribution_url
        )
    return None, None, None


def _normalize_unix_wrapper_line_endings(path: Path) -> bool:
    try:
        data = path.read_bytes()
    except OSError:
        return False
    normalized = data.replace(b"\r\n", b"\n")
    if normalized == data:
        return False
    try:
        path.write_bytes(normalized)
    except OSError:
        return False
    return True


def _read_distribution_url(path: Path) -> str | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip() != "distributionUrl":
            continue
        return value.strip().replace(r"\:", ":")
    return None


def _version_from_distribution_url(url: str | None) -> str | None:
    if not url:
        return None
    match = _GRADLE_DIST_RE.search(url)
    return match.group(1) if match else None


def _version_from_gradle_path(path: str) -> str | None:
    match = re.search(r"gradle-([0-9][0-9A-Za-z_.-]*)/", path)
    return match.group(1) if match else None


def _image_candidate(
    image_gradle: str,
    wrapper_path: str | None,
    distribution_url: str | None,
    wrapper_version: str | None,
) -> GradleCommandCandidate:
    version = _version_from_gradle_path(image_gradle) or wrapper_version
    return GradleCommandCandidate(
        path=image_gradle,
        source="image",
        version=version,
        wrapper_path=wrapper_path,
        distribution_url=distribution_url,
        java_home=_java_home_for_gradle(version),
    )


def _find_image_gradle(version: str | None, *, allow_default: bool) -> str | None:
    roots = [
        value.strip()
        for value in os.environ.get(
            "LIANSEC_GRADLE_IMAGE_ROOTS",
            "/opt/gradle,/usr/local/gradle",
        ).split(",")
        if value.strip()
    ]
    if version:
        for root in roots:
            for pattern in (
                Path(root) / f"gradle-{version}" / "bin" / "gradle",
                Path(root) / version / "bin" / "gradle",
            ):
                if pattern.is_file() and os.access(pattern, os.X_OK):
                    return str(pattern)
        compatible = _compatible_image_gradle(roots, version)
        if compatible:
            return compatible
    if allow_default:
        return shutil.which("gradle")
    return None


def _compatible_image_gradle(roots: list[str], requested_version: str) -> str | None:
    requested_major = requested_version.split(".", 1)[0]
    matches: list[tuple[tuple[int, ...], str]] = []
    for root in roots:
        root_path = Path(root)
        if not root_path.is_dir():
            continue
        for child in root_path.iterdir():
            version = _version_from_gradle_path(f"{child}/")
            if not version or version.split(".", 1)[0] != requested_major:
                continue
            gradle_path = child / "bin" / "gradle"
            if gradle_path.is_file() and os.access(gradle_path, os.X_OK):
                matches.append((_version_sort_key(version), str(gradle_path)))
    if not matches:
        return None
    return sorted(matches, reverse=True)[0][1]


def _version_sort_key(version: str) -> tuple[int, ...]:
    parts: list[int] = []
    for part in re.split(r"[.-]", version):
        if not part.isdigit():
            break
        parts.append(int(part))
    return tuple(parts)


def _java_home_for_gradle(version: str | None) -> str | None:
    if not version:
        return None
    major_text = version.split(".", 1)[0]
    try:
        major = int(major_text)
    except ValueError:
        return None
    if major <= 6:
        return _existing_java_home(
            "LIANSEC_JAVA11_HOME",
            "/opt/jdks/temurin-11",
        )
    if major == 7:
        return _existing_java_home(
            "LIANSEC_JAVA17_HOME",
            "/opt/jdks/temurin-17",
        )
    return None


def _existing_java_home(env_key: str, default_path: str) -> str | None:
    path = os.environ.get(env_key) or default_path
    return path if Path(path, "bin", "java").is_file() else None
