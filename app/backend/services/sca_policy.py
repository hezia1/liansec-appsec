"""SCA scan policy helpers."""

from __future__ import annotations

from pathlib import PurePosixPath


SCA_MANIFEST_FILENAMES = {
    "bun.lock",
    "bun.lockb",
    "cargo.lock",
    "cargo.toml",
    "composer.json",
    "composer.lock",
    "gemfile",
    "gemfile.lock",
    "go.mod",
    "go.sum",
    "gradle.lockfile",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "package.json",
    "packages.lock.json",
    "pipfile",
    "pipfile.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pom.xml",
    "requirements-dev.txt",
    "requirements.txt",
    "setup.cfg",
    "setup.py",
    "settings.gradle",
    "settings.gradle.kts",
    "uv.lock",
    "yarn.lock",
}
SCA_MANIFEST_SUFFIXES = (".csproj", ".fsproj", ".nuspec", ".sbt")
SCA_MANIFEST_PATH_MARKERS = {
    "build.gradle",
    "build.gradle.kts",
    "pyproject.toml",
}


def _normalized_path_parts(path: str) -> list[str]:
    clean_path = path.replace("\\", "/").strip()
    return [
        part.lower()
        for part in PurePosixPath(clean_path).parts
        if part not in {"", "."}
    ]


def has_relevant_sca_changes(changed_files: list[str] | None) -> bool:
    if not changed_files:
        return False

    for changed_file in changed_files:
        if not changed_file:
            continue
        parts = _normalized_path_parts(changed_file)
        if not parts:
            continue
        filename = parts[-1]
        if filename in SCA_MANIFEST_FILENAMES:
            return True
        if filename.endswith(SCA_MANIFEST_SUFFIXES):
            return True
        if any(part in SCA_MANIFEST_PATH_MARKERS for part in parts):
            return True
    return False


def normalize_sca_mode(value: str | bool | None) -> str:
    if isinstance(value, bool):
        return "on" if value else "off"
    if value is None:
        return "auto"

    normalized = value.strip().lower()
    if normalized == "true":
        return "on"
    if normalized == "false":
        return "off"
    if normalized in {"auto", "on", "off"}:
        return normalized
    return "auto"


def resolve_sca_policy(
    policy_mode: str | bool | None,
    changed_files: list[str] | None,
    *,
    scan_mode: str = "pr",
) -> bool:
    normalized_policy = normalize_sca_mode(policy_mode)
    if normalized_policy == "on":
        return True
    if normalized_policy == "off":
        return False
    if scan_mode.strip().lower() == "pr":
        return has_relevant_sca_changes(changed_files)
    return True
