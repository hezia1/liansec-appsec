"""Syft SBOM generation plugin.

Includes pre-processing for Gradle and Maven projects to generate lockfiles
so that Syft can discover all declared dependencies (not just compiled JARs).
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from email.parser import BytesHeaderParser
from pathlib import Path
from packaging.utils import canonicalize_name
from typing import Optional
from urllib.parse import unquote, urlsplit, urlunsplit
from urllib.request import urlopen
from urllib.error import URLError

import requests

from backend.tools.process_settings import (
    _bounded_int,
    _setting_int,
    _subprocess_diagnostic,
)
from backend.core.config import get_setting
from backend.core.redact import redact_command_args, redact_text
from backend.services.gradle_resolver import (
    classify_gradle_project,
    configuration_candidates,
    gradle_dependency_tasks,
)
from backend.services.gradle_command import (
    gradle_candidate_diagnostic,
    gradle_command_candidates,
    gradle_env_for_candidate,
    gradle_runtime_diagnostic,
)
from backend.services.java_resolver_profile import build_java_resolver_context
from backend.services.package_credential_resolver import (
    PackageCredentialContext,
    find_auth_for_url,
    redact_package_secret_text,
    _strip_url_userinfo,
    resolve_package_credentials,
)
from backend.tools.base import ToolPlugin

logger = logging.getLogger(__name__)


def _local_python_license(component, workspace):
    """Read only the installed metadata located by Syft for this package/version."""
    from packaging.licenses import canonicalize_license_expression
    for prop in component.get("properties") or []:
        if not re.fullmatch(r"syft:location:\d+:path", prop.get("name", "")):
            continue
        location = prop.get("value", "")
        if not location.endswith(".dist-info/METADATA"):
            continue
        try:
            path = (workspace / location.lstrip("/")).resolve()
            if not path.is_relative_to(workspace) or not path.is_file() or path.stat().st_size > 1024**2:
                continue
            with path.open("rb") as stream:
                headers = BytesHeaderParser().parsebytes(stream.read(1024**2))
            if (canonicalize_name(headers.get("Name", "")) != canonicalize_name(component["name"])
                    or headers.get("Version") != component.get("version")):
                continue
            expression = headers.get("License-Expression")
            if expression:
                return {"expression": canonicalize_license_expression(expression)}
            classes = {s for s in headers.get_all("Classifier", []) if s.startswith("License ::")}
            legacy = headers.get("License", "").strip().lower()
            if classes == {"License :: OSI Approved :: MIT License"} and legacy in {"", "mit", "mit license"}:
                return {"license": {"id": "MIT"}}
        except (OSError, ValueError, RuntimeError):
            continue
    return None

# Gradle dependency declaration patterns
_GRADLE_DEP_PATTERNS = [
    # implementation 'group:artifact:version'
    re.compile(
        r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|"""
        r"""testRuntimeOnly|annotationProcessor|kapt)\s*[\(\s]*['"]"""
        r"""([^'"]+)['"]""",
        re.MULTILINE,
    ),
    # implementation group: 'x', name: 'y', version: 'z'
    re.compile(
        r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|"""
        r"""testRuntimeOnly|annotationProcessor|kapt)\s+group\s*:\s*['"]([^'"]+)['"]\s*,\s*"""
        r"""name\s*:\s*['"]([^'"]+)['"]\s*,\s*version\s*:\s*['"]([^'"]+)['"]""",
        re.MULTILINE,
    ),
]

_GRADLE_REPOSITORY_ALIASES = {
    "google": "https://dl.google.com/dl/android/maven2",
    "mavenCentral": "https://repo1.maven.org/maven2",
    "jcenter": "https://jcenter.bintray.com",
    "gradlePluginPortal": "https://plugins.gradle.org/m2",
}

# Maven POM dependency pattern
_POM_DEP_PATTERN = re.compile(
    r"<dependency>\s*"
    r"<groupId>([^<]+)</groupId>\s*"
    r"<artifactId>([^<]+)</artifactId>\s*"
    r"(?:<version>([^<]*)</version>)?"
    , re.DOTALL,
)

# Gradle version catalog (libs.versions.toml) patterns
_TOML_VERSION_PATTERN = re.compile(r'^(\S+)\s*=\s*"([^"]+)"', re.MULTILINE)
_TOML_LIB_PATTERN = re.compile(
    r'^(\S+)\s*=\s*\{\s*module\s*=\s*"([^"]+)"'
    r'(?:\s*,\s*version(?:\.ref)?\s*=\s*"([^"]*)")?\s*\}',
    re.MULTILINE,
)

_SCA_DEBUG_ROOT = "/app/data"

_SYFT_SOURCE_EXCLUDE_PATTERNS = (
    "**/.git/**",
    "**/.gradle/**",
    "**/.m2/**",
    "**/.ivy2/**",
    "**/.npm/**",
    "**/.pnpm-store/**",
    "**/.yarn/cache/**",
    "**/node_modules/**",
    "**/__pycache__/**",
    "**/build/**",
    "**/target/**",
    "**/out/**",
    "**/bin/**",
    "**/.cache/**",
    "**/AppData/Local/**",
    "**/Library/Caches/**",
)


def _sca_debug_path(project_name: str) -> str:
    """Return the SCA debug path for a path-safe project name slug."""
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(project_name or "project"))
    slug = slug.strip("._") or "project"
    return os.path.join(_SCA_DEBUG_ROOT, f"debug_sca_{slug}.txt")


def _write_sca_debug(project_name: str, section: str, data: str) -> None:
    """Append a debug section to the SCA debug file for a project."""
    debug_path = _sca_debug_path(project_name)
    try:
        redacted = redact_package_secret_text(data)
        with open(debug_path, "a") as f:
            f.write(f"\n{'='*60}\n[{section}] {__import__('datetime').datetime.utcnow().isoformat()}\n{'='*60}\n")
            f.write(redacted[:50000])
            f.write("\n")
    except Exception:
        pass


def _bounded_float(
    value,
    default: str,
    *,
    minimum: float = 0.1,
    maximum: float = 60.0,
) -> float:
    """Parse a float timeout and keep it in an operationally safe range."""
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return float(default)
    if parsed < minimum:
        return float(default)
    if maximum is not None and parsed > maximum:
        return maximum
    return parsed


def _setting_float(
    key: str,
    default: str,
    *,
    minimum: float = 0.1,
    maximum: float = 60.0,
) -> float:
    """Read a bounded float setting with a safe fallback."""
    return _bounded_float(
        get_setting(key, default),
        default,
        minimum=minimum,
        maximum=maximum,
    )


def _is_dynamic_maven_version(version: str) -> bool:
    """Return True when a Maven version cannot form a stable POM URL."""
    text = str(version or "").strip()
    if not text:
        return True
    lowered = text.lower()
    if lowered in {"latest", "release", "latest.integration", "latest.release"}:
        return True
    if text == "+" or text.endswith(".+") or text.endswith(":+"):
        return True
    dynamic_tokens = ("[", "]", "(", ")", "{", "}", "$")
    return any(token in text for token in dynamic_tokens)


def _has_concrete_maven_version(version: str) -> bool:
    """Return whether a Maven version is safe for network lookup."""
    return not _is_dynamic_maven_version(version)


def _timeout_text(value: str | bytes | None) -> str:
    """Normalize subprocess timeout output to text."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return str(value)


def _timeout_command(value) -> list[str]:
    """Normalize TimeoutExpired.cmd into a redacted argv list."""
    if isinstance(value, (list, tuple)):
        return redact_command_args([str(part) for part in value])
    if value:
        return redact_command_args([str(value)])
    return []


def _safe_maven_repo_url(url: str | None) -> str:
    """Return a Maven repository URL without userinfo, or an empty string."""
    value = str(url or "").strip()
    if not value:
        return ""
    try:
        value = _strip_url_userinfo(value)
        parsed = urlsplit(value)
    except Exception:
        return ""
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    host = parsed.hostname.rstrip(".").lower()
    try:
        port = parsed.port
    except ValueError:
        return ""
    default_port = 443 if scheme == "https" else 80
    netloc = host if port in {None, default_port} else f"{host}:{port}"
    path = re.sub(r"/+", "/", unquote(parsed.path or "/"))
    if not path.startswith("/"):
        path = f"/{path}"
    if len(path) > 1:
        path = path.rstrip("/")
    return urlunsplit(
        (scheme, netloc, path, parsed.query, parsed.fragment)
    ).rstrip("/")


def _build_syft_command(
    target: str,
    sbom_path: str,
    *,
    include_source_excludes: bool = False,
) -> list[str]:
    """Build the Syft command, optionally excluding source package caches."""
    cmd = ["syft", target, "-o", f"cyclonedx-json={sbom_path}"]
    if include_source_excludes:
        for pattern in _SYFT_SOURCE_EXCLUDE_PATTERNS:
            cmd.extend(["--exclude", pattern])
    return cmd


class SyftPlugin(ToolPlugin):

    def __init__(self):
        self.last_diagnostic: dict = {}
        self.last_license_enrichment: dict = {}
        self.last_lockfile_preparation: list[dict] = []

    @property
    def name(self) -> str:
        return "syft"

    @property
    def tool_type(self) -> str:
        return "sca"

    def is_available(self) -> bool:
        return shutil.which("syft") is not None

    def get_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["syft", "version"],
                capture_output=True,
                text=True,
                timeout=_setting_int("syft_scan_timeout", "300"),
            )
            return result.stdout.strip().split("\n")[0]
        except Exception:
            return None

    async def scan(self, workspace_dir: str, config: dict | None = None) -> list[dict]:
        """Generate SBOM. Returns empty list (SBOM is not findings).
        Use generate_sbom() to get the actual SBOM content."""
        return []

    async def generate_sbom(self, workspace_dir: str, config: dict | None = None) -> dict | None:
        """Generate CycloneDX SBOM and return parsed JSON.

        Supports two modes:
        - Artifact mode: when config["artifact_path"] is set, scans the artifact
          directly with `syft file:` (JAR/WAR/wheel). This naturally discovers
          transitive dependencies and license info.
        - Source mode: scans the workspace directory with `syft dir:`, with
          pre-generated lockfiles for Gradle/Maven projects.
        """
        config = config or {}
        self.last_diagnostic = {}
        self.last_license_enrichment = {}
        self.last_lockfile_preparation = []
        default_timeout = _setting_int("syft_scan_timeout", "300")
        timeout = _bounded_int(
            config.get("timeout", default_timeout),
            str(default_timeout),
        )
        artifact_path = config.get("artifact_path")

        generated_files: list[str] = []
        all_parsed_deps: list[tuple[str, str, str]] = []
        maven_repos: list[str] = []
        package_credentials: PackageCredentialContext | None = None

        project_name = config.get("project_name", os.path.basename(workspace_dir))

        source_scan = not artifact_path
        if artifact_path:
            # Artifact mode: scan file directly (JAR/WAR/wheel/etc.)
            full_artifact = os.path.join(workspace_dir, artifact_path)
            if not os.path.isfile(full_artifact):
                logger.error(f"Artifact not found: {full_artifact}")
                return None
            syft_target = f"file:{full_artifact}"
            logger.info(f"Artifact scan mode: {syft_target}")
        else:
            # Source mode: pre-generate lockfiles, then scan directory
            generated_files, all_parsed_deps, maven_repos = self._prepare_lockfiles(workspace_dir)
            package_credentials = getattr(self, "_last_package_credentials", None)
            if generated_files:
                logger.info(f"Pre-generated {len(generated_files)} lockfile(s) for Syft")
            syft_target = f"dir:{workspace_dir}"

        # Debug: write build file discovery + lockfile prep info
        _debug_lines = [
            f"target: {syft_target}",
            f"artifact_path: {artifact_path or 'none'}",
            f"generated_lockfiles: {generated_files}",
            f"parsed_deps_count: {len(all_parsed_deps)}",
            f"maven_repos: {maven_repos}",
        ]
        if source_scan:
            _debug_lines.append(
                "source_exclude_patterns: "
                f"{list(_SYFT_SOURCE_EXCLUDE_PATTERNS)}"
            )
        if self.last_lockfile_preparation:
            _debug_lines.append("lockfile_preparation:")
            _debug_lines.append(json.dumps(
                self.last_lockfile_preparation,
                ensure_ascii=True,
                default=str,
            )[:12000])
        # Single os.walk pass for all build files (replaces 15 repeated walks)
        target_build_names = (
            "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile",
            "package.json", "package-lock.json", "go.mod", "go.sum",
            "Cargo.toml", "Cargo.lock", "requirements.txt", "pyproject.toml",
            "Pipfile.lock", "pnpm-lock.yaml", "yarn.lock",
        )
        found_by_name: dict[str, list[str]] = {name: [] for name in target_build_names}
        target_set = set(target_build_names)
        for root, dirs, files in os.walk(workspace_dir):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "target", "build", ".gradle"}]
            if root[len(workspace_dir):].count(os.sep) > 3:
                dirs.clear()
                continue
            for fname in files:
                if fname in target_set:
                    found_by_name[fname].append(os.path.relpath(os.path.join(root, fname), workspace_dir))
        for bname in target_build_names:
            if found_by_name[bname]:
                _debug_lines.append(f"  {bname}: {found_by_name[bname]}")
        if all_parsed_deps:
            _debug_lines.append(f"parsed_deps (first 30):")
            for g, a, v in all_parsed_deps[:30]:
                _debug_lines.append(f"  {g}:{a}:{v or '(no version)'}")
            if len(all_parsed_deps) > 30:
                _debug_lines.append(f"  ... and {len(all_parsed_deps)-30} more")
        # Truncate existing debug file (new scan = fresh debug)
        debug_path = _sca_debug_path(project_name)
        try:
            with open(debug_path, "w") as _f:
                _f.write("")
        except Exception:
            pass
        _write_sca_debug(project_name, "BUILD_FILES_AND_LOCKFILES", "\n".join(_debug_lines))

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as tmp:
            sbom_path = tmp.name

        try:
            cmd = _build_syft_command(
                syft_target,
                sbom_path,
                include_source_excludes=source_scan,
            )
            # Prevent syft's Go cataloger from spawning slow `go list` network calls.
            # Without these, each go.mod triggers `go list -m all` which downloads
            # module metadata from Go proxy — extremely slow in containers without cache.
            env = os.environ.copy()
            env.setdefault("GONOSUMCHECK", "*")
            env.setdefault("GONOSUMDB", "*")
            env.setdefault("GOFLAGS", "-mod=mod")
            if "GOPROXY" not in env:
                env["GOPROXY"] = "off"
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
            self.last_diagnostic = _subprocess_diagnostic(
                cmd,
                timeout,
                result,
            )
            if self.last_lockfile_preparation:
                self.last_diagnostic["lockfile_preparation"] = (
                    self.last_lockfile_preparation
                )
            if source_scan:
                self.last_diagnostic["source_exclude_patterns"] = list(
                    _SYFT_SOURCE_EXCLUDE_PATTERNS
                )

            # Debug: Syft execution result
            _syft_debug = [
                f"cmd: {redact_text(' '.join(cmd))}",
                f"returncode: {result.returncode}",
                f"timeout: {timeout}s",
                f"stdout_len: {len(result.stdout)}",
                f"stderr_len: {len(result.stderr)}",
            ]
            if result.stderr:
                _syft_debug.append(f"stderr:\n{redact_text(result.stderr[:3000])}")
            _write_sca_debug(project_name, "SYFT_EXECUTION", "\n".join(_syft_debug))

            if result.returncode != 0:
                logger.error(f"Syft failed: {result.stderr[:500]}")
                return None

            with open(sbom_path, "r") as f:
                sbom = json.load(f)

            # Debug: SBOM component stats
            components = sbom.get("components", [])
            _sbom_debug = [
                f"total_components: {len(components)}",
                f"sbom_json_size: {os.path.getsize(sbom_path)} bytes",
            ]
            # Count by type (maven/npm/pypi/etc.)
            type_counts: dict[str, int] = {}
            with_license = 0
            without_version = 0
            for c in components:
                purl = c.get("purl", "")
                eco = purl.split("/")[0].replace("pkg:", "") if purl.startswith("pkg:") else "unknown"
                type_counts[eco] = type_counts.get(eco, 0) + 1
                if c.get("licenses"):
                    with_license += 1
                if not c.get("version"):
                    without_version += 1
            _sbom_debug.append(f"by_ecosystem: {json.dumps(type_counts)}")
            _sbom_debug.append(f"with_license_from_syft: {with_license}/{len(components)}")
            _sbom_debug.append(f"without_version: {without_version}")
            # Sample first 20 components
            _sbom_debug.append(f"components (first 20):")
            for c in components[:20]:
                lic = c.get("licenses", [])
                lic_str = lic[0].get("license", {}).get("id", "?") if lic else "none"
                _sbom_debug.append(f"  {c.get('group','')}/{c.get('name','')}@{c.get('version','?')} license={lic_str}")
            if len(components) > 20:
                _sbom_debug.append(f"  ... and {len(components)-20} more")
            _write_sca_debug(project_name, "SYFT_SBOM_RESULT", "\n".join(_sbom_debug))

            # Merge all pre-parsed deps (including versionless BOM-managed ones)
            if all_parsed_deps:
                sbom = self._merge_parsed_deps(
                    sbom,
                    all_parsed_deps,
                    maven_repos=maven_repos,
                    package_credentials=package_credentials,
                )

            # Enrich license for all Maven components missing license info
            pre_enrich_missing = sum(
                1 for c in sbom.get("components", []) if not c.get("licenses")
            )
            self._enrich_sbom_licenses(
                sbom,
                maven_repos,
                workspace_dir=workspace_dir,
                package_credentials=package_credentials,
            )
            post_enrich_missing = sum(
                1 for c in sbom.get("components", []) if not c.get("licenses")
            )
            self.last_license_enrichment = {
                "missing_before": pre_enrich_missing,
                "missing_after": post_enrich_missing,
                "enriched_count": pre_enrich_missing - post_enrich_missing,
                "total_components": len(sbom.get("components", [])),
            }

            # Debug: license enrichment result
            _lic_debug = [
                f"before_enrichment_missing: {self.last_license_enrichment['missing_before']}",
                f"after_enrichment_missing: {self.last_license_enrichment['missing_after']}",
                f"enriched: {self.last_license_enrichment['enriched_count']}",
                f"total_components: {self.last_license_enrichment['total_components']}",
            ]
            # List components still without license
            still_missing = [c for c in sbom.get("components", []) if not c.get("licenses")]
            if still_missing:
                _lic_debug.append(f"still_missing_license (first 20):")
                for c in still_missing[:20]:
                    _lic_debug.append(f"  {c.get('purl', c.get('name','?'))}")
            _write_sca_debug(project_name, "LICENSE_ENRICHMENT", "\n".join(_lic_debug))

            logger.info("DEBUG: SCA debug saved to %s", _sca_debug_path(project_name))
            return sbom
        except subprocess.TimeoutExpired as e:
            self.last_diagnostic = _subprocess_diagnostic(
                cmd,
                timeout,
                stdout=e.stdout,
                stderr=e.stderr,
                timed_out=True,
            )
            if self.last_lockfile_preparation:
                self.last_diagnostic["lockfile_preparation"] = (
                    self.last_lockfile_preparation
                )
            logger.error(f"Syft SBOM generation timed out after {timeout}s")
            return None
        except Exception as e:
            logger.error(f"Syft SBOM generation failed: {e}")
            return None
        finally:
            try:
                os.unlink(sbom_path)
            except OSError:
                pass
            # Clean up generated lockfiles
            for gf in generated_files:
                try:
                    os.unlink(gf)
                except OSError:
                    pass

    def parse_output(self, raw_output: str) -> list[dict]:
        """Parse syft output (not typically used directly)."""
        return []

    # ------------------------------------------------------------------
    # Lockfile pre-generation for Gradle / Maven
    # ------------------------------------------------------------------

    def _prepare_lockfiles(self, workspace_dir: str) -> tuple[list[str], list[tuple[str, str, str]], list[str]]:
        """Detect build system and generate lockfiles if needed.

        Returns (generated_file_paths, all_parsed_deps, maven_repos) where
        all_parsed_deps includes ALL dependencies (even versionless BOM-managed
        ones) for SBOM merge, and maven_repos are extracted repo URLs for
        license fetching.
        """
        generated = []
        all_parsed_deps: list[tuple[str, str, str]] = []
        maven_repos: list[str] = []
        credential_context = resolve_package_credentials(workspace_dir)
        self._last_package_credentials = credential_context

        # Walk to find build files (limit depth to avoid scanning into vendor dirs)
        gradle_files = []
        pom_files = []
        toml_catalog = None

        for root, dirs, files in os.walk(workspace_dir):
            # Skip common non-source dirs
            dirs[:] = [d for d in dirs if d not in {
                ".git", "node_modules", "build", "target", ".gradle",
                "bin", "out", "__pycache__", "vendor",
            }]
            depth = root[len(workspace_dir):].count(os.sep)
            if depth > 5:
                dirs.clear()
                continue

            for f in files:
                fp = os.path.join(root, f)
                if f in ("build.gradle", "build.gradle.kts"):
                    gradle_files.append(fp)
                elif f == "pom.xml":
                    pom_files.append(fp)
                elif f == "libs.versions.toml" and "gradle" in root:
                    toml_catalog = fp

        # A POM and Gradle file in the same directory describe alternative
        # builds. Follow the dependency graph's Maven precedence there.
        maven_dirs = {os.path.dirname(pom) for pom in pom_files}
        gradle_files = [file for file in gradle_files if os.path.dirname(file) not in maven_dirs]

        # Gradle: try gradlew first, then fall back to manual parsing
        if gradle_files:
            # Always extract maven repos (needed for license enrichment regardless of path)
            maven_repos = self._extract_maven_repos(gradle_files)
            self.last_lockfile_preparation.append({
                "stage": "gradle_build_file_discovery",
                "workspace_dir": workspace_dir,
                "gradle_file_count": len(gradle_files),
                "gradle_files": [
                    os.path.relpath(path, workspace_dir)
                    for path in gradle_files[:50]
                ],
                "toml_catalog": (
                    os.path.relpath(toml_catalog, workspace_dir)
                    if toml_catalog else None
                ),
                "maven_repos": maven_repos,
            })

            has_lockfile = any(
                os.path.exists(os.path.join(os.path.dirname(gf), "gradle.lockfile"))
                for gf in gradle_files
            )
            self.last_lockfile_preparation.append({
                "stage": "gradle_existing_lockfile_check",
                "has_lockfile": has_lockfile,
            })
            if not has_lockfile:
                # Phase 2: Try gradlew for complete dependency resolution (including transitive deps)
                gradlew_success = self._try_gradle_lockfile(
                    workspace_dir,
                    repo_urls=maven_repos,
                    package_credentials=credential_context,
                )
                if gradlew_success:
                    logger.info("gradlew generated lockfiles with full transitive dependencies")
                else:
                    # Fallback: manual parsing (direct deps only)
                    deps = self._parse_gradle_deps(
                        gradle_files,
                        toml_catalog,
                        workspace_dir=workspace_dir,
                        package_credentials=credential_context,
                    )
                    self.last_lockfile_preparation.append({
                        "stage": "gradle_manual_parse",
                        "success": bool(deps),
                        "parsed_dependency_count": len(deps),
                        "versioned_dependency_count": sum(
                            1 for _g, _a, version in deps if version
                        ),
                        "versionless_dependency_count": sum(
                            1 for _g, _a, version in deps if not version
                        ),
                    })
                    if deps:
                        all_parsed_deps = deps  # Keep ALL deps for SBOM merge
                        lockfile = os.path.join(workspace_dir, "gradle.lockfile")
                        self._write_gradle_lockfile(lockfile, deps)
                        generated.append(lockfile)
                        logger.info(f"Generated gradle.lockfile with {len(deps)} deps at {lockfile}")

        # Maven: extract repo URLs for BOM resolution and license fetching
        if pom_files:
            maven_repos = list(dict.fromkeys([*maven_repos, *self._extract_maven_repos_from_pom(pom_files)]))

        return generated, all_parsed_deps, maven_repos

    @staticmethod
    def _extract_maven_repos_from_pom(pom_files: list[str]) -> list[str]:
        """Extract repository URLs from pom.xml files."""
        import xml.etree.ElementTree as _ET
        repos: list[str] = []
        seen: set[str] = set()
        for pf in pom_files:
            try:
                tree = _ET.parse(pf)
                root = tree.getroot()
                ns = ""
                if root.tag.startswith("{"):
                    ns = root.tag.split("}")[0] + "}"
                for repo in root.iter(f"{ns}repository"):
                    url_el = repo.find(f"{ns}url")
                    if url_el is not None and url_el.text:
                        url = _safe_maven_repo_url(url_el.text)
                        if url not in seen and "://" in url:
                            seen.add(url)
                            repos.append(url)
            except Exception:
                continue
        return repos

    # Pattern to parse `gradlew dependencies` output lines like:
    #   +--- com.google.guava:guava -> 30.1.1-jre
    #   |    +--- com.google.guava:failureaccess:1.0.1
    #   \--- org.springframework.boot:spring-boot-starter-web -> 3.2.12 (*)
    _GRADLE_TREE_DEP = re.compile(
        r"[+\\|]---\s+"
        r"([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+)"
        r"(?::([^\s>]+))?"           # optional :version
        r"(?:\s+->\s+([^\s(]+))?"    # optional -> resolved_version
    )

    def _try_gradle_lockfile(
        self,
        workspace_dir: str,
        repo_urls: list[str] | None = None,
        package_credentials: PackageCredentialContext | None = None,
    ) -> bool:
        """Run gradlew dependencies, parse the tree output, and write a lockfile.

        This captures the full resolved dependency tree including all transitive
        dependencies with their actual resolved versions — much more complete than
        static build.gradle parsing.

        Returns True if a lockfile was successfully generated.
        """
        candidates = gradle_command_candidates(workspace_dir)
        if not candidates:
            return False

        credential_context = package_credentials or resolve_package_credentials(
            workspace_dir
        )
        self._last_package_credentials = credential_context
        try:
            resolver_context = build_java_resolver_context(
                workspace_dir,
                repo_urls=repo_urls,
                package_credentials=credential_context,
            )
            gradle_home = resolver_context.gradle_home
            gradle_env = resolver_context.env
            profile = resolver_context.diagnostic_summary()
        except Exception as exc:
            logger.warning("Java resolver profile unavailable: %s", exc)
            gradle_home = os.path.join("/app/data", ".gradle")
            os.makedirs(gradle_home, exist_ok=True)
            gradle_env = os.environ.copy()
            gradle_env["GRADLE_USER_HOME"] = gradle_home
            profile = {
                "enabled": False,
                "error": redact_text(str(exc)),
                "gradle_home": gradle_home,
            }
        self.last_lockfile_preparation.append({
            "stage": "java_resolver_profile",
            "resolver": "java_resolver",
            "success": bool(profile.get("enabled")),
            "profile": profile,
        })
        self.last_lockfile_preparation.append({
            "stage": "package_credentials",
            **credential_context.redacted(),
        })

        try:
            gradle_timeout = _setting_int("gradle_dependency_timeout", "600")
            deadline = time.monotonic() + gradle_timeout

            def remaining_gradle_timeout(command: list[str]) -> float | None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.last_lockfile_preparation.append({
                        "stage": "gradle_lockfile_timeout",
                        "resolver": "java_resolver",
                        "command": redact_command_args(command),
                        "timeout": 0,
                        "timed_out": True,
                        "partial_reason": "timeout_budget_exhausted",
                    })
                    return None
                return round(remaining, 3)

            for candidate in candidates:
                if (
                    candidate.wrapper_path
                    and os.path.isfile(candidate.wrapper_path)
                    and not os.access(candidate.wrapper_path, os.X_OK)
                ):
                    try:
                        os.chmod(candidate.wrapper_path, 0o755)
                    except OSError:
                        if candidate.source == "wrapper":
                            continue

                command_env = gradle_env_for_candidate(gradle_env, candidate)
                command_details = {
                    **gradle_candidate_diagnostic(candidate),
                    "runtime_env": gradle_runtime_diagnostic(command_env),
                }
                self.last_lockfile_preparation.append({
                    "stage": "gradle_lockfile_start",
                    "workspace_dir": workspace_dir,
                    "gradle_home": gradle_home,
                    "gradlew": candidate.wrapper_path,
                    "gradle_cmd": candidate.path,
                    **command_details,
                })

                project_type = classify_gradle_project(workspace_dir)
                config_mode = str(
                    get_setting("gradle_dependency_configurations", "auto")
                    or "auto"
                )
                configurations = configuration_candidates(
                    config_mode, project_type
                )
                tasks = gradle_dependency_tasks(workspace_dir, project_type)
                targets = [
                    task.removesuffix(":dependencies")
                    for task in tasks
                    if task != "dependencies"
                ]
                self.last_lockfile_preparation.append({
                    "stage": "gradle_dependency_target_selection",
                    "selected_targets": targets,
                    "tasks": tasks,
                    "project_type": project_type,
                    "configurations": configurations,
                    "selection_reason": (
                        "bounded module dependencies first; root dependencies "
                        "used as recall supplement"
                    ),
                    "module_limit": get_setting(
                        "gradle_dependency_module_limit",
                        "3",
                    ),
                    **command_details,
                })

                deps: dict[tuple[str, str], str] = {}
                last_stdout = ""
                last_stderr = ""
                for task in tasks:
                    module = task.removesuffix(":dependencies")
                    if module == "dependencies":
                        module = None
                    for configuration in configurations:
                        deps_cmd = [
                            candidate.path,
                            task,
                            "--configuration",
                            configuration,
                            "--no-daemon",
                        ]
                        deps_timeout = remaining_gradle_timeout(deps_cmd)
                        if deps_timeout is None:
                            return False
                        started = time.monotonic()
                        result = subprocess.run(
                            deps_cmd,
                            cwd=workspace_dir,
                            env=command_env,
                            capture_output=True,
                            text=True,
                            timeout=deps_timeout,
                        )
                        last_stdout = result.stdout or ""
                        last_stderr = result.stderr or ""
                        duration_ms = int((time.monotonic() - started) * 1000)
                        parsed_count = 0
                        if result.returncode == 0:
                            for m in self._GRADLE_TREE_DEP.finditer(
                                result.stdout
                            ):
                                group, artifact = m.group(1), m.group(2)
                                version = m.group(4) or m.group(3) or ""
                                if version and (group, artifact) not in deps:
                                    deps[(group, artifact)] = version
                                    parsed_count += 1
                        partial_reason = None
                        if result.returncode != 0:
                            partial_reason = "command_failed"
                        elif parsed_count == 0:
                            partial_reason = "no_parseable_dependencies"
                        self.last_lockfile_preparation.append({
                            "stage": "gradle_dependencies",
                            "resolver": "java_resolver",
                            "module": module,
                            "configuration": configuration,
                            "success": (
                                result.returncode == 0 and parsed_count > 0
                            ),
                            "partial_reason": partial_reason,
                            "duration_ms": duration_ms,
                            "parsed_dependency_count": parsed_count,
                            **command_details,
                            **_subprocess_diagnostic(
                                deps_cmd,
                                deps_timeout,
                                result,
                            ),
                        })
                        if parsed_count > 0:
                            break

                if not deps:
                    self.last_lockfile_preparation.append({
                        "stage": "gradle_dependencies_parse",
                        "success": False,
                        "partial_reason": "no_parseable_dependencies",
                        "stdout_tail": redact_text(last_stdout[-4000:]),
                        "stderr_tail": redact_text(last_stderr[-4000:]),
                        **command_details,
                    })
                    logger.info(
                        "Gradle dependencies via %s produced no parseable deps",
                        candidate.source,
                    )
                    continue

                lockfile = os.path.join(workspace_dir, "gradle.lockfile")
                lines = [
                    "# Auto-generated from Gradle dependencies output.",
                    "# Contains full transitive dependency tree with resolved versions.",
                ]
                for (g, a), v in sorted(deps.items()):
                    lines.append(f"{g}:{a}:{v}=compileClasspath,runtimeClasspath")
                lines.append("")
                with open(lockfile, "w") as f:
                    f.write("\n".join(lines))

                logger.info(
                    "Gradle %s parsed %s resolved deps from dependency tree -> %s",
                    candidate.source,
                    len(deps),
                    lockfile,
                )
                self.last_lockfile_preparation.append({
                    "stage": "gradle_dependencies_parse",
                    "success": True,
                    "parsed_dependency_count": len(deps),
                    "lockfile": lockfile,
                    **command_details,
                })
                return True
            return False

        except subprocess.TimeoutExpired as e:
            self.last_lockfile_preparation.append({
                "stage": "gradle_lockfile_timeout",
                "command": _timeout_command(getattr(e, "cmd", None)),
                "timeout": getattr(e, "timeout", gradle_timeout),
                "timed_out": True,
                "stdout_length": len(_timeout_text(e.stdout)),
                "stderr_length": len(_timeout_text(e.stderr)),
                "stdout_tail": redact_text(_timeout_text(e.stdout)[-4000:]),
                "stderr_tail": redact_text(_timeout_text(e.stderr)[-4000:]),
            })
            logger.warning(
                "gradlew dependencies timed out (%ss)",
                _setting_int("gradle_dependency_timeout", "600"),
            )
            return False
        except Exception as e:
            logger.info(f"gradlew not usable: {e}")
            return False

    @staticmethod
    def _extract_maven_repos(gradle_files: list[str]) -> list[str]:
        """Extract Maven repository URLs from build.gradle files."""
        maven_url_pattern = re.compile(
            r"""maven\s*\{[^}]*?url\s*[=]?\s*['"]([^'"]+)['"]""",
            re.DOTALL,
        )
        repos: list[str] = []
        seen: set[str] = set()
        for gf in gradle_files:
            for fname in [gf, os.path.join(os.path.dirname(gf), "settings.gradle"),
                          os.path.join(os.path.dirname(gf), "settings.gradle.kts")]:
                try:
                    fc = open(fname, "r", errors="replace").read()
                except Exception:
                    continue
                for m in maven_url_pattern.finditer(fc):
                    repo_url = _safe_maven_repo_url(m.group(1))
                    if repo_url not in seen and "://" in repo_url:
                        seen.add(repo_url)
                        repos.append(repo_url)
                for alias, repo_url in _GRADLE_REPOSITORY_ALIASES.items():
                    safe_repo_url = _safe_maven_repo_url(repo_url)
                    if (
                        re.search(rf"\b{re.escape(alias)}\s*\(", fc)
                        and safe_repo_url not in seen
                    ):
                        seen.add(safe_repo_url)
                        repos.append(safe_repo_url)
        return repos

    def _parse_gradle_deps(
        self,
        gradle_files: list[str],
        toml_catalog: str | None = None,
        workspace_dir: str | None = None,
        package_credentials: PackageCredentialContext | None = None,
    ) -> list[tuple[str, str, str]]:
        """Parse dependencies from build.gradle files.

        Handles:
        - Direct version: implementation 'group:artifact:version'
        - BOM-managed: implementation 'group:artifact' (version from mavenBom)
        - Gradle variables: ${variable_name} resolved from ext {} block
        - Version catalog: libs.versions.toml

        Returns deduplicated list of (group, artifact, version) tuples.
        """
        # --- Phase 1: Collect variables and BOM declarations from all files ---
        gradle_vars: dict[str, str] = {}  # variable_name -> version
        bom_versions: dict[str, str] = {}  # group_prefix -> version (from mavenBom)

        maven_repos: list[str] = []  # Maven repo URLs extracted from build files

        # Patterns for variable extraction
        var_pattern = re.compile(
            r"""(?:def|ext\s*\{[^}]*?)\s*(\w+)\s*=\s*['"]([^'"]+)['"]""",
            re.DOTALL,
        )
        # ext { set('name', 'value') } pattern
        ext_set_pattern = re.compile(
            r"""set\s*\(\s*['"](\w+)['"]\s*,\s*['"]([^'"]+)['"]\s*\)""",
        )
        # gradle.properties: key=value pattern
        prop_pattern = re.compile(
            r"^([A-Za-z0-9_.-]+)\s*=\s*(.+)$",
            re.MULTILINE,
        )
        # mavenBom "group:artifact:version"
        bom_pattern = re.compile(
            r"""mavenBom\s+['"]([^'"]+)['"]""",
        )
        # platform("group:artifact:version")
        platform_pattern = re.compile(
            r"""platform\s*\(\s*['"]([^'"]+)['"]\s*\)""",
        )
        # maven { url "..." } or maven { url = "..." }
        maven_url_pattern = re.compile(
            r"""maven\s*\{[^}]*?url\s*[=]?\s*['"]([^'"]+)['"]""",
            re.DOTALL,
        )

        # First pass: extract Maven repo URLs from build.gradle and settings.gradle
        seen_urls: set[str] = set()
        for gf in gradle_files:
            # Also check settings.gradle in same directory
            for fname in [gf, os.path.join(os.path.dirname(gf), "settings.gradle"),
                          os.path.join(os.path.dirname(gf), "settings.gradle.kts")]:
                try:
                    fc = open(fname, "r", errors="replace").read()
                except Exception:
                    continue
                for m in maven_url_pattern.finditer(fc):
                    repo_url = _safe_maven_repo_url(m.group(1))
                    if repo_url not in seen_urls and "://" in repo_url:
                        seen_urls.add(repo_url)
                        maven_repos.append(repo_url)
                for alias, repo_url in _GRADLE_REPOSITORY_ALIASES.items():
                    repo_url = _safe_maven_repo_url(repo_url)
                    if (
                        re.search(rf"\b{re.escape(alias)}\s*\(", fc)
                        and repo_url not in seen_urls
                    ):
                        seen_urls.add(repo_url)
                        maven_repos.append(repo_url)

        if maven_repos:
            logger.info(f"Gradle: found Maven repos: {maven_repos}")

        # Read workspace-level gradle.properties first so Android submodules can
        # resolve root-defined mcd_* version variables.
        if workspace_dir:
            for root, dirs, files in os.walk(workspace_dir):
                dirs[:] = [
                    d for d in dirs
                    if d not in {".git", "node_modules", "build", ".gradle"}
                ]
                if "gradle.properties" not in files:
                    continue
                props_file = os.path.join(root, "gradle.properties")
                try:
                    props_content = open(
                        props_file,
                        "r",
                        errors="replace",
                    ).read()
                    for m in prop_pattern.finditer(props_content):
                        gradle_vars[m.group(1)] = m.group(2).strip()
                except Exception:
                    pass

        # Read module-adjacent gradle.properties files for variable definitions.
        for gf in gradle_files:
            props_file = os.path.join(os.path.dirname(gf), "gradle.properties")
            if os.path.isfile(props_file):
                try:
                    props_content = open(props_file, "r", errors="replace").read()
                    for m in prop_pattern.finditer(props_content):
                        gradle_vars[m.group(1)] = m.group(2).strip()
                except Exception:
                    pass

        for gf in gradle_files:
            try:
                content = open(gf, "r", errors="replace").read()
            except Exception:
                continue

            # Extract variables (ext block and top-level def)
            for m in var_pattern.finditer(content):
                gradle_vars[m.group(1)] = m.group(2)
            for m in ext_set_pattern.finditer(content):
                gradle_vars[m.group(1)] = m.group(2)

            # Extract BOM declarations
            for m in bom_pattern.finditer(content):
                coord = m.group(1)
                parts = coord.split(":")
                if len(parts) >= 3:
                    bom_group = parts[0]
                    bom_version = parts[2]
                    # Resolve variable references in version
                    bom_version = self._resolve_gradle_var(bom_version, gradle_vars)
                    bom_versions[bom_group] = bom_version

            # Extract platform() declarations
            for m in platform_pattern.finditer(content):
                coord = m.group(1)
                parts = coord.split(":")
                if len(parts) >= 3:
                    bom_group = parts[0]
                    bom_version = self._resolve_gradle_var(parts[2], gradle_vars)
                    bom_versions[bom_group] = bom_version

        logger.info(f"Gradle: found {len(gradle_vars)} variables, {len(bom_versions)} BOMs")

        # --- Phase 1.5: Resolve BOM POM to get full dependency version mappings ---
        bom_managed: dict[tuple[str, str], str] = {}  # (group, artifact) -> version

        # Re-scan for full BOM coordinates (group:artifact:version)
        bom_coords: list[tuple[str, str, str]] = []
        for gf in gradle_files:
            try:
                content = open(gf, "r", errors="replace").read()
            except Exception:
                continue
            for m in bom_pattern.finditer(content):
                parts = m.group(1).split(":")
                if len(parts) >= 3:
                    g, a, v = parts[0], parts[1], self._resolve_gradle_var(parts[2], gradle_vars)
                    if v:
                        bom_coords.append((g, a, v))
            for m in platform_pattern.finditer(content):
                parts = m.group(1).split(":")
                if len(parts) >= 3:
                    g, a, v = parts[0], parts[1], self._resolve_gradle_var(parts[2], gradle_vars)
                    if v:
                        bom_coords.append((g, a, v))

        # Download and parse each BOM POM using project's own Maven repos
        for bg, ba, bv in bom_coords:
            managed = self._resolve_bom_versions(
                bg,
                ba,
                bv,
                maven_repos,
                package_credentials=package_credentials,
            )
            bom_managed.update(managed)

        if bom_managed:
            logger.info(f"Gradle: resolved {len(bom_managed)} managed dependency versions from BOM POMs")

        # --- Phase 2: Load version catalog if exists ---
        catalog_versions: dict[str, str] = {}
        catalog_libs: dict[str, tuple[str, str]] = {}
        if toml_catalog and os.path.isfile(toml_catalog):
            try:
                content = open(toml_catalog, "r", errors="replace").read()
                in_versions = False
                in_libraries = False
                for line in content.split("\n"):
                    stripped = line.strip()
                    if stripped == "[versions]":
                        in_versions, in_libraries = True, False
                        continue
                    elif stripped == "[libraries]":
                        in_libraries, in_versions = True, False
                        continue
                    elif stripped.startswith("["):
                        in_versions = in_libraries = False
                        continue
                    if in_versions:
                        m = _TOML_VERSION_PATTERN.match(stripped)
                        if m:
                            catalog_versions[m.group(1)] = m.group(2)
                    elif in_libraries:
                        m = _TOML_LIB_PATTERN.match(stripped)
                        if m:
                            catalog_libs[m.group(1)] = (m.group(2), m.group(3) or "")
            except Exception as e:
                logger.warning(f"Failed to parse version catalog: {e}")

        # --- Phase 3: Extract dependencies from all files, deduplicating ---
        deps: list[tuple[str, str, str]] = []
        seen: set[tuple[str, str]] = set()

        for gf in gradle_files:
            try:
                content = open(gf, "r", errors="replace").read()
            except Exception:
                continue

            # Pattern 1: implementation 'group:artifact:version' or 'group:artifact'
            for m in _GRADLE_DEP_PATTERNS[0].finditer(content):
                coord = m.group(1)
                parts = coord.split(":")
                if len(parts) >= 3:
                    g, a, v = parts[0], parts[1], parts[2]
                    v = self._resolve_gradle_var(v, gradle_vars)
                elif len(parts) == 2:
                    g, a = parts[0], parts[1]
                    # Try to resolve version from BOM POM managed deps, then fallback to group match
                    v = bom_managed.get((g, a), "") or bom_versions.get(g, "")
                else:
                    continue
                if not self._looks_like_maven_coordinate(g, a):
                    continue

                key = (g, a)
                if key not in seen:
                    seen.add(key)
                    deps.append((g, a, v))

            # Pattern 2: group/name/version kwargs
            for m in _GRADLE_DEP_PATTERNS[1].finditer(content):
                g, a, v = m.group(1), m.group(2), m.group(3)
                if not self._looks_like_maven_coordinate(g, a):
                    continue
                v = self._resolve_gradle_var(v, gradle_vars)
                key = (g, a)
                if key not in seen:
                    seen.add(key)
                    deps.append((g, a, v))

        # Add catalog library deps
        for alias, (module, ver_ref) in catalog_libs.items():
            parts = module.split(":")
            if len(parts) == 2:
                g, a = parts
                version = catalog_versions.get(ver_ref, ver_ref) if ver_ref else ""
                if not version:
                    version = bom_managed.get((g, a), "") or bom_versions.get(g, "")
                key = (g, a)
                if key not in seen:
                    seen.add(key)
                    deps.append((g, a, version))

        logger.info(f"Gradle: extracted {len(deps)} unique dependencies ({sum(1 for _, _, v in deps if v)} with version)")
        return deps

    @staticmethod
    def _looks_like_maven_coordinate(group: str, artifact: str) -> bool:
        """Return whether parsed Gradle dependency pieces look like GAV coords."""
        if not group or not artifact:
            return False
        if any(ch.isspace() for ch in group + artifact):
            return False
        if group.startswith(":") or artifact.startswith(":"):
            return False
        allowed = re.compile(r"^[A-Za-z0-9_.-]+$")
        return bool(allowed.match(group) and allowed.match(artifact))

    # Fallback Maven repository (Maven Central)
    _MAVEN_CENTRAL = "https://repo1.maven.org/maven2"

    # Maximum depth for recursive BOM import resolution
    _MAX_BOM_DEPTH = 3

    @staticmethod
    def _maven_credentials_from_context(
        package_credentials: PackageCredentialContext | None,
    ) -> list[dict] | None:
        """Convert PackageCredentialContext Maven credentials for fetch helpers."""
        if package_credentials is None:
            return None

        credentials: list[dict] = []
        for credential in package_credentials.credentials:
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

    @staticmethod
    def _resolve_bom_versions(
        group: str, artifact: str, version: str,
        project_repos: list[str] | None = None,
        package_credentials: PackageCredentialContext | None = None,
        _depth: int = 0,
        _visited: set[str] | None = None,
    ) -> dict[tuple[str, str], str]:
        """Download a BOM POM and extract dependencyManagement mappings.

        Recursively resolves nested BOM imports (scope=import, type=pom)
        up to _MAX_BOM_DEPTH levels deep (e.g. spring-boot-dependencies
        imports spring-framework-bom, reactor-bom, etc.).

        Returns dict of (group, artifact) -> version for all managed dependencies.
        """
        if _visited is None:
            _visited = set()

        bom_key = f"{group}:{artifact}:{version}"
        if bom_key in _visited or _depth > SyftPlugin._MAX_BOM_DEPTH:
            return {}
        _visited.add(bom_key)

        # Project repos first, then Maven Central as fallback
        repos = list(project_repos or [])
        if SyftPlugin._MAVEN_CENTRAL not in repos:
            repos.append(SyftPlugin._MAVEN_CENTRAL)

        from backend.services.maven_credentials import (
            get_maven_credentials,
            urlopen_with_auth,
        )
        _creds = (
            SyftPlugin._maven_credentials_from_context(package_credentials)
            if package_credentials is not None
            else get_maven_credentials()
        )

        group_path = group.replace(".", "/")
        pom_xml = None
        license_lookup_timeout = _setting_float(
            "sca_license_lookup_timeout",
            "5",
        )
        for repo_base in repos:
            url = f"{repo_base}/{group_path}/{artifact}/{version}/{artifact}-{version}.pom"
            pom_xml = urlopen_with_auth(
                url,
                timeout=license_lookup_timeout,
                creds=_creds,
            )
            if pom_xml:
                if _depth == 0:
                    logger.info(f"Downloaded BOM POM from {repo_base}")
                break

        if pom_xml is None:
            if _depth == 0:
                logger.warning(f"Failed to download BOM POM {bom_key} from all repos")
            return {}

        managed: dict[tuple[str, str], str] = {}
        nested_boms: list[tuple[str, str, str]] = []
        try:
            root = ET.fromstring(pom_xml)
            # Handle Maven POM namespace
            ns = ""
            if root.tag.startswith("{"):
                ns = root.tag.split("}")[0] + "}"

            # Collect <properties> for ${property} resolution
            props: dict[str, str] = {}
            props_el = root.find(f"{ns}properties")
            if props_el is not None:
                for child in props_el:
                    tag = child.tag.replace(ns, "")
                    if child.text:
                        props[tag] = child.text.strip()
            # Also add project.version
            ver_el = root.find(f"{ns}version")
            if ver_el is not None and ver_el.text:
                props["project.version"] = ver_el.text.strip()

            # Inherit properties from parent POM (e.g. jackson-bom -> jackson-parent)
            parent_el = root.find(f"{ns}parent")
            if parent_el is not None:
                pg = parent_el.find(f"{ns}groupId")
                pa = parent_el.find(f"{ns}artifactId")
                pv = parent_el.find(f"{ns}version")
                if pg is not None and pa is not None and pv is not None and pg.text and pa.text and pv.text:
                    parent_props = SyftPlugin._fetch_pom_properties(
                        pg.text.strip(),
                        pa.text.strip(),
                        pv.text.strip(),
                        repos,
                        package_credentials=package_credentials,
                    )
                    # Parent props are defaults — current POM overrides
                    for k, v in parent_props.items():
                        if k not in props:
                            props[k] = v

            def _resolve_prop(val: str, _depth: int = 0) -> str:
                """Resolve ${property} references recursively (max 5 levels)."""
                if not val or "${" not in val or _depth > 5:
                    return val
                prop_match = re.match(r'^\$\{(.+)\}$', val)
                if prop_match:
                    resolved = props.get(prop_match.group(1), val)
                    if resolved != val and "${" in resolved:
                        return _resolve_prop(resolved, _depth + 1)
                    return resolved
                return val

            # Find <dependencyManagement><dependencies><dependency>
            dm = root.find(f"{ns}dependencyManagement")
            if dm is None:
                return managed
            deps_el = dm.find(f"{ns}dependencies")
            if deps_el is None:
                return managed

            for dep in deps_el.findall(f"{ns}dependency"):
                g_el = dep.find(f"{ns}groupId")
                a_el = dep.find(f"{ns}artifactId")
                v_el = dep.find(f"{ns}version")
                if g_el is None or a_el is None or g_el.text is None or a_el.text is None:
                    continue
                g = g_el.text.strip()
                a = a_el.text.strip()
                v = v_el.text.strip() if v_el is not None and v_el.text else ""
                v = _resolve_prop(v)

                # Check if this is a nested BOM import (scope=import, type=pom)
                scope_el = dep.find(f"{ns}scope")
                type_el = dep.find(f"{ns}type")
                is_import = (
                    scope_el is not None and scope_el.text and scope_el.text.strip() == "import"
                    and type_el is not None and type_el.text and type_el.text.strip() == "pom"
                )

                if is_import and v and "${" not in v:
                    nested_boms.append((g, a, v))
                elif v and "${" not in v:
                    managed[(g, a)] = v

        except ET.ParseError as e:
            logger.warning(f"Failed to parse BOM POM XML: {e}")

        # Recursively resolve nested BOM imports
        for ng, na, nv in nested_boms:
            sub_managed = SyftPlugin._resolve_bom_versions(
                ng, na, nv, project_repos,
                package_credentials=package_credentials,
                _depth=_depth + 1, _visited=_visited,
            )
            # Don't overwrite — parent BOM takes priority
            for key, val in sub_managed.items():
                if key not in managed:
                    managed[key] = val

        if _depth == 0:
            logger.info(
                f"BOM {bom_key} → {len(managed)} managed deps"
                + (f" (incl. {len(nested_boms)} nested BOMs)" if nested_boms else "")
            )
        return managed

    @staticmethod
    def _resolve_gradle_var(value: str, variables: dict[str, str]) -> str:
        """Resolve ${variable} references in a Gradle string."""
        if not value or "$" not in value:
            return value
        # ${var_name} pattern
        def replacer(m: re.Match) -> str:
            var_name = m.group(1) or m.group(2)
            return variables.get(var_name, m.group(0))
        resolved = re.sub(
            r"\$\{([A-Za-z0-9_.-]+)\}|\$([A-Za-z0-9_.-]+)",
            replacer,
            value,
        )
        # If still contains unresolved variable, return empty (better than wrong version)
        if "$" in resolved:
            return ""
        return resolved

    def _write_gradle_lockfile(self, path: str, deps: list[tuple[str, str, str]]) -> None:
        """Write a Gradle lockfile format that Syft can read.

        Only includes dependencies with resolved versions — versionless entries
        are useless for vulnerability scanning.
        """
        lines = [
            "# This is a generated gradle lockfile for Syft dependency discovery.",
            "# DO NOT MODIFY — auto-generated by security scan service.",
        ]
        with_version = 0
        without_version = 0
        for group, artifact, version in sorted(deps):
            if version:
                lines.append(f"{group}:{artifact}:{version}=compileClasspath,runtimeClasspath")
                with_version += 1
            else:
                without_version += 1
        lines.append("")

        with open(path, "w") as f:
            f.write("\n".join(lines))

        if without_version:
            logger.warning(
                f"Gradle lockfile: {with_version} deps with version, "
                f"{without_version} skipped (no version — managed by BOM not resolved)"
            )

    @staticmethod
    def _fetch_pom_properties(
        group: str,
        artifact: str,
        version: str,
        repos: list[str],
        package_credentials: PackageCredentialContext | None = None,
    ) -> dict[str, str]:
        """Download a POM and extract its <properties> block.

        Used to inherit properties from parent POMs (e.g. jackson-parent
        defines jackson.version.* properties used by jackson-bom).
        """
        from backend.services.maven_credentials import (
            get_maven_credentials,
            urlopen_with_auth,
        )
        _creds = (
            SyftPlugin._maven_credentials_from_context(package_credentials)
            if package_credentials is not None
            else get_maven_credentials()
        )
        group_path = group.replace(".", "/")
        license_lookup_timeout = _setting_float(
            "sca_license_lookup_timeout",
            "5",
        )
        for repo in repos:
            url = f"{repo}/{group_path}/{artifact}/{version}/{artifact}-{version}.pom"
            try:
                pom_xml = urlopen_with_auth(
                    url,
                    timeout=license_lookup_timeout,
                    creds=_creds,
                )
                if not pom_xml:
                    continue
                root = ET.fromstring(pom_xml)
                ns = ""
                if root.tag.startswith("{"):
                    ns = root.tag.split("}")[0] + "}"
                props: dict[str, str] = {}
                props_el = root.find(f"{ns}properties")
                if props_el is not None:
                    for child in props_el:
                        tag = child.tag.replace(ns, "")
                        if child.text:
                            props[tag] = child.text.strip()
                # Add version as project.version
                ver_el = root.find(f"{ns}version")
                if ver_el is not None and ver_el.text:
                    props["project.version"] = ver_el.text.strip()
                return props
            except Exception:
                continue
        return {}

    # Maximum number of components to fetch license info for (avoid slow builds)
    _MAX_LICENSE_LOOKUPS = 800

    def _merge_parsed_deps(
        self, sbom: dict, deps: list[tuple[str, str, str]],
        maven_repos: list[str] | None = None,
        package_credentials: PackageCredentialContext | None = None,
    ) -> dict:
        """Ensure all pre-parsed dependencies appear in the SBOM.

        Merges ALL dependencies (including versionless BOM-managed ones) so the
        SBOM provides a complete dependency inventory. Also fetches license info
        from Maven POM files for newly added components.
        """
        existing_purls = set()
        existing_names = set()
        for comp in sbom.get("components", []):
            if comp.get("purl"):
                existing_purls.add(comp["purl"])
            existing_names.add(f"{comp.get('group', '')}/{comp.get('name', '')}")

        added = 0
        new_comps: list[tuple[dict, str, str, str]] = []  # (comp_dict, group, artifact, version)
        for group, artifact, version in deps:
            purl = f"pkg:maven/{group}/{artifact}@{version}" if version else f"pkg:maven/{group}/{artifact}"
            name_key = f"{group}/{artifact}"

            if purl in existing_purls or name_key in existing_names:
                continue

            comp = {
                "type": "library",
                "group": group,
                "name": artifact,
                "version": version or "",
                "purl": purl,
                "bom-ref": purl,
            }
            sbom.setdefault("components", []).append(comp)
            existing_purls.add(purl)
            existing_names.add(name_key)
            added += 1
            if version:
                new_comps.append((comp, group, artifact, version))

        if added:
            logger.info(f"Merged {added} additional deps into SBOM that Syft missed")

        # Phase 3: Fetch license info for newly merged components
        if new_comps:
            repos = list(maven_repos or [])
            if self._MAVEN_CENTRAL not in repos:
                repos.append(self._MAVEN_CENTRAL)
            for comp, group, artifact, version in new_comps[
                : self._MAX_LICENSE_LOOKUPS
            ]:
                license_name = self._fetch_license(
                    group,
                    artifact,
                    version,
                    repos,
                    package_credentials=package_credentials,
                )
                if license_name:
                    comp["licenses"] = [{"license": {"name": license_name}}]

        return sbom

    def _enrich_sbom_licenses(
        self, sbom: dict, maven_repos: list[str] | None = None,
        workspace_dir: str | None = None,
        package_credentials: PackageCredentialContext | None = None,
    ) -> None:
        """Enrich license info for SBOM components missing licenses.

        Strategy (in order):
        1. ORT analyzer (if available + workspace_dir given): runs `ort analyze`
           on the project — supports all ecosystems (npm, pypi, maven, cargo, go),
           achieving ~90% license coverage via native build system integration.
        2. Fallback: HTTP POM lookup with parent chain traversal (~33% coverage,
           Maven only).
        """
        # Count how many need enrichment (any ecosystem, not just Maven)
        all_missing = [c for c in sbom.get("components", [])
                       if not c.get("licenses") and c.get("purl")]
        if not all_missing:
            return
        if workspace_dir:
            root = Path(workspace_dir).resolve()
            for component in all_missing:
                if component["purl"].startswith("pkg:pypi/"):
                    license_entry = _local_python_license(component, root)
                    if license_entry:
                        component["licenses"] = [license_entry]

        # ORT disabled — registry API fallback is faster and more reliable
        # (ORT has format issues with NPM 83.x, PIP needs setup.py shim,
        #  GoMod fails in Docker due to private repo auth)
        # if workspace_dir and shutil.which("ort"):
        #     enriched = self._enrich_via_ort(sbom, workspace_dir)
        #     if enriched > 0:
        #         still_missing = sum(
        #             1 for c in sbom.get("components", [])
        #             if not c.get("licenses") and c.get("purl")
        #         )
        #         logger.info(
        #             f"ORT enriched {enriched} components with license "
        #             f"({still_missing} still missing)"
        #         )
        #         if still_missing == 0:
        #             return

        # Fallback 1: HTTP POM lookup (Maven only)
        maven_missing = [c for c in sbom.get("components", [])
                         if not c.get("licenses") and (c.get("purl") or "").startswith("pkg:maven/")]
        if maven_missing:
            self._enrich_via_pom_lookup(
                sbom,
                maven_repos,
                package_credentials=package_credentials,
            )

        # Fallback 2: Registry API license lookup (npm/pypi/go/cargo)
        still_missing = [c for c in sbom.get("components", [])
                         if not c.get("licenses") and c.get("purl")]
        if still_missing:
            enriched = self._enrich_via_registry(
                sbom,
                package_credentials=package_credentials,
            )
            if enriched > 0:
                logger.info(f"Registry license enriched {enriched} components")

    # ORT cache directory: stores analyzer-result.json per workspace hash
    _ORT_CACHE_DIR = "/app/data/ort-cache"

    def _enrich_via_ort(self, sbom: dict, workspace_dir: str) -> int:
        """Run ORT analyzer and merge license info into SBOM components.

        Caches results per workspace to avoid re-running (deps rarely change).
        Returns number of components enriched.
        """
        import hashlib
        cache_key = hashlib.md5(workspace_dir.encode()).hexdigest()[:12]
        os.makedirs(self._ORT_CACHE_DIR, exist_ok=True)
        cached_file = os.path.join(self._ORT_CACHE_DIR, f"{cache_key}.json")

        ort_data = None

        # Check negative cache — auto-expire after 7 days so ORT can retry
        empty_marker = cached_file + ".empty"
        if os.path.isfile(empty_marker):
            import time
            marker_age = time.time() - os.path.getmtime(empty_marker)
            if marker_age < 7 * 86400:  # 7 days
                logger.info(f"ORT: skipping (negative cache, {marker_age/86400:.0f}d old)")
                return 0
            else:
                logger.info(f"ORT: negative cache expired ({marker_age/86400:.0f}d), retrying")
                os.remove(empty_marker)

        # Try cache first
        if os.path.isfile(cached_file):
            try:
                with open(cached_file) as f:
                    ort_data = json.load(f)
                logger.info(f"ORT: using cached analyzer result for {workspace_dir}")
            except Exception:
                pass

        # Run ORT if no cache
        if ort_data is None:
            # ORT requires a git repo with VCS remote. Check if one exists
            # anywhere in the workspace (may be in a subdirectory).
            import glob as glob_mod
            git_dirs = glob_mod.glob(os.path.join(workspace_dir, "**/.git"), recursive=True)
            git_dir = os.path.join(workspace_dir, ".git")
            has_git = os.path.isdir(git_dir) or bool(git_dirs)

            if not has_git:
                # No git repo at all — need to init one for ORT
                vcs_url = self._detect_vcs_url(workspace_dir)
                if not vcs_url:
                    logger.info("ORT: skipped — no git repo and no VCS URL detected")
                    return 0

            # ORT PIP analyzer needs setup.py/pyproject.toml/Pipfile.
            # If only requirements.txt exists, generate a minimal setup.py shim.
            _generated_setup_py = None
            req_txt = os.path.join(workspace_dir, "requirements.txt")
            setup_py = os.path.join(workspace_dir, "setup.py")
            pyproject = os.path.join(workspace_dir, "pyproject.toml")
            pipfile = os.path.join(workspace_dir, "Pipfile")
            if (os.path.isfile(req_txt)
                    and not os.path.isfile(setup_py)
                    and not os.path.isfile(pyproject)
                    and not os.path.isfile(pipfile)):
                try:
                    with open(setup_py, "w") as f:
                        f.write(
                            "from setuptools import setup\n"
                            "setup(name='project', version='0.0.0', "
                            "install_requires=open('requirements.txt').read().splitlines())\n"
                        )
                    _generated_setup_py = setup_py
                    logger.info("ORT: generated setup.py shim for requirements.txt")
                except Exception as e:
                    logger.warning(f"ORT: failed to generate setup.py shim: {e}")

            with tempfile.TemporaryDirectory(prefix="ort_") as ort_out:
                init_git = False
                try:
                    ort_git_timeout = _setting_int(
                        "dependency_graph_timeout_default",
                        "120",
                    )
                    ort_analyzer_timeout = _setting_int(
                        "dependency_graph_timeout_max_total",
                        "900",
                    )
                    cmd = [
                        "ort",
                        "-P", "ort.analyzer.enabledPackageManagers=Gradle,Maven,PIP,NPM,GoMod,Cargo",
                        "analyze",
                        "-i", workspace_dir,
                        "-o", ort_out,
                        "-f", "JSON",
                    ]
                    # For uploaded source archives (no .git), init a temporary one.
                    init_git = not os.path.isdir(git_dir)
                    if init_git:
                        subprocess.run(
                            ["git", "config", "--global", "--add",
                             "safe.directory", workspace_dir],
                            capture_output=True, timeout=ort_git_timeout,
                        )
                        subprocess.run(
                            ["git", "init"], cwd=workspace_dir,
                            capture_output=True, timeout=ort_git_timeout,
                        )
                        # Try to find VCS URL from build.gradle for remote
                        vcs_url = self._detect_vcs_url(workspace_dir)
                        if vcs_url:
                            subprocess.run(
                                ["git", "remote", "add", "origin", vcs_url],
                                cwd=workspace_dir,
                                capture_output=True,
                                timeout=ort_git_timeout,
                            )
                        subprocess.run(
                            ["git", "add", "-A"], cwd=workspace_dir,
                            capture_output=True, timeout=ort_git_timeout,
                        )
                        subprocess.run(
                            ["git", "-c", "user.email=ort@scan", "-c", "user.name=ort",
                             "commit", "-m", "init", "--allow-empty"],
                            cwd=workspace_dir,
                            capture_output=True,
                            timeout=ort_git_timeout,
                        )

                    logger.info(
                        "ORT: running analyzer on %s (timeout %ss)",
                        workspace_dir,
                        ort_analyzer_timeout,
                    )
                    result = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True,
                        timeout=ort_analyzer_timeout,
                    )

                    # Cleanup dummy git repo
                    if init_git:
                        shutil.rmtree(git_dir, ignore_errors=True)
                    # Cleanup generated setup.py shim
                    if _generated_setup_py and os.path.isfile(_generated_setup_py):
                        try:
                            os.remove(_generated_setup_py)
                        except OSError:
                            pass
                    ort_file = os.path.join(ort_out, "analyzer-result.json")
                    if not os.path.isfile(ort_file):
                        # Check what files were produced
                        ort_files = os.listdir(ort_out) if os.path.isdir(ort_out) else []
                        logger.warning(
                            f"ORT analyzer no result file (rc={result.returncode}, "
                            f"files={ort_files}): "
                            f"stderr={result.stderr[-500:]}"
                        )
                        return 0

                    with open(ort_file) as f:
                        ort_data = json.load(f)

                    # Cache the result
                    try:
                        shutil.copy2(ort_file, cached_file)
                        logger.info(f"ORT: cached analyzer result to {cached_file}")
                    except Exception:
                        pass

                except subprocess.TimeoutExpired:
                    logger.warning(
                        "ORT analyzer timed out (%ss)",
                        ort_analyzer_timeout,
                    )
                    try:
                        with open(cached_file + ".empty", "w") as ef:
                            ef.write("{\"empty\":true}")
                        logger.info(f"ORT: wrote negative cache {cached_file}.empty")
                    except Exception:
                        pass
                    return 0
                except Exception as e:
                    logger.warning(f"ORT analyzer failed: {e}")
                    return 0
                finally:
                    # Always cleanup dummy git repo & generated setup.py shim
                    if init_git and os.path.isdir(git_dir):
                        shutil.rmtree(git_dir, ignore_errors=True)
                    if _generated_setup_py and os.path.isfile(_generated_setup_py):
                        try:
                            os.remove(_generated_setup_py)
                        except OSError:
                            pass

        # Build license lookup from ORT packages — support all languages
        # ORT id formats: Maven:g:a:v, PyPI:name==v, NPM:@scope/name@v, GoMod:path@v, Cargo:name@v
        ort_licenses: dict[str, str] = {}
        packages = ort_data.get("analyzer", {}).get("result", {}).get("packages", [])
        for entry in packages:
            pkg = entry.get("package", entry) if isinstance(entry, dict) else entry
            pkg_id = pkg.get("id", "")
            dl = pkg.get("declared_licenses_processed", {})
            spdx = dl.get("spdx_expression", "")
            if not spdx:
                continue

            # Maven:group:artifact:version → pkg:maven/group/artifact@version
            if pkg_id.startswith("Maven:"):
                parts = pkg_id.split(":")
                if len(parts) >= 4:
                    key = f"maven/{parts[1]}/{parts[2]}@{parts[3]}"
                    ort_licenses[key] = spdx
            # PyPI:name==version → pkg:pypi/name@version
            elif pkg_id.startswith("PyPI:"):
                name_ver = pkg_id[5:]  # name==version
                if "==" in name_ver:
                    name, ver = name_ver.split("==", 1)
                    key = f"pypi/{name}@{ver}"
                    ort_licenses[key] = spdx
            # ORT 83.x NPM ID formats (colon-separated):
            #   NPM::name:version          → pkg:npm/name@version
            #   NPM::@scope:name:version   → pkg:npm/%40scope/name@version
            # Legacy format (ORT <80):
            #   NPM:@scope/name@version    → pkg:npm/%40scope/name@version
            elif pkg_id.startswith("NPM:"):
                npm_id = pkg_id[4:]
                # ORT 83.x: starts with ":" (double-colon after NPM)
                if npm_id.startswith(":"):
                    npm_id = npm_id[1:]  # strip leading ":"
                    parts = npm_id.split(":")
                    if len(parts) >= 2:
                        ver = parts[-1]
                        if parts[0].startswith("@") and len(parts) >= 3:
                            # @scope:name:version
                            scope = parts[0]  # "@ant-design"
                            name_part = parts[1]  # "colors"
                            purl_scope = scope.replace("@", "%40")
                            key = f"npm/{purl_scope}/{name_part}@{ver}"
                        else:
                            # name:version
                            key = f"npm/{parts[0]}@{ver}"
                        ort_licenses[key] = spdx
                elif "@" in npm_id:
                    # Legacy format: @scope/name@version or name@version
                    at_idx = npm_id.index("@", 1) if npm_id.startswith("@") else npm_id.index("@")
                    name = npm_id[:at_idx]
                    ver = npm_id[at_idx + 1:]
                    purl_name = name.replace("@", "%40") if name.startswith("@") else name
                    key = f"npm/{purl_name}@{ver}"
                    ort_licenses[key] = spdx
            # GoMod:path@version → pkg:golang/path@version
            elif pkg_id.startswith("GoMod:"):
                gomod_id = pkg_id[6:]
                if "@" in gomod_id:
                    path, ver = gomod_id.rsplit("@", 1)
                    key = f"golang/{path}@{ver}"
                    ort_licenses[key] = spdx
            # Cargo:name@version → pkg:cargo/name@version
            elif pkg_id.startswith("Cargo:"):
                cargo_id = pkg_id[6:]
                if "@" in cargo_id:
                    name, ver = cargo_id.rsplit("@", 1)
                    key = f"cargo/{name}@{ver}"
                    ort_licenses[key] = spdx

        if not ort_licenses:
            logger.info("ORT found no package licenses")
            # Write negative cache to skip ORT on next run
            try:
                with open(cached_file + ".empty", "w") as ef:
                    ef.write("{\"empty\":true}")
            except Exception:
                pass
            return 0

        # Merge into SBOM — support all purl types (maven, pypi, npm, golang, cargo)
        enriched = 0
        for comp in sbom.get("components", []):
            if comp.get("licenses"):
                continue
            purl = comp.get("purl", "")
            if not purl or not purl.startswith("pkg:"):
                continue
            # Extract type/name@version from purl: pkg:type/name@version?qualifiers
            purl_body = purl[len("pkg:"):]  # type/name@version?qualifiers
            # Strip qualifiers and subpath
            purl_body = purl_body.split("?")[0].split("#")[0]
            spdx = ort_licenses.get(purl_body)
            if spdx:
                comp["licenses"] = [{"license": {"id": spdx}}]
                enriched += 1

        return enriched

    def _enrich_via_pom_lookup(
        self,
        sbom: dict,
        maven_repos: list[str] | None = None,
        package_credentials: PackageCredentialContext | None = None,
    ) -> None:
        """Fallback: enrich licenses by fetching Maven POMs over HTTP."""
        repos = list(maven_repos or [])
        if self._MAVEN_CENTRAL not in repos:
            repos.append(self._MAVEN_CENTRAL)

        SyftPlugin._license_cache.clear()

        candidates: list[tuple[dict, str, str, str]] = []
        for comp in sbom.get("components", []):
            if comp.get("licenses"):
                continue
            purl = comp.get("purl", "")
            if not purl or not purl.startswith("pkg:maven/"):
                continue
            try:
                path = purl[len("pkg:maven/"):]
                if "@" not in path:
                    continue
                ga, version = path.rsplit("@", 1)
                if "/" not in ga or not version:
                    continue
                group, artifact = ga.rsplit("/", 1)
                if not _has_concrete_maven_version(version):
                    resolved_version = self._resolve_dynamic_maven_version(
                        group,
                        artifact,
                        version,
                        repos,
                        package_credentials=package_credentials,
                    )
                    if not resolved_version:
                        continue
                    version = resolved_version
                candidates.append((comp, group, artifact, version))
            except Exception:
                continue

        if not candidates:
            return

        fetched = 0
        for comp_dict, group, artifact, version in candidates[:self._MAX_LICENSE_LOOKUPS]:
            lic = self._fetch_license(
                group,
                artifact,
                version,
                repos,
                package_credentials=package_credentials,
            )
            if lic:
                comp_dict["licenses"] = [{"license": {"name": lic}}]
                fetched += 1

        if fetched:
            logger.info(f"Enriched {fetched}/{len(candidates)} SBOM components with license from Maven POM")

    @staticmethod
    def _resolve_dynamic_maven_version(
        group: str,
        artifact: str,
        version: str,
        repos: list[str],
        package_credentials: PackageCredentialContext | None = None,
    ) -> str | None:
        """Resolve latest/release style Maven versions via maven-metadata.xml."""
        lowered = str(version or "").strip().lower()
        if lowered not in {"latest", "release", "latest.integration", "latest.release"}:
            return None

        from backend.services.maven_credentials import (
            get_maven_credentials,
            urlopen_with_auth,
        )

        creds = (
            SyftPlugin._maven_credentials_from_context(package_credentials)
            if package_credentials is not None
            else get_maven_credentials()
        )
        group_path = group.replace(".", "/")
        timeout = _setting_float("sca_license_lookup_timeout", "5")
        for repo in repos:
            metadata_url = f"{repo}/{group_path}/{artifact}/maven-metadata.xml"
            body = urlopen_with_auth(metadata_url, timeout=timeout, creds=creds)
            if not body:
                continue
            try:
                root = ET.fromstring(body)
            except ET.ParseError:
                continue
            versioning = root.find("versioning")
            if versioning is None:
                continue
            preferred: list[str] = []
            if lowered in {"latest", "latest.integration"}:
                preferred.extend(["latest", "release"])
            else:
                preferred.extend(["release", "latest"])
            for tag in preferred:
                text = versioning.findtext(tag)
                if text and _has_concrete_maven_version(text.strip()):
                    return text.strip()
            versions = [
                item.text.strip()
                for item in versioning.findall("versions/version")
                if item.text and _has_concrete_maven_version(item.text.strip())
            ]
            if versions:
                return versions[-1]
        return None

    # Cache for license lookups (shared across all enrichment calls within one scan)
    _license_cache: dict[str, str | None] = {}

    @staticmethod
    def _maven_license_cache_key(
        group: str,
        artifact: str,
        version: str,
        repos: list[str],
        package_credentials: PackageCredentialContext | None = None,
    ) -> str:
        """Build a POM/license cache key scoped to repositories and auth shape."""
        import hashlib

        credential_markers: list[dict[str, object]] = []
        if package_credentials is not None:
            for credential in package_credentials.credentials:
                if credential.ecosystem != "maven":
                    continue
                credential_markers.append({
                    "registry_url": _safe_maven_repo_url(
                        credential.registry_url
                    ),
                    "source": credential.source,
                    "source_file": credential.source_file,
                    "auth_type": credential.auth_type,
                    "username_present": bool(credential.username),
                    "scope": credential.scope,
                })
        else:
            try:
                from backend.services.maven_credentials import (
                    get_maven_credentials,
                )

                for credential in get_maven_credentials():
                    credential_markers.append({
                        "registry_url": _safe_maven_repo_url(
                            credential.get("url")
                        ),
                        "source": credential.get("source") or "settings",
                        "source_file": "settings:maven_repo_credentials",
                        "auth_type": credential.get("auth_type") or "basic",
                        "username_present": bool(credential.get("username")),
                        "scope": credential.get("label") or None,
                    })
            except Exception:
                credential_markers = []

        context = {
            "repos": [
                safe_repo
                for repo in repos
                if (safe_repo := _safe_maven_repo_url(repo))
            ],
            "credentials": sorted(
                credential_markers,
                key=lambda item: json.dumps(item, sort_keys=True),
            ),
        }
        context_id = hashlib.sha256(
            json.dumps(context, sort_keys=True).encode()
        ).hexdigest()[:16]
        return f"{group}:{artifact}:{version}:{context_id}"

    @staticmethod
    def _fetch_license(
        group: str,
        artifact: str,
        version: str,
        repos: list[str],
        package_credentials: PackageCredentialContext | None = None,
    ) -> str | None:
        """Fetch license name from a Maven POM file, following parent chain up to 3 levels."""
        cache = SyftPlugin._license_cache
        cache_key = SyftPlugin._maven_license_cache_key(
            group,
            artifact,
            version,
            repos,
            package_credentials,
        )
        if cache_key in cache:
            return cache[cache_key]

        result = SyftPlugin._fetch_license_from_pom(
            group,
            artifact,
            version,
            repos,
            depth=0,
            package_credentials=package_credentials,
        )
        cache[cache_key] = result
        return result

    @staticmethod
    def _fetch_license_from_pom(
        group: str,
        artifact: str,
        version: str,
        repos: list[str],
        depth: int = 0,
        package_credentials: PackageCredentialContext | None = None,
    ) -> str | None:
        """Recursive POM license fetch with parent chain traversal."""
        if depth > 3:
            return None

        from backend.services.maven_credentials import (
            get_maven_credentials,
            urlopen_with_auth,
        )
        _creds = (
            SyftPlugin._maven_credentials_from_context(package_credentials)
            if package_credentials is not None
            else get_maven_credentials()
        )
        group_path = group.replace(".", "/")
        license_lookup_timeout = _setting_float(
            "sca_license_lookup_timeout",
            "5",
        )
        for repo in repos:
            url = f"{repo}/{group_path}/{artifact}/{version}/{artifact}-{version}.pom"
            try:
                pom_xml = urlopen_with_auth(
                    url,
                    timeout=license_lookup_timeout,
                    creds=_creds,
                )
                if not pom_xml:
                    continue
                root = ET.fromstring(pom_xml)
                ns = ""
                if root.tag.startswith("{"):
                    ns = root.tag.split("}")[0] + "}"

                # Check <licenses> in this POM
                licenses_el = root.find(f"{ns}licenses")
                if licenses_el is not None:
                    lic = licenses_el.find(f"{ns}license")
                    if lic is not None:
                        name = lic.find(f"{ns}name")
                        if name is not None and name.text:
                            return name.text.strip()

                # Follow <parent> if no license found here
                parent_el = root.find(f"{ns}parent")
                if parent_el is not None:
                    p_group = parent_el.findtext(f"{ns}groupId", "")
                    p_artifact = parent_el.findtext(f"{ns}artifactId", "")
                    p_version = parent_el.findtext(f"{ns}version", "")
                    if p_group and p_artifact and p_version:
                        # Check cache first
                        p_key = SyftPlugin._maven_license_cache_key(
                            p_group,
                            p_artifact,
                            p_version,
                            repos,
                            package_credentials,
                        )
                        if p_key in SyftPlugin._license_cache:
                            return SyftPlugin._license_cache[p_key]
                        result = SyftPlugin._fetch_license_from_pom(
                            p_group,
                            p_artifact,
                            p_version,
                            repos,
                            depth + 1,
                            package_credentials=package_credentials,
                        )
                        SyftPlugin._license_cache[p_key] = result
                        return result
                return None
            except Exception:
                continue
        return None

    def _enrich_via_registry(
        self,
        sbom: dict,
        package_credentials: PackageCredentialContext | None = None,
    ) -> int:
        """Enrich license from package registries (npm/pypi/go/cargo).

        Queries registry metadata for each component missing a license.
        Supports private registries via Settings `private_registry_urls`:
        private registry is tried first, public registry as fallback.
        """
        missing = [c for c in sbom.get("components", [])
                   if not c.get("licenses") and c.get("purl")]
        if not missing:
            return 0

        # Load private registry URLs from Settings
        private_urls: dict[str, str] = {}
        try:
            from backend.db.models import SystemSetting
            from backend.core.database import SessionLocal
            db = SessionLocal()
            try:
                setting = db.query(SystemSetting).filter_by(
                    key="private_registry_urls"
                ).first()
                if setting and setting.value:
                    import json as _json
                    private_urls = _json.loads(setting.value)
            finally:
                db.close()
        except Exception as e:
            logger.debug("Failed to load private_registry_urls: %s", e)

        if package_credentials is not None:
            context_registry_urls: dict[str, str] = {}
            for registry in package_credentials.registries:
                eco = "go" if registry.ecosystem == "golang" else registry.ecosystem
                if eco in {"npm", "pypi", "go", "cargo"}:
                    context_registry_urls.setdefault(eco, registry.registry_url)
            for credential in package_credentials.credentials:
                eco = "go" if credential.ecosystem == "golang" else credential.ecosystem
                if eco in {"npm", "pypi", "go", "cargo"}:
                    context_registry_urls.setdefault(eco, credential.registry_url)
            for eco, registry_url in context_registry_urls.items():
                private_urls.setdefault(eco, registry_url)

        from concurrent.futures import ThreadPoolExecutor, as_completed

        # Default public registry base URLs per ecosystem
        _PUBLIC = {
            "npm": "https://registry.npmjs.org",
            "pypi": "https://pypi.org",
            "go": "https://api.deps.dev/v3alpha",
            "cargo": "https://crates.io",
            "maven": "https://repo1.maven.org/maven2",
        }
        license_lookup_timeout = _setting_float(
            "sca_license_lookup_timeout",
            "5",
        )

        def _auth_headers_for_url(
            ecosystem: str,
            url: str,
        ) -> dict[str, str]:
            if package_credentials is None:
                return {}
            ecosystems = [ecosystem]
            if ecosystem == "go":
                ecosystems.append("golang")
            for candidate in ecosystems:
                auth = find_auth_for_url(package_credentials, candidate, url)
                if auth:
                    return auth.headers
            return {}

        def _try_get(
            url: str,
            timeout: float | None = None,
            ecosystem: str | None = None,
            **kwargs,
        ) -> requests.Response | None:
            try:
                request_timeout = license_lookup_timeout if timeout is None else timeout
                if ecosystem:
                    headers = dict(kwargs.pop("headers", {}) or {})
                    headers.update(_auth_headers_for_url(ecosystem, url))
                    if headers:
                        kwargs["headers"] = headers
                resp = requests.get(url, timeout=request_timeout, **kwargs)
                if resp.status_code == 200:
                    return resp
            except Exception:
                pass
            return None

        def _fetch_npm_license(name: str, version: str, base: str) -> str | None:
            enc = name.replace("/", "%2f") if "/" in name else name
            url = f"{base}/{enc}/{version}" if version else f"{base}/{enc}"
            resp = _try_get(
                url,
                ecosystem="npm",
                headers={"Accept": "application/json"},
            )
            if resp:
                data = resp.json()
                lic = data.get("license")
                if isinstance(lic, dict):
                    lic = lic.get("type")
                if lic:
                    return str(lic)
            return None

        def _fetch_pypi_license(name: str, version: str, base: str) -> str | None:
            if base != _PUBLIC["pypi"]:
                # Private PyPI (e.g. Nexus/Artifactory): /simple/{name}/ or /pypi/{name}/json
                url = f"{base}/pypi/{name}/{version}/json" if version else f"{base}/pypi/{name}/json"
            else:
                url = f"{base}/pypi/{name}/{version}/json" if version else f"{base}/pypi/{name}/json"
            resp = _try_get(url, ecosystem="pypi")
            if resp:
                data = resp.json()
                lic = data.get("info", {}).get("license")
                if lic and lic.strip() and lic.upper() != "UNKNOWN":
                    return str(lic).strip()
                for cls in data.get("info", {}).get("classifiers", []):
                    if cls.startswith("License :: OSI Approved :: "):
                        return cls.split(" :: ")[-1]
            return None

        def _fetch_go_license(name: str, version: str, base: str) -> str | None:
            if base != _PUBLIC["go"]:
                # Private Go proxy: {base}/{module}/@v/{version}.info
                url = f"{base}/{name}/@v/{version}.info" if version else f"{base}/{name}/@latest"
                resp = _try_get(url, ecosystem="go")
                # Private Go proxies typically don't carry license; fall through to deps.dev
                if resp:
                    data = resp.json()
                    lic = data.get("license") or data.get("License")
                    if lic:
                        return str(lic)
                # Still try deps.dev for license
            url = (
                f"https://api.deps.dev/v3alpha/systems/go/packages/"
                f"{requests.utils.quote(name, safe='')}/versions/"
                f"{requests.utils.quote(version, safe='')}"
            )
            resp = _try_get(url, ecosystem="go")
            if resp:
                licenses = resp.json().get("licenses", [])
                if licenses:
                    return licenses[0]
            return None

        def _fetch_cargo_license(name: str, version: str, base: str) -> str | None:
            url = f"{base}/api/v1/crates/{name}/{version}" if version else f"{base}/api/v1/crates/{name}"
            resp = _try_get(
                url,
                ecosystem="cargo",
                headers={"User-Agent": "liansec-sca/1.0"},
            )
            if resp:
                data = resp.json()
                lic = data.get("version", {}).get("license") or data.get("crate", {}).get("license")
                if lic:
                    return str(lic)
            return None

        def _fetch_maven_license(name: str, version: str, base: str) -> str | None:
            # name is "group/artifact" from purl; split into group/artifact
            if "/" not in name:
                return None
            group, artifact = name.rsplit("/", 1)
            if not _has_concrete_maven_version(version):
                return None
            group_path = group.replace(".", "/")
            # Try Maven Central POM for license element
            url = f"{base}/{group_path}/{artifact}/{version}/{artifact}-{version}.pom"
            resp = _try_get(url)
            if resp:
                import re
                text = resp.text
                m = re.search(r"<licenses>\s*<license>\s*<name>([^<]+)</name>", text)
                if m:
                    return m.group(1).strip()
            return None

        _FETCHERS = {
            "npm": _fetch_npm_license,
            "pypi": _fetch_pypi_license,
            "go": _fetch_go_license,
            "cargo": _fetch_cargo_license,
            "maven": _fetch_maven_license,
        }

        def _fetch_license(comp: dict) -> tuple[dict, str | None]:
            purl = comp.get("purl", "")
            try:
                stripped = purl.split("?")[0]
                remainder = stripped[4:]  # after "pkg:"
                eco_raw, rest = remainder.split("/", 1)
                from urllib.parse import unquote as _unquote
                rest = _unquote(rest)
                if "@" in rest:
                    name, _, version = rest.rpartition("@")
                else:
                    name, version = rest, ""

                eco_map = {"npm": "npm", "pypi": "pypi", "golang": "go",
                           "cargo": "cargo", "maven": "maven"}
                eco = eco_map.get(eco_raw)
                if not eco or eco not in _FETCHERS:
                    return comp, None

                fetcher = _FETCHERS[eco]

                # Try private registry first
                if eco in private_urls and private_urls[eco]:
                    priv_base = private_urls[eco].rstrip("/")
                    lic = fetcher(name, version, priv_base)
                    if lic:
                        return comp, lic

                # Fallback to public registry
                pub_base = _PUBLIC[eco]
                lic = fetcher(name, version, pub_base)
                if lic:
                    return comp, lic
            except Exception as e:
                logger.debug("Registry license lookup failed for %s: %s", purl, e)
            return comp, None

        from backend.services.license_classifier import normalize_license

        enriched = 0
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = {executor.submit(_fetch_license, c): c for c in missing}
            for future in as_completed(futures):
                try:
                    comp, lic = future.result()
                    if lic:
                        # Normalize to SPDX ID (e.g. "Apache Software License" → "Apache-2.0")
                        lic = normalize_license(lic)
                        comp["licenses"] = [{"license": {"id": lic}}]
                        enriched += 1
                except Exception:
                    pass

        return enriched

    @staticmethod
    def _detect_vcs_url(workspace_dir: str) -> str | None:
        """Try to detect VCS URL from Gradle/Maven project files.

        ORT needs the git remote to match the project's declared VCS info.
        """
        # Check nested subdirectories too (workspace may have project in subdir)
        import glob as glob_mod
        for pattern in ["**/settings.gradle", "**/build.gradle", "**/pom.xml"]:
            for fpath in glob_mod.glob(os.path.join(workspace_dir, pattern), recursive=True):
                try:
                    with open(fpath) as f:
                        content = f.read(10000)
                    # Look for SCM/VCS URLs
                    for m in re.finditer(r'https?://[^\s\'"<>]+\.git\b', content):
                        return m.group(0)
                except Exception:
                    continue

        # Check for .git/config in subdirectories
        for git_config in glob_mod.glob(os.path.join(workspace_dir, "*/.git/config")):
            try:
                with open(git_config) as f:
                    for line in f:
                        if "url = " in line:
                            url = line.split("url = ", 1)[1].strip()
                            if url:
                                return url
            except Exception:
                continue
        return None
