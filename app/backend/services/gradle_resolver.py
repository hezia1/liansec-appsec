"""Gradle dependency resolver helpers for Java SCA."""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

from backend.core.config import get_setting
from backend.core.redact import redact_command_args, redact_text
from backend.services.dependency_graph_types import ExtractorDiagnostic

ANDROID_MARKERS = (
    "com.android.application",
    "com.android.library",
    "android {",
)
JAVA_MARKERS = ("java", "java-library", "org.jetbrains.kotlin.jvm")
ANDROID_APPLICATION_PLUGINS = {"com.android.application"}
ANDROID_PLUGINS = {"com.android.application", "com.android.library"}

_GRADLE_FILENAMES = {
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
}
_SKIPPED_DIRS = {".git", ".gradle", "build", "out", "target"}
_PLUGIN_BLOCK_RE = re.compile(r"\bplugins\s*\{(?P<body>.*?)\}", re.DOTALL)
_PLUGIN_ID_RE = re.compile(
    r"""
    ^\s*id\s*\(?\s*["'](?P<id>[^"']+)["']\s*\)?
    """,
    re.VERBOSE,
)
_APPLY_PLUGIN_RE = re.compile(
    r"""^\s*apply\s+plugin:\s*["'](?P<id>[^"']+)["']"""
)
_KOTLIN_DSL_JAVA_PLUGIN_RE = re.compile(r"^\s*(?:java|`java-library`)\s*$")
_ANDROID_BLOCK_RE = re.compile(r"\bandroid\s*\{")
_PRODUCT_FLAVORS_RE = re.compile(r"\bproductFlavors\s*\{")
_FLAVOR_DECL_RE = re.compile(
    r"""(?m)^\s*(?P<name>[A-Za-z][A-Za-z0-9_]*)\s*(?:\{|$)"""
)
_FLAVOR_CREATE_RE = re.compile(r"""\bcreate\s*\(\s*["'](?P<name>[^"']+)["']""")
_INCLUDE_RE = re.compile(
    r"\binclude\s*(?:\((?P<paren>[^)]*)\)|(?P<plain>[^\n]*))"
)
_QUOTED_MODULE_RE = re.compile(r"""["'](:?[^"']+)["']""")
_APP_LIKE_MODULE_KEYWORDS = (
    "app",
    "service",
    "server",
    "boot",
    "web",
    "starter",
)


def _setting_int(
    key: str,
    default: int,
    *,
    minimum: int = 0,
    maximum: int = 500,
) -> int:
    """Read a bounded integer setting with a safe fallback."""
    try:
        parsed = int(get_setting(key, str(default)))
    except (TypeError, ValueError):
        return default
    if parsed < minimum:
        return default
    return min(parsed, maximum)


def _dedupe_ordered(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def _limit_modules(modules: list[str]) -> list[str]:
    limit = _setting_int("gradle_dependency_module_limit", 3)
    if limit <= 0:
        return modules
    return modules[:limit]


def _tail(value: str | bytes | None, limit: int = 500) -> str | None:
    """Return a redacted diagnostic tail."""
    if value is None:
        return None
    if isinstance(value, bytes):
        text = value.decode(errors="replace")
    else:
        text = str(value)
    if not text:
        return None
    return redact_text(text[-limit:])


def _reason_for_gradle_failure(output: str, configuration: str) -> str:
    """Classify common Gradle resolver failures for diagnostics."""
    text = output.lower()
    config = configuration.lower()
    if (
        f"configuration {config} not found" in text
        or f"configuration '{config}' not found" in text
        or f"configuration \"{config}\" not found" in text
        or f"configuration with name '{config}' not found" in text
        or f"configuration with name \"{config}\" not found" in text
    ):
        return "configuration_not_found"
    if (
        "sdk location not found" in text
        or "android_home" in text
        or "android sdk" in text and "not found" in text
    ):
        return "android_sdk_missing"
    if (
        "node_modules" in text
        and (
            "not found" in text
            or "cannot find" in text
            or "does not exist" in text
            or "no such file" in text
        )
    ):
        return "node_modules_missing"
    if (
        "401" in text
        or "403" in text
        or "unauthorized" in text
        or "authentication" in text
        or "credentials" in text
        or "access denied" in text
    ):
        return "repository_auth_failed"
    if (
        "could not get" in text
        or "could not head" in text
        or "unknownhostexception" in text
        or "connection refused" in text
        or "connection timed out" in text
        or "network is unreachable" in text
        or "no route to host" in text
        or "temporary failure in name resolution" in text
    ):
        return "repository_unreachable"
    return "command_failed"


def _configuration_candidates_from_gradle_error(
    output: str,
    requested_configuration: str,
) -> list[str]:
    """Extract same-family configuration suggestions from Gradle output."""
    if "some candidates are" not in output.lower():
        return []

    quoted_candidates = re.findall(r"""['"`]([^'"`\s,]+)['"`]""", output)
    if not quoted_candidates:
        match = re.search(
            r"some candidates are:\s*(?P<candidates>[^\n\r.]+)",
            output,
            re.IGNORECASE,
        )
        if match:
            quoted_candidates = [
                item.strip().strip("'\"`")
                for item in match.group("candidates").split(",")
            ]

    requested = requested_configuration.strip()
    if not requested:
        return []
    requested_lower = requested.lower()
    suffix_lower = requested_lower

    retry_candidates: list[str] = []
    for candidate in quoted_candidates:
        candidate = candidate.strip()
        if not candidate or candidate == requested:
            continue
        if not re.match(r"^[A-Za-z][A-Za-z0-9_.-]*$", candidate):
            continue
        candidate_lower = candidate.lower()
        if not candidate_lower.endswith(suffix_lower):
            continue
        retry_candidates.append(candidate)

    return _dedupe_ordered(retry_candidates)[:8]


def _remaining_timeout(
    deadline: float | None,
    timeout_seconds: int,
) -> int:
    if deadline is None:
        return max(1, timeout_seconds)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return 0
    return max(1, min(timeout_seconds, int(remaining + 0.999)))


def _append_gradle_diag(
    diagnostics: list[ExtractorDiagnostic] | None,
    *,
    project_dir: str,
    strategy: str,
    success: bool,
    edge_count: int = 0,
    component_count: int | None = None,
    timed_out: bool = False,
    error: str | None = None,
    command: list[str] | None = None,
    stdout_tail: str | None = None,
    stderr_tail: str | None = None,
    partial_reason: str | None = None,
    duration_ms: int | None = None,
    configuration: str | None = None,
    task: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    if diagnostics is None:
        return
    diagnostics.append(ExtractorDiagnostic(
        language="java",
        ecosystem="gradle",
        project_dir=project_dir,
        strategy=strategy,
        success=success,
        edge_count=edge_count,
        component_count=(
            edge_count if component_count is None else component_count
        ),
        timed_out=timed_out,
        error=error,
        command=redact_command_args(command) if command else None,
        stdout_tail=stdout_tail,
        stderr_tail=stderr_tail,
        partial_reason=partial_reason,
        duration_ms=duration_ms,
        configuration=configuration,
        task=task,
        details=details or {},
    ))


def run_gradle_dependency_candidates(
    gradle_cmd: str,
    task: str,
    workspace_dir: str,
    *,
    configurations: list[str],
    parse_output: Callable[[str], list[Any]],
    diagnostics: list[ExtractorDiagnostic] | None = None,
    deadline: float | None = None,
    timeout_seconds: int = 300,
    online_enabled: bool = True,
    env: dict[str, str] | None = None,
) -> list[Any]:
    """Run Gradle dependencies across configurations and resolve modes."""
    modes = ["offline", "online"] if online_enabled else ["offline"]

    for configuration in configurations:
        configuration = configuration.strip()
        if not configuration:
            continue
        base_cmd = [
            gradle_cmd,
            task,
            "--configuration",
            configuration,
            "--no-daemon",
        ]

        for mode in modes:
            strategy = f"gradle dependencies {mode}"
            cmd = base_cmd + (["--offline"] if mode == "offline" else [])
            timeout = _remaining_timeout(deadline, timeout_seconds)
            if timeout <= 0:
                _append_gradle_diag(
                    diagnostics,
                    project_dir=workspace_dir,
                    strategy=strategy,
                    success=False,
                    timed_out=True,
                    command=cmd,
                    partial_reason="timeout",
                    configuration=configuration,
                    task=task,
                )
                return []

            try:
                started = time.monotonic()
                result = subprocess.run(
                    cmd,
                    cwd=workspace_dir,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=env,
                )
                duration_ms = int((time.monotonic() - started) * 1000)
            except subprocess.TimeoutExpired as exc:
                _append_gradle_diag(
                    diagnostics,
                    project_dir=workspace_dir,
                    strategy=strategy,
                    success=False,
                    timed_out=True,
                    command=cmd,
                    stdout_tail=_tail(exc.stdout),
                    stderr_tail=_tail(exc.stderr),
                    partial_reason="timeout",
                    duration_ms=timeout * 1000,
                    configuration=configuration,
                    task=task,
                )
                continue
            except Exception as exc:
                _append_gradle_diag(
                    diagnostics,
                    project_dir=workspace_dir,
                    strategy=strategy,
                    success=False,
                    error=str(exc),
                    command=cmd,
                    partial_reason="command_failed",
                    configuration=configuration,
                    task=task,
                )
                continue

            stdout_tail = _tail(result.stdout)
            stderr_tail = _tail(result.stderr)
            if result.returncode == 0:
                edges = parse_output(result.stdout or "")
                if edges:
                    _append_gradle_diag(
                        diagnostics,
                        project_dir=workspace_dir,
                        strategy=strategy,
                        success=True,
                        edge_count=len(edges),
                        component_count=len({
                            edge.child_purl for edge in edges
                        }),
                        command=cmd,
                        stdout_tail=stdout_tail,
                        stderr_tail=stderr_tail,
                        duration_ms=duration_ms,
                        configuration=configuration,
                        task=task,
                    )
                    return edges
                _append_gradle_diag(
                    diagnostics,
                    project_dir=workspace_dir,
                    strategy=strategy,
                    success=False,
                    command=cmd,
                    stdout_tail=stdout_tail,
                    stderr_tail=stderr_tail,
                    partial_reason="no_parseable_edges",
                    duration_ms=duration_ms,
                    configuration=configuration,
                    task=task,
                )
                continue

            output = "\n".join(
                value for value in (result.stdout, result.stderr) if value
            )
            reason = _reason_for_gradle_failure(output, configuration)
            retry_configurations = (
                _configuration_candidates_from_gradle_error(
                    output,
                    configuration,
                )
                if reason == "configuration_not_found"
                else []
            )
            _append_gradle_diag(
                diagnostics,
                project_dir=workspace_dir,
                strategy=strategy,
                success=False,
                error=f"gradle dependencies exited {result.returncode}",
                command=cmd,
                stdout_tail=stdout_tail,
                stderr_tail=stderr_tail,
                partial_reason=reason,
                duration_ms=duration_ms,
                configuration=configuration,
                task=task,
                details=(
                    {"retry_configurations": retry_configurations}
                    if retry_configurations
                    else None
                ),
            )
            if reason == "configuration_not_found":
                retry_modes = [mode]
                if online_enabled and mode == "offline":
                    retry_modes.append("online")
                retry_edges = _run_gradle_retry_configurations(
                    gradle_cmd,
                    task,
                    workspace_dir,
                    configurations=retry_configurations,
                    parse_output=parse_output,
                    diagnostics=diagnostics,
                    deadline=deadline,
                    timeout_seconds=timeout_seconds,
                    modes=retry_modes,
                    env=env,
                    fallback_from_configuration=configuration,
                )
                if retry_edges:
                    return retry_edges
                break

    if not online_enabled:
        _append_gradle_diag(
            diagnostics,
            project_dir=workspace_dir,
            strategy="gradle dependencies online",
            success=False,
            partial_reason="skipped_online_resolve_disabled",
            task=task,
        )
    return []


def _run_gradle_retry_configurations(
    gradle_cmd: str,
    task: str,
    workspace_dir: str,
    *,
    configurations: list[str],
    parse_output: Callable[[str], list[Any]],
    diagnostics: list[ExtractorDiagnostic] | None,
    deadline: float | None,
    timeout_seconds: int,
    modes: list[str],
    env: dict[str, str] | None,
    fallback_from_configuration: str,
) -> list[Any]:
    """Retry Gradle dependencies with configurations suggested by Gradle."""
    if not configurations:
        return []

    for mode in modes:
        for configuration in configurations:
            base_cmd = [
                gradle_cmd,
                task,
                "--configuration",
                configuration,
                "--no-daemon",
            ]
            cmd = base_cmd + (["--offline"] if mode == "offline" else [])
            timeout = _remaining_timeout(deadline, timeout_seconds)
            if timeout <= 0:
                _append_gradle_diag(
                    diagnostics,
                    project_dir=workspace_dir,
                    strategy=f"gradle dependencies {mode} fallback",
                    success=False,
                    timed_out=True,
                    command=cmd,
                    partial_reason="timeout",
                    configuration=configuration,
                    task=task,
                    details={
                        "fallback_from_configuration": (
                            fallback_from_configuration
                        ),
                    },
                )
                return []

            try:
                started = time.monotonic()
                result = subprocess.run(
                    cmd,
                    cwd=workspace_dir,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=env,
                )
                duration_ms = int((time.monotonic() - started) * 1000)
            except subprocess.TimeoutExpired as exc:
                _append_gradle_diag(
                    diagnostics,
                    project_dir=workspace_dir,
                    strategy=f"gradle dependencies {mode} fallback",
                    success=False,
                    timed_out=True,
                    command=cmd,
                    stdout_tail=_tail(exc.stdout),
                    stderr_tail=_tail(exc.stderr),
                    partial_reason="timeout",
                    duration_ms=timeout * 1000,
                    configuration=configuration,
                    task=task,
                    details={
                        "fallback_from_configuration": (
                            fallback_from_configuration
                        ),
                    },
                )
                continue
            except Exception as exc:
                _append_gradle_diag(
                    diagnostics,
                    project_dir=workspace_dir,
                    strategy=f"gradle dependencies {mode} fallback",
                    success=False,
                    error=str(exc),
                    command=cmd,
                    partial_reason="command_failed",
                    configuration=configuration,
                    task=task,
                    details={
                        "fallback_from_configuration": (
                            fallback_from_configuration
                        ),
                    },
                )
                continue

            stdout_tail = _tail(result.stdout)
            stderr_tail = _tail(result.stderr)
            details = {
                "fallback_from_configuration": fallback_from_configuration,
            }
            if result.returncode == 0:
                edges = parse_output(result.stdout or "")
                if edges:
                    _append_gradle_diag(
                        diagnostics,
                        project_dir=workspace_dir,
                        strategy=f"gradle dependencies {mode} fallback",
                        success=True,
                        edge_count=len(edges),
                        component_count=len({
                            edge.child_purl for edge in edges
                        }),
                        command=cmd,
                        stdout_tail=stdout_tail,
                        stderr_tail=stderr_tail,
                        duration_ms=duration_ms,
                        configuration=configuration,
                        task=task,
                        details=details,
                    )
                    return edges
                _append_gradle_diag(
                    diagnostics,
                    project_dir=workspace_dir,
                    strategy=f"gradle dependencies {mode} fallback",
                    success=False,
                    command=cmd,
                    stdout_tail=stdout_tail,
                    stderr_tail=stderr_tail,
                    partial_reason="no_parseable_edges",
                    duration_ms=duration_ms,
                    configuration=configuration,
                    task=task,
                    details=details,
                )
                continue

            output = "\n".join(
                value for value in (result.stdout, result.stderr) if value
            )
            _append_gradle_diag(
                diagnostics,
                project_dir=workspace_dir,
                strategy=f"gradle dependencies {mode} fallback",
                success=False,
                error=f"gradle dependencies exited {result.returncode}",
                command=cmd,
                stdout_tail=stdout_tail,
                stderr_tail=stderr_tail,
                partial_reason=_reason_for_gradle_failure(
                    output,
                    configuration,
                ),
                duration_ms=duration_ms,
                configuration=configuration,
                task=task,
                details=details,
            )

    return []


def _strip_gradle_comments(content: str) -> str:
    without_blocks = re.sub(r"/\*.*?\*/", "", content, flags=re.DOTALL)
    return re.sub(r"(?m)//.*$", "", without_blocks)


def _strip_gradle_strings(content: str) -> str:
    return re.sub(r"""(?s)(["']).*?(?<!\\)\1""", '""', content)


def _brace_block_body(content: str, open_brace_index: int) -> str:
    depth = 0
    body_start = open_brace_index + 1
    for index in range(open_brace_index, len(content)):
        char = content[index]
        if char == "{":
            depth += 1
            continue
        if char != "}":
            continue
        depth -= 1
        if depth == 0:
            return content[body_start:index]
    return ""


def _extract_plugin_ids(content: str) -> set[str]:
    plugins: set[str] = set()

    for block_match in _PLUGIN_BLOCK_RE.finditer(content):
        statements = block_match.group("body").replace(";", "\n").splitlines()
        for statement in statements:
            plugin_match = _PLUGIN_ID_RE.match(statement)
            if plugin_match:
                plugins.add(plugin_match.group("id"))
                continue
            if _KOTLIN_DSL_JAVA_PLUGIN_RE.match(statement):
                plugins.add(statement.strip(" `"))

    for line in content.splitlines():
        apply_match = _APPLY_PLUGIN_RE.match(line)
        if apply_match:
            plugins.add(apply_match.group("id"))

    return plugins


def _read_gradle_files(workspace_dir: str) -> list[str]:
    workspace = Path(workspace_dir)
    if not workspace.is_dir():
        return []

    contents: list[str] = []
    for root, dirs, files in os.walk(workspace):
        dirs[:] = [
            directory for directory in dirs if directory not in _SKIPPED_DIRS
        ]
        for filename in files:
            if filename not in _GRADLE_FILENAMES:
                continue
            path = Path(root) / filename
            contents.append(path.read_text(encoding="utf-8", errors="ignore"))
    return contents


def _extract_product_flavor_names(content: str) -> list[str]:
    """Extract Android product flavor names from a Gradle build file."""
    gradle = _strip_gradle_comments(content)
    names: list[str] = []
    ignored = {
        "dimension",
        "resvalue",
        "buildconfigfield",
        "manifestplaceholders",
    }
    for match in _PRODUCT_FLAVORS_RE.finditer(gradle):
        open_brace = gradle.find("{", match.start())
        if open_brace < 0:
            continue
        body = _brace_block_body(gradle, open_brace)
        for create_match in _FLAVOR_CREATE_RE.finditer(body):
            name = create_match.group("name")
            if re.match(r"^[A-Za-z][A-Za-z0-9_]*$", name) and name not in names:
                names.append(name)
        for flavor_match in _FLAVOR_DECL_RE.finditer(body):
            name = flavor_match.group("name")
            if name.lower() in ignored:
                continue
            if name not in names:
                names.append(name)
    return names


def classify_gradle_project(workspace_dir: str) -> str:
    """Return android, mixed, java, or unknown for a Gradle workspace."""

    has_android = False
    has_java = False

    for content in _read_gradle_files(workspace_dir):
        gradle = _strip_gradle_comments(content)
        plugins = _extract_plugin_ids(gradle)

        has_android = has_android or any(
            marker in plugins for marker in ANDROID_MARKERS[:2]
        )
        has_android = (
            has_android
            or _ANDROID_BLOCK_RE.search(_strip_gradle_strings(gradle))
            is not None
        )
        has_java = has_java or any(
            marker in plugins for marker in JAVA_MARKERS
        )

    if has_android and has_java:
        return "mixed"
    if has_android:
        return "android"
    if has_java:
        return "java"
    return "unknown"


def gradle_flavor_configuration_candidates(workspace_dir: str) -> list[str]:
    """Return Android flavor-aware dependency configurations."""
    flavors: list[str] = []
    for content in _read_gradle_files(workspace_dir):
        for flavor in _extract_product_flavor_names(content):
            if flavor not in flavors:
                flavors.append(flavor)

    candidates: list[str] = []
    suffixes = (
        "DebugRuntimeClasspath",
        "ReleaseRuntimeClasspath",
        "DebugCompileClasspath",
        "ReleaseCompileClasspath",
    )
    for flavor in flavors:
        prefix = flavor[:1].lower() + flavor[1:]
        candidates.extend(f"{prefix}{suffix}" for suffix in suffixes)
    return _dedupe_ordered(candidates)


def configuration_candidates(
    mode: str | None,
    project_type: str,
) -> list[str]:
    """Return Gradle configuration names to try for the selected mode."""

    normalized_mode = (mode or "auto").strip().lower()
    normalized_type = (project_type or "unknown").strip().lower()

    if normalized_mode not in {"auto", "android", "java"}:
        custom = [
            candidate.strip()
            for candidate in (mode or "").split(",")
            if candidate.strip()
        ]
        return custom or ["runtimeClasspath"]

    if normalized_mode == "android" or (
        normalized_mode == "auto" and normalized_type in {"android", "mixed"}
    ):
        return [
            "debugRuntimeClasspath",
            "releaseRuntimeClasspath",
            "debugCompileClasspath",
            "releaseCompileClasspath",
            "runtimeClasspath",
        ]

    if normalized_mode == "java" or normalized_mode == "auto":
        return ["runtimeClasspath", "compileClasspath", "testRuntimeClasspath"]

    return ["runtimeClasspath"]


def parse_gradle_modules(workspace_dir: str) -> list[str]:
    """Parse included Gradle module paths from root settings files."""

    workspace = Path(workspace_dir)
    seen: set[str] = set()
    modules: list[str] = []

    for filename in ("settings.gradle", "settings.gradle.kts"):
        settings_file = workspace / filename
        if not settings_file.is_file():
            continue
        content = _strip_gradle_comments(
            settings_file.read_text(encoding="utf-8", errors="ignore")
        )
        for include_match in _INCLUDE_RE.finditer(content):
            include_args = (
                include_match.group("paren") or include_match.group("plain")
            )
            for module_match in _QUOTED_MODULE_RE.finditer(include_args):
                module = module_match.group(1)
                if not module.startswith(":"):
                    module = f":{module}"
                if module in seen:
                    continue
                seen.add(module)
                modules.append(module)

    return modules


def _module_build_files(workspace_dir: str, module: str) -> list[Path]:
    """Return build files for a Gradle module path such as ``:app:mobile``."""
    rel = module.strip(":").replace(":", os.sep)
    module_dir = Path(workspace_dir) / rel if rel else Path(workspace_dir)
    return [
        module_dir / "build.gradle",
        module_dir / "build.gradle.kts",
    ]


def gradle_modules_with_plugins(
    workspace_dir: str,
    modules: list[str] | None = None,
    *,
    plugin_ids: set[str] | None = None,
) -> list[str]:
    """Return included modules whose build files apply any requested plugin."""
    requested = plugin_ids or set()
    matched: list[str] = []
    for module in modules or parse_gradle_modules(workspace_dir):
        for build_file in _module_build_files(workspace_dir, module):
            if not build_file.is_file():
                continue
            content = build_file.read_text(encoding="utf-8", errors="ignore")
            gradle = _strip_gradle_comments(content)
            plugins = _extract_plugin_ids(gradle)
            if requested and plugins.intersection(requested):
                matched.append(module)
                break
            if not requested and plugins:
                matched.append(module)
                break
    return matched


def gradle_dependency_tasks(
    workspace_dir: str,
    project_type: str,
) -> list[str]:
    """Return Gradle dependencies tasks in a safe order for this project.

    Android root projects are often pure aggregators without Android-specific
    configurations. For those projects, keep module-qualified tasks first,
    then run root ``dependencies`` as a recall supplement. Root is deliberately
    last because Android aggregators can fail during configuration while direct
    module tasks still succeed.
    """
    modules = parse_gradle_modules(workspace_dir)
    normalized_type = (project_type or "unknown").strip().lower()

    if normalized_type in {"android", "mixed"}:
        app_modules = gradle_modules_with_plugins(
            workspace_dir,
            modules,
            plugin_ids=ANDROID_APPLICATION_PLUGINS,
        )
        android_modules = gradle_modules_with_plugins(
            workspace_dir,
            modules,
            plugin_ids=ANDROID_PLUGINS,
        )
        app_module_set = set(app_modules)
        library_modules = [
            module
            for module in android_modules
            if module not in app_module_set
        ]
        app_like_modules = [
            module for module in modules
            if any(
                keyword in module.lower()
                for keyword in _APP_LIKE_MODULE_KEYWORDS
            )
        ]
        library_module_set = set(library_modules)
        app_like_module_set = set(app_like_modules)
        remaining_modules = [
            module for module in modules
            if module not in app_module_set
            and module not in library_module_set
            and module not in app_like_module_set
        ]
        ordered_modules = (
            app_modules
            + library_modules
            + app_like_modules
            + remaining_modules
        )
        targets = _limit_modules(_dedupe_ordered(ordered_modules))
        if targets:
            return [f"{module}:dependencies" for module in targets] + [
                "dependencies"
            ]

    app_modules = [
        module for module in modules
        if any(
            keyword in module.lower()
            for keyword in _APP_LIKE_MODULE_KEYWORDS
        )
    ]
    targets = _limit_modules(_dedupe_ordered(app_modules + modules))
    return ["dependencies"] + [f"{module}:dependencies" for module in targets]
