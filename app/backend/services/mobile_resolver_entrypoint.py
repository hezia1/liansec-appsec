"""Entrypoint helpers for the isolated mobile resolver container."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping


SCHEMA_VERSION = 1
RUNTIME = "linux_container"
PROJECT_RESOLVE = "project_resolve"
CREDENTIAL_PHASE = "credentialed_metadata"

_CREDENTIAL_KEYS = {
    "COCOAPODS_TRUNK_TOKEN",
    "GIT_ASKPASS",
    "GIT_CONFIG_GLOBAL",
    "NETRC",
    "NETRC_FILE",
    "OHPM_HOME",
}
_SAFE_PROXY_KEYS = {
    "ALL_PROXY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "all_proxy",
    "http_proxy",
    "https_proxy",
    "no_proxy",
}
_UNSAFE_SCRIPT_FILES = {
    "Package.swift",
    "Podfile",
    "oh-package.json5",
    "build-profile.json5",
    "hvigorfile.ts",
    "hvigorfile.js",
}
_EVIDENCE_FILES = {
    "Package.resolved": "lockfile",
    "Podfile.lock": "lockfile",
    "oh-package-lock.json5": "lockfile",
    "Package.swift": "manifest",
    "Podfile": "manifest",
    "oh-package.json5": "manifest",
    "Cartfile.resolved": "lockfile",
    "build-profile.json5": "manifest",
}


def write_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def empty_report(status: str, reason: str = "") -> dict[str, Any]:
    partial_reasons = [reason] if reason else []
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "resolver_runtime": RUNTIME,
        "ecosystems": [],
        "components": [],
        "edges": [],
        "generated_files": [],
        "commands": [],
        "partial_reasons": partial_reasons,
    }


def redact_tail(text: str, secrets: set[str]) -> str:
    redacted = text
    for secret in sorted(secrets, key=len, reverse=True):
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def build_allowed_commands(
    source: Path,
    credential_env: Mapping[str, str] | None = None,
    phase: str = PROJECT_RESOLVE,
) -> list[list[str]]:
    """Build command arrays allowed by the current resolver phase."""

    if phase == PROJECT_RESOLVE:
        credential_env = {}

    if phase == CREDENTIAL_PHASE:
        return [
            ["pod", "--version"],
            ["git", "--version"],
            ["ohpm", "--version"],
        ]

    commands: list[list[str]] = []
    if (source / "Package.swift").exists():
        commands.append(["swift", "package", "resolve"])
        commands.append(["swift", "package", "show-dependencies", "--format", "json"])
    if (source / "Podfile").exists() and not credential_env:
        commands.append(["pod", "install", "--no-integrate"])
    if (source / "oh-package.json5").exists() and not credential_env:
        commands.append(["ohpm", "install", "--ignore-scripts"])
    return commands


def run_resolver(
    source: Path,
    output: Path,
    credential_env: Mapping[str, str] | None = None,
    phase: str = PROJECT_RESOLVE,
    prior_report: Path | None = None,
) -> dict[str, Any]:
    source = Path(source)
    output = Path(output)
    credential_env = {
        key: value for key, value in (credential_env or {}).items() if value
    }

    report = _load_prior_report(prior_report) if phase == PROJECT_RESOLVE else None
    if report is None:
        report = empty_report("static_partial")

    try:
        if _credentialed_project_scripts_are_blocked(source, credential_env, phase):
            _append_unique(
                report["partial_reasons"],
                "resolver_credentials_with_scripts_blocked_static_fallback_used",
            )

        _merge_carthage_lock(source, report)
        for command in build_allowed_commands(source, credential_env, phase):
            _record_command(report, command, source, credential_env, phase)
        _merge_static_dependency_evidence(source, report)

        _finalize_status(report)
        write_report(output, report)
        return report
    except Exception as exc:
        fallback = empty_report("unavailable", "resolver_entrypoint_failed_static_fallback_used")
        fallback["partial_reasons"].append(type(exc).__name__)
        write_report(output, fallback)
        return fallback


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run mobile resolver entrypoint")
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--phase",
        choices=[CREDENTIAL_PHASE, PROJECT_RESOLVE],
        default=PROJECT_RESOLVE,
    )
    parser.add_argument("--prior-report", type=Path)
    parser.add_argument("--request-json", type=Path)
    args = parser.parse_args(argv)

    credential_env = _credential_env_from_os(os.environ)
    run_resolver(
        source=args.source,
        output=args.output,
        credential_env=credential_env,
        phase=args.phase,
        prior_report=args.prior_report,
    )
    return 0


def _credential_env_from_os(environ: Mapping[str, str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in environ.items():
        if key in _CREDENTIAL_KEYS and value:
            result[key] = value
    return result


def _load_prior_report(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    report = empty_report(str(raw.get("status") or "resolver_partial"))
    for field in (
        "ecosystems",
        "components",
        "edges",
        "generated_files",
        "commands",
        "partial_reasons",
    ):
        values = raw.get(field)
        if isinstance(values, list):
            report[field] = list(values)
    return report


def _has_project_script_inputs(source: Path) -> bool:
    return any((source / filename).exists() for filename in _UNSAFE_SCRIPT_FILES)


def _credentialed_project_scripts_are_blocked(
    source: Path,
    credential_env: Mapping[str, str],
    phase: str,
) -> bool:
    return (
        phase == CREDENTIAL_PHASE
        and bool(credential_env)
        and _has_project_script_inputs(source)
    )


def _merge_carthage_lock(source: Path, report: dict[str, Any]) -> None:
    lockfile = source / "Cartfile.resolved"
    if not lockfile.is_file():
        return

    _append_unique(report["ecosystems"], "carthage")
    _append_unique(
        report["partial_reasons"],
        "macos_runner_required_for_full_resolve",
    )
    for line in lockfile.read_text(encoding="utf-8").splitlines():
        component = _carthage_component_from_line(line)
        if component is None:
            continue
        _append_component(report["components"], component)
        report["edges"].append(
            {
                "parent_purl": None,
                "child_purl": component["purl"],
                "depth": 0,
                "relation_source": "Cartfile.resolved",
                "child_resolved_by": "cartfile_resolved",
                "child_metadata_confidence": "medium",
                "child_version_source": "lockfile",
                "child_version_is_dynamic": False,
                "child_resolver_warnings": [
                    "macos_runner_required_for_full_resolve"
                ],
            }
        )


def _merge_static_dependency_evidence(source: Path, report: dict[str, Any]) -> None:
    try:
        from backend.services.mobile_dependency_parser import (
            parse_mobile_dependencies,
        )
    except Exception:
        _append_unique(
            report["partial_reasons"],
            "mobile_parser_unavailable_static_fallback_used",
        )
        return

    result = parse_mobile_dependencies(source)
    for component in result.components:
        _append_component(report["components"], _component_to_report(component))
        _append_unique(report["ecosystems"], component.ecosystem)
    for edge in result.edges:
        _append_edge(report["edges"], _edge_to_report(edge))
    for diagnostic in result.diagnostics:
        if diagnostic.ecosystem:
            _append_unique(report["ecosystems"], diagnostic.ecosystem)
        if diagnostic.partial_reason:
            _append_unique(report["partial_reasons"], diagnostic.partial_reason)

    _merge_evidence_files(source, report)


def _component_to_report(component: Any) -> dict[str, Any]:
    props = getattr(component, "properties", {}) or {}
    warnings = str(props.get("liansec:resolver_warnings") or "")
    return {
        "name": getattr(component, "name", ""),
        "version": getattr(component, "version", None),
        "purl": getattr(component, "purl", None),
        "ecosystem": getattr(component, "ecosystem", "mobile"),
        "package_type": getattr(component, "package_type", "library"),
        "scope": getattr(component, "scope", "required"),
        "licenses": list(getattr(component, "licenses", []) or []),
        "bom_ref": getattr(component, "bom_ref", None),
        "resolved_by": props.get("liansec:resolved_by", "mobile_dependency_parser"),
        "metadata_confidence": props.get("liansec:metadata_confidence", "medium"),
        "version_source": props.get("liansec:version_source", "resolver_report"),
        "license_source": props.get("liansec:license_source", "unavailable"),
        "license_confidence": props.get("liansec:license_confidence", "unknown"),
        "resolver_warnings": [
            warning for warning in warnings.split(",") if warning
        ],
    }


def _edge_to_report(edge: Any) -> dict[str, Any]:
    return {
        "parent_purl": getattr(edge, "parent_purl", None),
        "child_purl": getattr(edge, "child_purl", ""),
        "depth": getattr(edge, "depth", 0),
        "relation_source": getattr(edge, "relation_source", "mobile_parser"),
        "child_resolved_by": getattr(edge, "child_resolved_by", "mobile_parser"),
        "child_metadata_confidence": getattr(
            edge,
            "child_metadata_confidence",
            "medium",
        ),
        "child_version_source": getattr(edge, "child_version_source", "unknown"),
        "child_version_is_dynamic": getattr(
            edge,
            "child_version_is_dynamic",
            False,
        ),
        "child_resolver_warnings": list(
            getattr(edge, "child_resolver_warnings", []) or []
        ),
    }


def _merge_evidence_files(source: Path, report: dict[str, Any]) -> None:
    for relative_path, kind in _EVIDENCE_FILES.items():
        path = source / relative_path
        if not path.is_file():
            continue
        item = {
            "path": relative_path,
            "kind": kind,
            "sha256": _sha256_file(path),
        }
        if item not in report["generated_files"]:
            report["generated_files"].append(item)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _carthage_component_from_line(line: str) -> dict[str, Any] | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    try:
        parts = shlex.split(line)
    except ValueError:
        return None
    if len(parts) < 3:
        return None

    source_type, name, version = parts[0], parts[1], parts[2]
    if source_type == "github":
        purl = f"pkg:github/{name}@{version}"
    elif source_type == "git":
        purl = f"pkg:generic/{name}@{version}"
    else:
        purl = f"pkg:carthage/{name}@{version}"

    return {
        "name": name,
        "version": version,
        "purl": purl,
        "ecosystem": "carthage",
        "package_type": "library",
        "scope": "direct",
        "licenses": [],
        "resolved_by": "cartfile_resolved",
        "metadata_confidence": "medium",
        "version_source": "lockfile",
        "license_source": "unavailable",
        "license_confidence": "unknown",
        "resolver_warnings": ["macos_runner_required_for_full_resolve"],
    }


def _record_command(
    report: dict[str, Any],
    command: list[str],
    source: Path,
    credential_env: Mapping[str, str],
    phase: str,
) -> None:
    executable = shutil.which(command[0])
    if executable is None:
        report["commands"].append(
            {
                "command": command,
                "phase": phase,
                "skipped": True,
                "reason": "tool_unavailable_static_fallback_used",
            }
        )
        _append_unique(
            report["partial_reasons"],
            "tool_unavailable_static_fallback_used",
        )
        return

    env = _safe_command_env(credential_env, phase)
    completed = subprocess.run(
        command,
        cwd=source,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    secrets = set(credential_env.values())
    report["commands"].append(
        {
            "command": command,
            "phase": phase,
            "exit_code": completed.returncode,
            "stdout_tail": redact_tail(completed.stdout[-1000:], secrets),
            "stderr_tail": redact_tail(completed.stderr[-1000:], secrets),
        }
    )
    if completed.returncode != 0:
        _append_unique(
            report["partial_reasons"],
            "resolver_command_failed_static_fallback_used",
        )
        return

    if command[:4] == ["swift", "package", "show-dependencies", "--format"]:
        _merge_swiftpm_show_dependencies(report, completed.stdout)


def _safe_command_env(
    credential_env: Mapping[str, str],
    phase: str,
) -> dict[str, str]:
    env = {
        "HOME": _safe_non_credential_value(os.environ.get("HOME"), "/tmp"),
        "PATH": _path_without_credential_entries(os.environ.get("PATH", "")),
        "LANG": _safe_non_credential_value(os.environ.get("LANG"), "C.UTF-8"),
    }
    env.update(_safe_proxy_env_from_os(os.environ))
    if phase == CREDENTIAL_PHASE:
        env.update(
            {
                key: value
                for key, value in credential_env.items()
                if key in _CREDENTIAL_KEYS and value
            }
        )
    return env


def _safe_proxy_env_from_os(environ: Mapping[str, str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in environ.items():
        if _is_safe_proxy_key(key) and value and "/creds" not in value:
            result[key] = value
    return result


def _is_safe_proxy_key(key: str) -> bool:
    return (
        key in _SAFE_PROXY_KEYS
        or key == "GIT_CONFIG_COUNT"
        or key.startswith("GIT_CONFIG_KEY_")
        or key.startswith("GIT_CONFIG_VALUE_")
    )


def _safe_non_credential_value(value: str | None, fallback: str) -> str:
    if not value or "/creds" in value:
        return fallback
    return value


def _path_without_credential_entries(value: str) -> str:
    return os.pathsep.join(
        entry for entry in value.split(os.pathsep) if "/creds" not in entry
    )


def _append_component(components: list[Any], component: dict[str, Any]) -> None:
    purl = component.get("purl")
    if purl and any(existing.get("purl") == purl for existing in components if isinstance(existing, dict)):
        return
    components.append(component)


def _append_edge(edges: list[Any], edge: dict[str, Any]) -> None:
    key = (
        edge.get("parent_purl"),
        edge.get("child_purl"),
        edge.get("relation_source"),
    )
    if any(
        isinstance(existing, dict)
        and (
            existing.get("parent_purl"),
            existing.get("child_purl"),
            existing.get("relation_source"),
        ) == key
        for existing in edges
    ):
        return
    edges.append(edge)


def _merge_swiftpm_show_dependencies(
    report: dict[str, Any],
    stdout: str,
) -> None:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        _append_unique(
            report["partial_reasons"],
            "swiftpm_show_dependencies_parse_failed_static_fallback_used",
        )
        return
    if not isinstance(payload, (dict, list)):
        return

    def walk(node: Mapping[str, Any], parent_purl: str | None, depth: int) -> None:
        for child in _swiftpm_child_nodes(node):
            name = _swiftpm_node_name(child)
            version = _swiftpm_node_version(child)
            if not name or not version:
                continue
            child_purl = _swiftpm_purl(name, version)
            _append_component(
                report["components"],
                {
                    "name": name,
                    "version": version,
                    "purl": child_purl,
                    "ecosystem": "swiftpm",
                    "package_type": "library",
                    "scope": "required",
                    "licenses": [],
                    "bom_ref": None,
                    "resolved_by": "swiftpm_show_dependencies",
                    "metadata_confidence": "high",
                    "version_source": "swiftpm_show_dependencies",
                    "license_source": "unavailable",
                    "license_confidence": "unknown",
                    "resolver_warnings": [],
                },
            )
            _append_unique(report["ecosystems"], "swiftpm")
            _append_edge(
                report["edges"],
                {
                    "parent_purl": parent_purl,
                    "child_purl": child_purl,
                    "depth": depth,
                    "relation_source": "swiftpm_show_dependencies",
                    "child_resolved_by": "swiftpm_show_dependencies",
                    "child_metadata_confidence": "high",
                    "child_version_source": "swiftpm_show_dependencies",
                    "child_version_is_dynamic": False,
                    "child_resolver_warnings": [],
                },
            )
            walk(child, child_purl, depth + 1)

    if isinstance(payload, list):
        walk({"dependencies": payload}, None, 0)
    else:
        walk(payload, None, 0)


def _swiftpm_child_nodes(node: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    children = node.get("dependencies")
    if not isinstance(children, list):
        return []
    return [child for child in children if isinstance(child, dict)]


def _swiftpm_node_name(node: Mapping[str, Any]) -> str:
    return str(node.get("identity") or node.get("name") or "").strip()


def _swiftpm_node_version(node: Mapping[str, Any]) -> str:
    version = node.get("version")
    if version is None and isinstance(node.get("state"), dict):
        version = node["state"].get("version") or node["state"].get("revision")
    return str(version or "").strip()


def _swiftpm_purl(name: str, version: str) -> str:
    return f"pkg:swift/{_safe_purl_part(name)}@{_safe_purl_part(version)}"


def _safe_purl_part(value: str) -> str:
    from urllib.parse import quote

    return quote(value.strip(), safe="./_-")


def _append_unique(values: list[Any], value: Any) -> None:
    if value not in values:
        values.append(value)


def _finalize_status(report: dict[str, Any]) -> None:
    if "carthage" in report["ecosystems"]:
        report["status"] = "macos_runner_required"
    elif report["components"] or report["edges"]:
        report["status"] = "resolver_partial"
    elif report["partial_reasons"]:
        report["status"] = report.get("status") or "static_partial"
    else:
        report["status"] = "static_partial"


if __name__ == "__main__":
    sys.exit(main())
