"""Path exclusion helpers for Agent Scan source workspaces."""

from __future__ import annotations

import fnmatch
import re
from typing import Any

DEFAULT_AGENT_SCAN_PATH_EXCLUDES: tuple[str, ...] = (
    "**/test/**",
    "**/tests/**",
    "**/smoke/**",
)

HIGH_RISK_RUNTIME_CATEGORIES: set[str] = {
    "honeypot_exfil",
    "reverse_shell",
    "tunnel",
    "persistence",
    "env_access",
    "credential_access",
    "system_credential_access",
    "sensitive_file_read",
    "sensitive_file_write",
    "workspace_escape",
    "host_escape",
}

HIGH_RISK_RUNTIME_TAGS: set[str] = {
    "SANDBOX_HONEYPOT_EXFIL",
    "SANDBOX_REVERSE_SHELL",
    "SANDBOX_TUNNEL",
    "SANDBOX_PERSISTENCE",
    "SANDBOX_ENV_ACCESS",
    "SANDBOX_CREDENTIAL_ACCESS",
    "SANDBOX_SYSTEM_CREDENTIAL_ACCESS",
    "SANDBOX_SENSITIVE_FILE_READ",
    "SANDBOX_SENSITIVE_FILE_WRITE",
    "SANDBOX_WORKSPACE_ESCAPE",
    "SANDBOX_HOST_ESCAPE",
}
_STRUCTURED_PATH_FIELD_NAMES = {
    "file",
    "filename",
    "file_name",
    "file_path",
    "filepath",
    "location",
    "path",
    "source_file",
    "source_path",
}


def normalize_repo_path(value: object | None) -> str:
    original = str(value or "").strip()
    text = original.replace("\\", "/").strip()
    if "\x00" in text:
        raise ValueError("path contains NUL byte")
    if re.match(r"^[A-Za-z]:/", text):
        raise ValueError("path must be relative")
    while text.startswith("./"):
        text = text[2:]
    text = re.sub(r"/+", "/", text).strip("/")
    parts = [part for part in text.split("/") if part]
    if not parts:
        return ""
    if str(value or "").replace("\\", "/").startswith("/"):
        raise ValueError("path must be relative")
    if any(part == ".." for part in parts):
        raise ValueError("path must not contain traversal")
    return "/".join(parts)


def normalize_path_exclude_patterns(value: object | None) -> list[str]:
    if value is None:
        return list(DEFAULT_AGENT_SCAN_PATH_EXCLUDES)
    if isinstance(value, str):
        raw_items = [line.strip() for line in value.splitlines()]
    elif isinstance(value, (list, tuple)):
        raw_items = [str(item).strip() for item in value]
    else:
        raise ValueError("path_exclude_patterns must be a list or newline string")

    patterns: list[str] = []
    seen: set[str] = set()
    for raw in raw_items:
        if not raw:
            raise ValueError("path_exclude_patterns must not contain empty values")
        normalized = normalize_repo_path(raw)
        if not normalized:
            raise ValueError("path_exclude_patterns must not contain empty values")
        if normalized not in seen:
            seen.add(normalized)
            patterns.append(normalized)
    return patterns


def _pattern_variants(pattern: str) -> list[str]:
    normalized = normalize_repo_path(pattern)
    variants = [normalized]
    if normalized.startswith("**/"):
        variants.append(normalized[3:])
    if normalized.endswith("/**"):
        variants.append(normalized[:-3])
    return list(dict.fromkeys(variants))


def path_is_excluded(
    rel_path: object | None,
    patterns: list[str] | tuple[str, ...],
) -> bool:
    try:
        normalized_path = normalize_repo_path(rel_path)
    except ValueError:
        return False
    if not normalized_path:
        return False
    for pattern in patterns:
        for variant in _pattern_variants(str(pattern)):
            if fnmatch.fnmatchcase(normalized_path, variant):
                return True
            if variant.endswith("/**"):
                directory = variant[:-3]
                if normalized_path == directory or normalized_path.startswith(
                    f"{directory}/"
                ):
                    return True
    return False


def _runtime_category(finding: dict[str, Any]) -> str:
    evidence = finding.get("sandbox_evidence")
    if not isinstance(evidence, dict):
        return ""
    behavior = evidence.get("behavior")
    if not isinstance(behavior, dict):
        return ""
    return str(behavior.get("category") or "").lower()


def _is_high_risk_runtime_finding(finding: dict[str, Any]) -> bool:
    risk_tag = str(finding.get("risk_tag") or "").upper()
    if risk_tag in HIGH_RISK_RUNTIME_TAGS:
        return True
    return _runtime_category(finding) in HIGH_RISK_RUNTIME_CATEGORIES


def _coerce_path_candidate(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    return text.split(":", 1)[0].strip()


def _structured_raw_json_candidates(value: Any) -> list[str]:
    if isinstance(value, dict):
        candidates: list[str] = []
        for key, item in value.items():
            normalized_key = str(key or "").strip().lower()
            if normalized_key in _STRUCTURED_PATH_FIELD_NAMES and item:
                candidate = _coerce_path_candidate(item)
                if candidate:
                    candidates.append(candidate)
            elif isinstance(item, (dict, list)):
                candidates.extend(_structured_raw_json_candidates(item))
        return candidates
    if isinstance(value, list):
        candidates: list[str] = []
        for item in value:
            candidates.extend(_structured_raw_json_candidates(item))
        return candidates
    return []


def _path_candidates_from_finding(finding: dict[str, Any]) -> list[str]:
    candidates: list[str] = []
    for key in ("file_path", "path", "location"):
        value = finding.get(key)
        if value:
            candidates.append(_coerce_path_candidate(value))
    raw_json = finding.get("raw_json")
    candidates.extend(_structured_raw_json_candidates(raw_json))
    return [candidate for candidate in candidates if candidate]


def _normalized_unique_paths(paths: list[str] | None) -> list[str]:
    normalized_paths: list[str] = []
    for path in paths or []:
        try:
            normalized = normalize_repo_path(path)
        except ValueError:
            continue
        if normalized and normalized not in normalized_paths:
            normalized_paths.append(normalized)
    return normalized_paths


def finding_matches_excluded_path(
    finding: dict,
    patterns: list[str] | tuple[str, ...],
    *,
    preserve_high_risk_runtime: bool = False,
) -> bool:
    if preserve_high_risk_runtime and _is_high_risk_runtime_finding(finding):
        return False
    return any(
        path_is_excluded(candidate, patterns)
        for candidate in _path_candidates_from_finding(finding)
    )


def split_excluded_findings(
    findings: list[dict],
    patterns: list[str] | tuple[str, ...],
    *,
    preserve_high_risk_runtime: bool = False,
) -> tuple[list[dict], list[dict]]:
    kept: list[dict] = []
    excluded: list[dict] = []
    for finding in findings:
        if finding_matches_excluded_path(
            finding,
            patterns,
            preserve_high_risk_runtime=preserve_high_risk_runtime,
        ):
            excluded.append(finding)
        else:
            kept.append(finding)
    return kept, excluded


def path_scope_summary(
    enabled: bool,
    patterns: list[str] | tuple[str, ...],
    excluded_findings: list[dict],
    skipped_paths: list[str] | None = None,
) -> dict:
    normalized_skipped_paths = _normalized_unique_paths(skipped_paths)
    sample_paths = list(normalized_skipped_paths[:10])
    for finding in excluded_findings:
        for candidate in _path_candidates_from_finding(finding):
            try:
                normalized = normalize_repo_path(candidate)
            except ValueError:
                continue
            if normalized and normalized not in sample_paths:
                sample_paths.append(normalized)
            if len(sample_paths) >= 10:
                break
        if len(sample_paths) >= 10:
            break
    return {
        "enabled": bool(enabled),
        "patterns": list(patterns),
        "excluded_findings": len(excluded_findings),
        "excluded_files": len(normalized_skipped_paths),
        "sample_paths": sample_paths,
    }
