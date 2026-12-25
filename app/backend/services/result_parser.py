"""Parse security scan results from Claude AI output."""

import json
import logging
import os
import re
from pathlib import Path
from typing import Optional


logger = logging.getLogger(__name__)


# --- Field name mappings for normalize_finding ---
_TITLE_KEYS = ("title", "vulnerability", "name", "type", "rule_id", "check_id")
_SEVERITY_KEYS = ("severity", "risk_level", "level", "risk")
_FILE_KEYS = ("file", "file_path", "path", "filename")
_LINE_KEYS = ("line", "line_number", "line_start", "start_line", "startLine")
_LINE_END_KEYS = ("line_end", "end_line", "endLine")
_DESC_KEYS = ("description", "details", "message", "summary", "attack_scenario")
_REC_KEYS = ("recommendation", "remediation", "fix", "suggestion", "mitigation")
_CWE_KEYS = ("cwe_id", "cwe", "cwe_number")
_CVE_KEYS = ("cve_id", "cve")
_PKG_KEYS = ("package_name", "package", "artifact", "dependency")


def _parse_line_number(val) -> Optional[int]:
    """Parse line_number from various formats: int, "76", "76-77", etc."""
    if val is None:
        return None
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if not s:
        return None
    # Handle range like "76-77" — take the first number
    match = re.match(r"(\d+)", s)
    return int(match.group(1)) if match else None


def _parse_line_end(val) -> Optional[int]:
    """Parse an end line from 77, "76-77", or similar values."""
    if val is None:
        return None
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if not s:
        return None
    matches = re.findall(r"\d+", s)
    if not matches:
        return None
    return int(matches[-1])


def _first_of(d: dict, keys: tuple, default=None):
    """Return the first non-empty value for any of the given keys."""
    for k in keys:
        v = d.get(k)
        if v is not None and v != "" and not isinstance(v, (dict, list)):
            return v
    return default


def _walk_nested_values(value, depth: int = 0):
    """Yield nested dict values with a small depth cap for malformed schemas."""
    if depth > 4:
        return
    if isinstance(value, dict):
        yield value
        for nested in value.values():
            yield from _walk_nested_values(nested, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_nested_values(item, depth + 1)


def _nested_first_of(d: dict, keys: tuple, default=None):
    """Return a field from top-level or common nested finding objects.

    Some generated skills incorrectly place first-class finding fields under
    objects such as ``location`` or ``evidence``. Prefer top-level fields, then
    search nested dicts so existing scans still normalize into DB rows.
    """
    direct = _first_of(d, keys)
    if direct is not None:
        return direct
    for nested in _walk_nested_values(d):
        if nested is d:
            continue
        value = _first_of(nested, keys)
        if value is not None:
            return value
    return default


def _nested_value_of(d: dict, key: str):
    """Return a top-level or nested value, including dict/list values."""
    if key in d and d.get(key) is not None:
        return d.get(key)
    for nested in _walk_nested_values(d):
        if nested is d:
            continue
        if key in nested and nested.get(key) is not None:
            return nested.get(key)
    return None


def _min_cwe_from_list(cwes: list) -> str | None:
    """从 CWE 列表中取编号最小的一个，格式化为 CWE-xxx。"""
    numbers = []
    for cwe in cwes:
        m = re.search(r"\d+", str(cwe))
        if m:
            numbers.append(int(m.group()))
    if not numbers:
        return None
    return f"CWE-{min(numbers)}"


def _extract_min_cwe(f: dict) -> str | None:
    """从 finding 中提取 CWE，返回编号最小的一个（稳定去重）。

    优先使用 cwe_ids 数组（新格式），回退旧格式 cwe_id/cwe/cwe_number。
    """
    # 优先: cwe_ids 数组（新格式）
    cwe_ids_val = f.get("cwe_ids")
    if not cwe_ids_val:
        for nested in _walk_nested_values(f):
            if nested is f:
                continue
            cwe_ids_val = nested.get("cwe_ids")
            if cwe_ids_val:
                break
    if isinstance(cwe_ids_val, list) and cwe_ids_val:
        return _min_cwe_from_list(cwe_ids_val)
    # 回退: 旧格式单字段
    raw = _nested_first_of(f, _CWE_KEYS)
    if raw is None:
        return None
    if isinstance(raw, list):
        return _min_cwe_from_list(raw) if raw else None
    if isinstance(raw, str):
        parts = [c.strip() for c in raw.replace("[", "").replace("]", "").replace('"', "").split(",")]
        return _min_cwe_from_list(parts)
    if isinstance(raw, int):
        return f"CWE-{raw}"
    return str(raw)


def normalize_finding(f: dict) -> dict:
    """Normalize a raw finding dict into a standard schema.

    Handles varying field names from AI and tool outputs.
    Guarantees title is never empty.
    """
    severity = str(_nested_first_of(f, _SEVERITY_KEYS) or "MEDIUM").upper()
    file_path = _first_of(f, _FILE_KEYS) or ""
    line_number = _first_of(f, _LINE_KEYS)
    line_end = _first_of(f, _LINE_END_KEYS)
    description = _nested_first_of(f, _DESC_KEYS) or ""

    # Handle "location": "file:line" format (from skill output)
    # Examples: "backend/main.py:90-97", "auth.py:66-67, 94", "config.py:59"
    location = f.get("location", "")
    if isinstance(location, dict):
        if not file_path:
            file_path = _nested_first_of(location, _FILE_KEYS) or ""
        if line_number is None:
            line_number = _nested_first_of(location, _LINE_KEYS)
        if line_end is None:
            line_end = _nested_first_of(location, _LINE_END_KEYS)
    elif location and ":" in str(location):
        location = str(location)
        parts = location.rsplit(":", 1)
        loc_file = parts[0].strip()
        loc_line = parts[1].strip()
        if not file_path:
            file_path = loc_file
        if line_number is None:
            line_number = loc_line  # _parse_line_number handles ranges
        if line_end is None:
            line_end = loc_line
    elif location and not file_path:
        file_path = location

    # Recover legacy nested locations only when they describe the same source file.
    nested_path = _nested_first_of(f, _FILE_KEYS)
    if not file_path or not nested_path or nested_path == file_path:
        file_path = file_path or nested_path or ""
        if line_number is None:
            line_number = _nested_first_of(f, _LINE_KEYS)
        if line_end is None:
            line_end = _nested_first_of(f, _LINE_END_KEYS)

    # Build title with fallback chain
    title = _nested_first_of(f, _TITLE_KEYS)
    if not title:
        if description:
            title = description[:100] + ("..." if len(description) > 100 else "")
        else:
            title = f"[{severity}] {file_path}:{line_number}" if file_path else f"[{severity}] Untitled finding"

    # Extract vulnerable code snippet
    vulnerable_code = _nested_first_of(
        f, ("vulnerable_code", "code_snippet", "code"),
    ) or ""

    # Collect extended analysis fields into raw_json for frontend display.
    # Merge with existing raw_json so worker/agent metadata is not lost when
    # the finding also carries canonical skill-creator fields.
    extended = {}
    existing_raw = f.get("raw_json")
    if isinstance(existing_raw, dict):
        extended.update(existing_raw)
    elif isinstance(existing_raw, str):
        try:
            parsed_raw = json.loads(existing_raw)
            if isinstance(parsed_raw, dict):
                extended.update(parsed_raw)
        except json.JSONDecodeError:
            pass

    for key in (
        "data_flow",
        "reachability",
        "attack_scenario",
        "defense_analysis",
        "fix_strategy",
        "fix_code_example",
        "line_start",
        "line_end",
        "in_diff",
        "id",
        "related_locations",
    ):
        value = _nested_value_of(f, key)
        if value is not None:
            extended[key] = value
    raw_json = json.dumps(extended) if extended else existing_raw

    return {
        "source": f.get("source", "ai"),
        "title": title,
        "severity": severity,
        "file_path": file_path,
        "line_number": _parse_line_number(line_number),
        "line_end": _parse_line_end(line_end if line_end is not None else line_number),
        "description": description,
        "recommendation": _nested_first_of(f, _REC_KEYS) or "",
        "vulnerable_code": vulnerable_code,
        "cwe_id": _extract_min_cwe(f),
        "cve_id": _nested_first_of(f, _CVE_KEYS),
        "package_name": _nested_first_of(f, _PKG_KEYS),
        "raw_json": raw_json,
    }


def _split_multi_location(findings: list) -> list:
    """Split findings that contain multiple comma-separated file paths.

    AI sometimes merges multiple code locations into one finding despite
    instructions not to. This post-processing step splits them so each
    location gets its own finding with a unique fingerprint.
    """
    import copy
    result = []
    for f in findings:
        if not isinstance(f, dict):
            result.append(f)
            continue
        file_val = (
            f.get("file_path")
            or f.get("file")
            or f.get("path")
            or f.get("location")
            or ""
        )
        # Only split when the value clearly contains multiple paths
        # (has comma AND at least 2 occurrences of path separator or extension)
        if "," not in file_val:
            result.append(f)
            continue
        parts = [p.strip() for p in file_val.split(",") if p.strip()]
        # Heuristic: each part should look like a file path (contains / or .py/.ts etc)
        fileish = [p for p in parts if "/" in p or "." in p.split(":")[0]]
        if len(fileish) <= 1:
            result.append(f)
            continue
        # Split: one finding per location
        for part in fileish:
            split = copy.deepcopy(f)
            # Parse "file:line" from part
            if ":" in part:
                pfile, pline = part.rsplit(":", 1)
                split["file_path"] = pfile.strip()
                split["file"] = pfile.strip()
                split["path"] = pfile.strip()
                split["location"] = part
                try:
                    split["line"] = int(re.match(r"(\d+)", pline.strip()).group(1))
                    split["line_number"] = split["line"]
                    split["line_start"] = split["line"]
                    split["line_end"] = _parse_line_end(pline.strip()) or split["line"]
                except (AttributeError, ValueError):
                    pass
            else:
                split["file_path"] = part
                split["file"] = part
                split["path"] = part
                split["location"] = part
            result.append(split)
    return result


def split_raw_findings(findings: list[dict]) -> list[dict]:
    """Public wrapper for splitting raw findings by multi-location fields."""
    return _split_multi_location(findings)


def _path_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _safe_incremental_paths(workspace_dir: str) -> dict[str, Path] | None:
    """Return containment-checked incremental findings paths, or None if unsafe."""
    try:
        workspace_root = Path(workspace_dir).resolve(strict=True)
    except OSError as exc:
        logger.warning("Unable to resolve workspace for findings: %s", exc)
        return {}

    output_dir = workspace_root / "output"
    if output_dir.is_symlink():
        logger.warning(
            "Refusing to read findings from symlinked output dir: %s",
            output_dir,
        )
        return None
    if not output_dir.exists():
        return {}
    if not output_dir.is_dir():
        logger.warning(
            "Refusing to read findings: output is not a directory: %s",
            output_dir,
        )
        return None

    try:
        resolved_output = output_dir.resolve(strict=True)
    except OSError as exc:
        logger.warning("Unable to resolve output directory for findings: %s", exc)
        return None
    if not _path_within(resolved_output, workspace_root):
        logger.warning(
            "Refusing to read findings outside workspace output: %s",
            output_dir,
        )
        return None

    paths = {}
    for filename in ("findings.jsonl", "findings.json"):
        path = output_dir / filename
        if path.is_symlink():
            logger.warning("Refusing to read symlinked findings file: %s", path)
            return None
        if not path.exists():
            continue

        try:
            resolved_path = path.resolve(strict=True)
        except OSError as exc:
            logger.warning("Unable to resolve findings file %s: %s", path, exc)
            return None
        if not _path_within(resolved_path, workspace_root) or not _path_within(
            resolved_path,
            resolved_output,
        ):
            logger.warning(
                "Refusing to read findings outside workspace output: %s",
                path,
            )
            return None
        paths[filename] = resolved_path
    return paths


def _open_no_follow_read(path: Path, encoding: str):
    dir_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        dir_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        dir_flags |= os.O_NOFOLLOW

    dir_fd = os.open(path.parent, dir_flags)
    try:
        file_flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            file_flags |= os.O_NOFOLLOW
        fd = os.open(path.name, file_flags, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    return os.fdopen(fd, "r", encoding=encoding)


def _read_jsonl_findings(path: Path) -> list[dict]:
    """Read newline-delimited JSON findings from a file."""
    findings = []
    try:
        with _open_no_follow_read(path, encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError as exc:
                    logger.warning("Skipping corrupt JSONL line %s in %s: %s", line_no, path, exc)
                    continue
                if isinstance(item, dict):
                    findings.append(item)
    except OSError as exc:
        logger.warning("Unable to read JSONL findings from %s: %s", path, exc)
    return findings


def _read_json_array_findings(path: Path) -> list[dict]:
    """Read a JSON array of finding dicts from a file."""
    try:
        with _open_no_follow_read(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning("Unable to read JSON findings from %s: %s", path, exc)
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def _collect_raw_incremental_findings(workspace_dir: str) -> tuple[list[dict], bool]:
    """Collect file-first incremental findings from a workspace output directory."""
    paths = _safe_incremental_paths(workspace_dir)
    if paths is None:
        return [], False

    jsonl_path = paths.get("findings.jsonl")
    if jsonl_path:
        jsonl_findings = _read_jsonl_findings(jsonl_path)
        if jsonl_findings:
            return jsonl_findings, True

    json_path = paths.get("findings.json")
    if json_path:
        json_findings = _read_json_array_findings(json_path)
        if json_findings:
            return json_findings, True

    return [], False


def collect_sast_findings(workspace_dir: str, stdout: str) -> tuple[list[dict], bool]:
    """Union JSONL, JSON and final output without discarding distinct findings."""
    from backend.services.scanner import _dedup_key
    from backend.services.source_locations import resolve_finding_locations
    paths = _safe_incremental_paths(workspace_dir) or {}
    file_findings = []
    if paths.get("findings.jsonl"):
        file_findings.extend(_read_jsonl_findings(paths["findings.jsonl"]))
    if paths.get("findings.json"):
        file_findings.extend(_read_json_array_findings(paths["findings.json"]))
    merged = {}
    sources = [*file_findings, *(parse_findings(stdout, split_locations=False).get("findings", []) if stdout.strip() else [])]
    from backend.services.sast_finding_contract import canonicalize_finding
    for finding in resolve_finding_locations(sources, workspace_dir):
        finding = canonicalize_finding(finding)
        key = _dedup_key(finding)
        # A compact final response may truncate a title already persisted in
        # JSONL. Merge only an unambiguous prefix at the exact same identity.
        title = key[1] or ''
        if title.endswith(('…', '...')):
            prefix = title.rstrip('.…')
            matches = [old for old in merged if len(prefix) >= 20
                       and old[:1] + old[2:] == key[:1] + key[2:]
                       and (old[1] or '').startswith(prefix)
                       and not (old[1] or '').endswith(('…', '...'))]
            if len(matches) == 1:
                key = matches[0]
        if key not in merged:
            merged[key] = finding
        else:
            merged[key] = {**finding, **{k: v for k, v in merged[key].items() if v not in (None, "", [], {})}}
    return list(merged.values()), bool(file_findings)


def collect_agent_findings(workspace_dir: str, stdout: str) -> tuple[list[dict], bool]:
    """Collect Agent findings while preserving Agent-specific raw fields."""
    findings, from_file = _collect_raw_incremental_findings(workspace_dir)
    if not from_file:
        findings = parse_findings(stdout).get("findings", [])

    agent_findings = split_raw_findings(findings)
    for finding in agent_findings:
        if not isinstance(finding, dict):
            continue
        finding["source"] = "ai"
        finding.setdefault("category", "AI Semantic Analysis")
        finding.setdefault("risk_tag", "AI_SEMANTIC")
        if finding.get("evidence") and not finding.get("matched_text"):
            finding["matched_text"] = finding["evidence"]

    return agent_findings, from_file


def parse_findings(text: str, *, split_locations: bool = True) -> dict:
    """Extract findings from Claude's response text.

    Returns:
        dict with keys: findings (list), summary (dict), raw_length (int),
        and optionally truncated (bool) if findings were recovered from
        truncated JSON output.
    """
    truncated = False
    findings = _extract_json_findings(text)

    if findings is None:
        # Strategy 1-2 failed, try detecting truncated JSON directly
        findings, truncated = _extract_truncated_findings(text)

    if findings is not None:
        if split_locations:
            findings = _split_multi_location(findings)
        result = {
            "findings": findings,
            "summary": _summarize(findings),
            "raw_length": len(text),
        }
        if truncated:
            result["truncated"] = True
        return result

    return {
        "findings": [],
        "summary": {"total": 0},
        "raw_text": text[:2000] if len(text) > 2000 else text,
        "raw_length": len(text),
    }


def _is_template_findings(findings: list) -> bool:
    """Check if findings look like a template/example rather than real results.

    Template indicators:
    - severity contains "|" (e.g. "CRITICAL|HIGH|MEDIUM|LOW")
    - title is a placeholder like "漏洞类型"
    - description is a placeholder like "详细描述..."
    """
    if not findings:
        return True
    for f in findings:
        if not isinstance(f, dict):
            return False
        sev = str(f.get("severity", ""))
        title = str(f.get("title", f.get("type", "")))
        desc = str(f.get("description", ""))
        # Pipe-separated severity = template placeholder
        if "|" in sev:
            return True
        # Generic placeholder titles
        if title in ("漏洞类型", "vulnerability_type", "Finding Title", "Example"):
            return True
        # Placeholder descriptions
        if desc.rstrip(".。") in ("详细描述", "description", "详细描述漏洞"):
            return True
    return False


def _sanitize_json_text(text: str) -> str:
    """Fix common JSON issues from AI output.

    1. Replace smart/curly quotes ("" '') with escaped straight quotes
    2. Fix unescaped double quotes inside JSON string values
       (e.g., AI writes Chinese quoted terms like 设置为"可见" inside a JSON string)
    """
    # Phase 1: smart quotes
    text = (
        text
        .replace("\u201c", '\\"')  # "
        .replace("\u201d", '\\"')  # "
        .replace("\u2018", "'")    # '
        .replace("\u2019", "'")    # '
    )

    # Phase 2: fix unescaped quotes inside JSON string values.
    # Walk through character-by-character, tracking whether we're inside a string.
    # When inside a string, if we see " that isn't the real string terminator
    # (i.e., it's not followed by a JSON structural char like , : ] } or whitespace+key),
    # escape it.
    result = []
    i = 0
    in_string = False
    n = len(text)
    while i < n:
        c = text[i]
        if not in_string:
            result.append(c)
            if c == '"':
                in_string = True
        else:
            if c == '\\':
                # Escaped char — copy both
                result.append(c)
                if i + 1 < n:
                    i += 1
                    result.append(text[i])
            elif c == '"':
                # Is this the real end of the string?
                # Look ahead: skip whitespace, then expect , : ] } or end
                j = i + 1
                while j < n and text[j] in ' \t':
                    j += 1
                if j >= n or text[j] in ',}]\n\r:':
                    # Real string terminator
                    result.append(c)
                    in_string = False
                else:
                    # Unescaped quote inside string value — escape it
                    result.append('\\"')
            else:
                result.append(c)
        i += 1
    return ''.join(result)


def _try_parse_json(text: str):
    """Try json.loads, falling back to sanitized version on failure."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(_sanitize_json_text(text))


def _extract_json_findings(text: str) -> Optional[list]:
    """Try to extract findings array from JSON code blocks.

    Iterates ALL blocks and picks the last valid, non-template one,
    because skill output often includes a template block before real findings.
    """
    import logging
    _logger = logging.getLogger(__name__)

    # Strategy 1: Complete ```json ... ``` blocks
    json_blocks = re.findall(r"```json\s*\n(.*?)\n\s*```", text, re.DOTALL)
    _logger.info(f"Strategy 1: found {len(json_blocks)} complete json blocks")

    best_findings = None
    for i, block in enumerate(json_blocks):
        try:
            data = _try_parse_json(block)
            findings = None
            if isinstance(data, list):
                findings = data
            elif isinstance(data, dict):
                # Support multiple key names: findings, vulnerabilities, results, issues
                for key in ("findings", "vulnerabilities", "results", "issues"):
                    if key in data and isinstance(data[key], list):
                        findings = data[key]
                        break
            is_template = _is_template_findings(findings) if findings is not None else None
            _logger.info(f"  Block {i}: parsed OK, findings={len(findings) if findings else None}, is_template={is_template}")
            if findings is not None and not is_template:
                best_findings = findings
        except json.JSONDecodeError as e:
            _logger.warning(f"  Block {i}: JSON parse error: {e}")
            continue

    if best_findings is not None:
        return best_findings

    # Strategy 2: Try parsing the whole text as JSON
    _logger.info("Strategy 2: trying whole text as JSON")
    try:
        data = _try_parse_json(text)
        if isinstance(data, list) and not _is_template_findings(data):
            return data
        if isinstance(data, dict):
            for key in ("findings", "vulnerabilities", "results", "issues"):
                if key in data and isinstance(data[key], list):
                    findings = data[key]
                    if not _is_template_findings(findings):
                        return findings
    except (json.JSONDecodeError, ValueError) as e:
        _logger.info(f"  Whole text not valid JSON: {str(e)[:100]}")

    return None


def _extract_truncated_findings(text: str) -> tuple[Optional[list], bool]:
    """Strategy 3: recover findings from truncated JSON output.

    Returns (findings, truncated) where truncated=True indicates partial recovery.
    """
    import logging
    _logger = logging.getLogger(__name__)

    truncated_matches = list(re.finditer(r"```json\s*\n", text))
    _logger.info(f"Strategy 3: found {len(truncated_matches)} truncated json blocks")
    for match in reversed(truncated_matches):
        raw = text[match.end():].rstrip("`\n\r\t ")
        _logger.info(f"  Trying truncated block at pos {match.start()}, raw length={len(raw)}, ends with: ...{raw[-50:]}")
        findings = _recover_truncated_json(raw)
        if findings and not _is_template_findings(findings):
            _logger.info(f"  Recovered {len(findings)} findings from truncated block")
            return findings, True
        elif findings:
            _logger.info(f"  Recovered {len(findings)} findings but detected as template")
        else:
            _logger.info(f"  Recovery failed")

    truncated_match = re.search(r'(\{\s*"findings"\s*:\s*\[.*)', text, re.DOTALL)
    if truncated_match:
        raw = truncated_match.group(1).rstrip("`\n\r\t ")
        findings = _recover_truncated_json(raw)
        if findings and not _is_template_findings(findings):
            return findings, True

    return None, False


def _recover_truncated_json(raw: str) -> Optional[list]:
    """Attempt to recover findings from truncated JSON.

    Strategy: try parsing as-is, then progressively close brackets/braces.
    If that fails, extract individual finding objects with regex.
    """
    # Try as-is first
    try:
        data = _try_parse_json(raw)
        if isinstance(data, dict) and "findings" in data:
            return data["findings"]
        if isinstance(data, list):
            return data
    except json.JSONDecodeError:
        pass

    # Try closing truncated JSON with various bracket combinations
    for suffix in ["}]}", "]}", "]}}", "}]}",  "]}}}",  "]]"]:
        try:
            data = _try_parse_json(raw + suffix)
            if isinstance(data, dict) and "findings" in data:
                return data["findings"]
            if isinstance(data, list):
                return data
        except json.JSONDecodeError:
            continue

    # Last resort: extract individual finding objects by balanced braces
    findings = []
    i = 0
    while i < len(raw):
        if raw[i] == '{':
            depth = 0
            in_str = False
            end = None
            for j in range(i, len(raw)):
                ch = raw[j]
                if ch == '"' and (j == 0 or raw[j-1] != '\\'):
                    in_str = not in_str
                elif not in_str:
                    if ch == '{':
                        depth += 1
                    elif ch == '}':
                        depth -= 1
                        if depth == 0:
                            end = j + 1
                            break
            if end:
                try:
                    f = json.loads(raw[i:end])
                    if isinstance(f, dict) and ("title" in f or "id" in f):
                        findings.append(f)
                except json.JSONDecodeError:
                    pass
                i = end
            else:
                break
        else:
            i += 1

    return findings if findings else None


def _summarize(findings: list) -> dict:
    """Generate a severity summary dict."""
    summary = {"total": len(findings), "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if not isinstance(f, dict):
            continue
        sev = (f.get("severity") or "unknown").upper()
        key = sev.lower()
        if key in summary:
            summary[key] += 1
    return summary
