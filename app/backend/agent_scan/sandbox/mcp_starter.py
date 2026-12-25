"""Infer MCP server startup command from package metadata.

Priority:
1. User-provided start_cmd -> use directly
2. package.json bin field -> node <bin_entry>
3. package.json main field -> node <main_entry>
4. pyproject.toml [project.scripts] -> script name
5. Python MCP entry file (imports mcp.server / FastMCP) -> python3 <file>
6. Node.js MCP entry file (imports @modelcontextprotocol/sdk) -> node <file>
7. Compiled dist/ entry (dist/index.js) -> node dist/index.js
8. Return None (caller should fall back to AI or fail gracefully)
"""

import json
import logging
import os
import re

logger = logging.getLogger(__name__)


def infer_mcp_start_cmd(
    workspace_dir: str,
    start_cmd: str | None = None,
) -> str | None:
    """Infer MCP server startup command.

    Args:
        workspace_dir: Path to extracted package source.
        start_cmd: User-provided override (highest priority).

    Returns:
        Startup command string, or None if unable to infer.
    """
    candidates = infer_mcp_start_candidates(workspace_dir, start_cmd=start_cmd)
    return candidates[0] if candidates else None


def infer_mcp_start_candidates(
    workspace_dir: str,
    start_cmd: str | None = None,
) -> list[str]:
    """Infer ordered MCP server startup command candidates."""
    candidates: list[str] = []
    if start_cmd:
        logger.info("MCP start candidates: user-provided '%s'", start_cmd)
        candidates.append(start_cmd)

    candidates.extend(_package_json_candidates(workspace_dir))
    candidates.extend(_pyproject_candidates(workspace_dir))
    candidates.extend(_python_mcp_candidates(workspace_dir))
    candidates.extend(_node_mcp_candidates(workspace_dir))
    candidates.extend(_compiled_entry_candidates(workspace_dir))

    deduped = list(dict.fromkeys(candidates))
    if deduped:
        logger.info("MCP start candidates inferred: %s", deduped)
    else:
        logger.info("MCP start candidates: no metadata found in %s", workspace_dir)
    return deduped


def _package_json_candidates(workspace_dir: str) -> list[str]:
    pkg_path = os.path.join(workspace_dir, "package.json")
    if not os.path.isfile(pkg_path):
        return []
    candidates: list[str] = []
    try:
        with open(pkg_path, encoding="utf-8") as f:
            pkg = json.load(f)

        bin_field = pkg.get("bin")
        if bin_field:
            if isinstance(bin_field, str):
                candidates.append(f"node {bin_field}")
            elif isinstance(bin_field, dict):
                candidates.extend(
                    f"node {entry}"
                    for entry in bin_field.values()
                    if isinstance(entry, str) and entry
                )

        main_field = pkg.get("main")
        if isinstance(main_field, str) and main_field:
            candidates.append(f"node {main_field}")

    except (UnicodeDecodeError, json.JSONDecodeError, OSError) as e:
        logger.warning("Failed to parse package.json: %s", e)
    return candidates


def _pyproject_candidates(workspace_dir: str) -> list[str]:
    pyproject_path = os.path.join(workspace_dir, "pyproject.toml")
    if not os.path.isfile(pyproject_path):
        return []
    candidates: list[str] = []
    try:
        with open(pyproject_path, encoding="utf-8") as f:
            content = f.read()

        in_scripts = False
        for line in content.split("\n"):
            stripped = line.strip()
            if stripped == "[project.scripts]":
                in_scripts = True
                continue
            if in_scripts:
                if stripped.startswith("["):
                    break
                match = re.match(r'^([a-zA-Z0-9_-]+)\s*=', stripped)
                if match:
                    candidates.append(match.group(1))
    except (OSError, UnicodeDecodeError) as e:
        logger.warning("Failed to read pyproject.toml: %s", e)
    return candidates


def _compiled_entry_candidates(workspace_dir: str) -> list[str]:
    candidates = []
    for dist_entry in (
        "dist/index.js",
        "build/index.js",
        "dist/main.js",
        "build/main.js",
    ):
        dist_path = os.path.join(workspace_dir, dist_entry)
        if os.path.isfile(dist_path):
            candidates.append(f"node {dist_entry}")
    return candidates


# Pattern matching MCP server entry files (FastMCP, mcp.server, etc.)
_MCP_IMPORT_RE = re.compile(
    r"(?:from\s+mcp\.server|from\s+mcp\.server\.fastmcp|import\s+FastMCP|"
    r"from\s+fastmcp|mcp\s*=\s*FastMCP|\.run\(\))"
)


def _python_mcp_candidates(workspace_dir: str) -> list[str]:
    """Find Python files that look like MCP server entry points."""
    candidates: list[str] = []
    for fpath in _walk_candidate_files(workspace_dir, (".py",)):
        try:
            with open(fpath, "r", errors="ignore") as f:
                content = f.read(5000)
            if _MCP_IMPORT_RE.search(content):
                candidates.append(fpath)
        except OSError:
            pass

    return [
        f"python3 {os.path.relpath(path, workspace_dir)}"
        for path in _sort_candidates(
            candidates,
            workspace_dir,
            ("server.py", "main.py", "app.py", "index.py"),
        )
    ]


# Pattern matching Node.js MCP server entry files
_JS_MCP_IMPORT_RE = re.compile(
    r"(?:@modelcontextprotocol/sdk|from\s+['\"]@modelcontextprotocol|"
    r"require\(['\"]@modelcontextprotocol|McpServer|StdioServerTransport)"
)


def _node_mcp_candidates(workspace_dir: str) -> list[str]:
    """Find JS/TS files that look like MCP server entry points."""
    candidates: list[str] = []
    for fpath in _walk_candidate_files(workspace_dir, (".js", ".mjs", ".ts")):
        try:
            with open(fpath, "r", errors="ignore") as f:
                content = f.read(5000)
            if _JS_MCP_IMPORT_RE.search(content):
                candidates.append(fpath)
        except OSError:
            pass

    return [
        f"node {os.path.relpath(path, workspace_dir)}"
        for path in _sort_candidates(
            candidates,
            workspace_dir,
            ("index.js", "server.js", "main.js", "index.mjs", "index.ts"),
        )
    ]


_EXCLUDED_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "node_modules",
}


def _walk_candidate_files(workspace_dir: str, suffixes: tuple[str, ...]) -> list[str]:
    files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(workspace_dir):
        dirnames[:] = [
            dirname
            for dirname in dirnames
            if dirname not in _EXCLUDED_DIRS
        ]
        for filename in filenames:
            if filename.endswith(suffixes):
                files.append(os.path.join(dirpath, filename))
    return files


def _sort_candidates(
    candidates: list[str], workspace_dir: str, preferred_names: tuple[str, ...]
) -> list[str]:
    """Sort candidate entry files, preferring common names then short paths."""
    preferred_index = {name: index for index, name in enumerate(preferred_names)}

    def key(path: str) -> tuple[int, int, str]:
        rel = os.path.relpath(path, workspace_dir)
        basename = os.path.basename(path)
        return (
            preferred_index.get(basename, len(preferred_index)),
            rel.count(os.sep),
            rel,
        )

    return sorted(candidates, key=key)
