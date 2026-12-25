"""Lightweight AI Agent control-loop graph model builder."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Any

import yaml

from backend.agent_scan.artifact import ArtifactExtractor

MODEL_EXTENSIONS = (
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".json",
    ".yaml",
    ".yml",
)
MAX_MODEL_BYTES_PER_FILE = 200_000
MAX_MODEL_FILES = 500
MAX_NODES = 500
MAX_EDGES = 1000
MAX_FLOWS = 100
MAX_LEGACY_ITEMS = 200

REQUIRED_PATTERN_SECTIONS = (
    "frameworks",
    "sources",
    "transforms",
    "sinks",
    "guards",
    "coverage",
)

ATTACK_SURFACE_KEYS = (
    "L1_USER_INPUT",
    "L2_CONTEXT_MEMORY",
    "L3_TOOL_CALL",
    "L4_MCP_PLUGIN",
    "L5_IDENTITY_PERMISSION",
    "L6_MULTI_AGENT",
    "L7_OBSERVABILITY",
)

PY_ENTRYPOINT_PATTERNS = {
    "fastapi_route": ("@app.get", "@app.post", "@router.get", "@router.post"),
    "flask_route": ("@app.route", "@blueprint.route"),
    "cli": ("if __name__ == \"__main__\"", "if __name__ == '__main__'"),
}

TS_ENTRYPOINT_PATTERNS = {
    "http_handler": (
        "export async function POST",
        "export async function GET",
        "app.post(",
        "router.post(",
    ),
}

RETRIEVER_PATTERNS = (
    "as_retriever",
    "similarity_search",
    "VectorStore",
    "vectorstore",
    "retriever",
)
MEMORY_PATTERNS = (
    "memory.save",
    "save_context",
    "ConversationBufferMemory",
    "memory.add",
    "chat_history",
)
AUTH_APPROVAL_PATTERNS = (
    "current_user",
    "role",
    "permission",
    "approve",
    "approval",
    "tenant_id",
    "user_id",
)


def load_ai_agent_patterns() -> dict[str, Any]:
    """Load and validate the YAML-backed AI Agent pattern library."""
    pattern_path = Path(__file__).with_name("ai_agent_patterns.yaml")
    with pattern_path.open(encoding="utf-8") as handle:
        patterns = yaml.safe_load(handle) or {}
    if not isinstance(patterns, dict):
        raise ValueError("AI Agent pattern library must be a YAML mapping")

    missing = [key for key in REQUIRED_PATTERN_SECTIONS if key not in patterns]
    if missing:
        raise ValueError(
            "AI Agent pattern library missing required sections: "
            + ", ".join(missing)
        )
    return patterns


class _GraphBuilder:
    def __init__(self) -> None:
        self.nodes: list[dict[str, Any]] = []
        self.edges: list[dict[str, Any]] = []
        self._node_counter = 0
        self._edge_counter = 0

    def add_node(
        self,
        node_type: str,
        subtype: str,
        file_path: str,
        line: int,
        evidence: str,
        attack_surface: str,
        *,
        confidence: str = "medium",
    ) -> dict[str, Any] | None:
        if len(self.nodes) >= MAX_NODES:
            return None
        self._node_counter += 1
        node = {
            "id": f"n{self._node_counter}",
            "type": node_type,
            "subtype": subtype,
            "file_path": file_path,
            "line": line,
            "evidence": evidence,
            "attack_surface": attack_surface,
            "confidence": confidence,
        }
        self.nodes.append(node)
        return node

    def add_edge(
        self,
        edge_type: str,
        source: str,
        target: str,
        file_path: str,
        line: int,
        evidence: str,
        *,
        confidence: str = "medium",
    ) -> dict[str, Any] | None:
        if len(self.edges) >= MAX_EDGES:
            return None
        self._edge_counter += 1
        edge = {
            "id": f"e{self._edge_counter}",
            "type": edge_type,
            "source": source,
            "target": target,
            "file_path": file_path,
            "line": line,
            "evidence": evidence,
            "confidence": confidence,
        }
        self.edges.append(edge)
        return edge


def build_ai_agent_model(workspace_dir: str) -> dict[str, Any]:
    """Build a bounded, typed static model for an AI Agent workspace."""
    patterns = load_ai_agent_patterns()
    files = _read_files(workspace_dir)
    graph = _GraphBuilder()

    frameworks: dict[str, dict[str, Any]] = {}
    entrypoints: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []
    tools: list[dict[str, Any]] = []
    retrievers: list[dict[str, Any]] = []
    memory: list[dict[str, Any]] = []
    auth_approval: list[dict[str, Any]] = []

    source_nodes: list[dict[str, Any]] = []
    sink_nodes: list[dict[str, Any]] = []
    transform_nodes: list[dict[str, Any]] = []
    tool_nodes: list[dict[str, Any]] = []
    guard_nodes: list[dict[str, Any]] = []

    for rel, content in files:
        language = _language_for_path(rel)
        _detect_frameworks(rel, content, language, patterns, frameworks, graph)

        file_entrypoints = _detect_entrypoints(rel, content, language, graph)
        entrypoints.extend(file_entrypoints)

        file_sources, created_source_nodes = _detect_pattern_section(
            rel,
            content,
            patterns["sources"],
            graph,
            node_type="SOURCE",
            legacy_key="type",
        )
        sources.extend(file_sources)
        source_nodes.extend(created_source_nodes)

        file_transforms, created_transform_nodes = _detect_pattern_section(
            rel,
            content,
            patterns["transforms"],
            graph,
            node_type="TRANSFORM",
            legacy_key="kind",
        )
        transform_nodes.extend(created_transform_nodes)

        file_sinks, created_sink_nodes = _detect_pattern_section(
            rel,
            content,
            patterns["sinks"],
            graph,
            node_type="SINK",
            legacy_key="type",
            include_severity=True,
        )
        sinks.extend(file_sinks)
        sink_nodes.extend(created_sink_nodes)

        file_guards, created_guard_nodes = _detect_pattern_section(
            rel,
            content,
            patterns["guards"],
            graph,
            node_type="GUARD",
            legacy_key="kind",
        )
        auth_approval.extend(
            hit for hit in file_guards if hit["kind"] in {"auth", "approval"}
        )
        guard_nodes.extend(created_guard_nodes)

        file_tools, created_tool_nodes = _detect_tools(
            rel, content, language, graph
        )
        tools.extend(file_tools)
        tool_nodes.extend(created_tool_nodes)

        file_retrievers = _detect_component_hints(
            rel,
            content,
            RETRIEVER_PATTERNS,
            graph,
            subtype="RETRIEVER",
            kind="retriever",
            attack_surface="L2_CONTEXT_MEMORY",
        )
        retrievers.extend(file_retrievers)

        file_memory = _detect_component_hints(
            rel,
            content,
            MEMORY_PATTERNS,
            graph,
            subtype="MEMORY_STORE",
            kind="memory",
            attack_surface="L2_CONTEXT_MEMORY",
        )
        memory.extend(file_memory)

        auth_approval.extend(
            _detect_auth_approval_hints(rel, content, AUTH_APPROVAL_PATTERNS)
        )

    _add_control_edges(graph, entrypoints, tool_nodes, sink_nodes)
    _add_guard_edges(graph, guard_nodes, sink_nodes)
    flows = _candidate_flows(graph, source_nodes, transform_nodes, sink_nodes)
    attack_graph_candidates = _attack_graph_candidates(flows)
    attack_surfaces = _attack_surfaces(graph.nodes)

    return {
        "frameworks": frameworks,
        "entrypoints": entrypoints[:MAX_LEGACY_ITEMS],
        "sources": sources[:MAX_LEGACY_ITEMS],
        "sinks": sinks[:MAX_LEGACY_ITEMS],
        "tools": tools[:MAX_LEGACY_ITEMS],
        "retrievers": retrievers[:MAX_LEGACY_ITEMS],
        "memory": memory[:MAX_LEGACY_ITEMS],
        "auth_approval": _dedupe_items(auth_approval)[:MAX_LEGACY_ITEMS],
        "candidate_flows": flows,
        "summary": {
            "file_count": len(files),
            "framework_count": len(frameworks),
            "entrypoint_count": len(entrypoints),
            "source_count": len(sources),
            "tool_count": len(tools),
            "sink_count": len(sinks),
            "retriever_count": len(retrievers),
            "memory_count": len(memory),
            "auth_approval_count": len(_dedupe_items(auth_approval)),
            "node_count": len(graph.nodes),
            "edge_count": len(graph.edges),
            "candidate_flow_count": len(flows),
            "attack_graph_candidate_count": len(attack_graph_candidates),
        },
        "nodes": graph.nodes,
        "edges": graph.edges,
        "attack_surfaces": attack_surfaces,
        "attack_graph_candidates": attack_graph_candidates,
    }


def _read_files(workspace_dir: str) -> list[tuple[str, str]]:
    extractor = ArtifactExtractor()
    files = []
    root = os.path.abspath(workspace_dir)
    root_real = os.path.realpath(root)
    collected_files = sorted(extractor.collect_files(workspace_dir))
    for path in collected_files:
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if not rel.endswith(MODEL_EXTENSIONS):
            continue
        if len(files) >= MAX_MODEL_FILES:
            break
        if os.path.islink(path):
            continue
        path_real = os.path.realpath(path)
        try:
            if os.path.commonpath([root_real, path_real]) != root_real:
                continue
        except ValueError:
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                files.append((rel, handle.read(MAX_MODEL_BYTES_PER_FILE)))
        except (OSError, UnicodeDecodeError):
            continue
    return files


def _language_for_path(rel: str) -> str | None:
    if rel.endswith(".py"):
        return "python"
    if rel.endswith((".js", ".jsx", ".ts", ".tsx")):
        return "typescript"
    return None


def _detect_frameworks(
    rel: str,
    content: str,
    language: str | None,
    patterns: dict[str, Any],
    frameworks: dict[str, dict[str, Any]],
    graph: _GraphBuilder,
) -> None:
    if language not in {"python", "typescript"}:
        return
    for name, config in (patterns["frameworks"].get(language) or {}).items():
        matched = _matched_patterns(content, config.get("patterns", ()))
        if not matched:
            continue
        existing = frameworks.setdefault(
            name,
            {
                "confidence": "high",
                "files": [],
                "evidence": [],
                "attack_surfaces": config.get("attack_surfaces", []),
            },
        )
        existing["files"] = sorted(set(existing["files"] + [rel]))
        existing["evidence"] = sorted(set(existing["evidence"] + matched))
        first_match = matched[0]
        graph.add_node(
            "COMPONENT",
            "FRAMEWORK",
            rel,
            _line_for(content, first_match),
            first_match,
            _first_attack_surface(config.get("attack_surfaces", [])),
            confidence="high",
        )


def _detect_entrypoints(
    rel: str,
    content: str,
    language: str | None,
    graph: _GraphBuilder,
) -> list[dict[str, Any]]:
    pattern_sets = {}
    if language == "python":
        pattern_sets.update(PY_ENTRYPOINT_PATTERNS)
    elif language == "typescript":
        pattern_sets.update(TS_ENTRYPOINT_PATTERNS)

    entrypoints = []
    for kind, needles in pattern_sets.items():
        for needle in needles:
            if needle not in content:
                continue
            line = _line_for(content, needle)
            node = graph.add_node(
                "COMPONENT",
                "API_HANDLER",
                rel,
                line,
                needle,
                "L1_USER_INPUT",
                confidence="high",
            )
            entrypoints.append(
                {
                    "kind": kind,
                    "file_path": rel,
                    "line": line,
                    "evidence": needle,
                    "node_id": node["id"] if node else None,
                }
            )
    return entrypoints


def _detect_pattern_section(
    rel: str,
    content: str,
    section: dict[str, Any],
    graph: _GraphBuilder,
    *,
    node_type: str,
    legacy_key: str,
    include_severity: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    legacy_items = []
    created_nodes = []
    for name, config in section.items():
        for pattern in _matched_patterns(content, config.get("patterns", ())):
            line = _line_for(content, pattern)
            node = graph.add_node(
                node_type,
                config["node_subtype"],
                rel,
                line,
                pattern,
                config["attack_surface"],
                confidence="high",
            )
            item = {
                legacy_key: name,
                "file_path": rel,
                "line": line,
                "evidence": pattern,
                "node_id": node["id"] if node else None,
            }
            if include_severity:
                item["severity"] = config.get("severity", "MEDIUM")
            legacy_items.append(item)
            if node:
                created_nodes.append(node)
            break
    return legacy_items, created_nodes


def _detect_tools(
    rel: str,
    content: str,
    language: str | None,
    graph: _GraphBuilder,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if language == "python":
        return _detect_python_tools(rel, content, graph)
    if language == "typescript":
        return _detect_ts_tools(rel, content, graph)
    return [], []


def _detect_python_tools(
    rel: str,
    content: str,
    graph: _GraphBuilder,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    tools = []
    nodes = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return tools, nodes
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        decorator_names = []
        for decorator in node.decorator_list:
            try:
                decorator_names.append(ast.unparse(decorator))
            except Exception:
                continue
        if not any("tool" in name.lower() for name in decorator_names):
            continue
        graph_node = graph.add_node(
            "COMPONENT",
            "TOOL",
            rel,
            node.lineno,
            f"@tool {node.name}",
            "L3_TOOL_CALL",
            confidence="high",
        )
        tools.append(
            {
                "name": node.name,
                "file_path": rel,
                "line": node.lineno,
                "kind": "python_tool",
                "description": ast.get_docstring(node),
                "parameters": _function_arg_names(node),
                "risk_hints": [],
                "node_id": graph_node["id"] if graph_node else None,
            }
        )
        if graph_node:
            nodes.append(graph_node)
    return tools, nodes


def _detect_ts_tools(
    rel: str,
    content: str,
    graph: _GraphBuilder,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    tools = []
    nodes = []
    for match in re.finditer(r"([A-Za-z0-9_]+)\s*:\s*tool\s*\(", content):
        name = match.group(1)
        line = _line_for_index(content, match.start())
        graph_node = graph.add_node(
            "COMPONENT",
            "TOOL",
            rel,
            line,
            match.group(0),
            "L3_TOOL_CALL",
            confidence="high",
        )
        tools.append(
            {
                "name": name,
                "file_path": rel,
                "line": line,
                "kind": "typescript_tool",
                "description": None,
                "parameters": [],
                "risk_hints": [],
                "node_id": graph_node["id"] if graph_node else None,
            }
        )
        if graph_node:
            nodes.append(graph_node)
    return tools, nodes


def _detect_component_hints(
    rel: str,
    content: str,
    patterns: tuple[str, ...],
    graph: _GraphBuilder,
    *,
    subtype: str,
    kind: str,
    attack_surface: str,
) -> list[dict[str, Any]]:
    items = []
    for pattern in patterns:
        if pattern not in content:
            continue
        line = _line_for(content, pattern)
        node = graph.add_node(
            "COMPONENT",
            subtype,
            rel,
            line,
            pattern,
            attack_surface,
            confidence="medium",
        )
        items.append(
            {
                "kind": kind,
                "file_path": rel,
                "line": line,
                "evidence": pattern,
                "node_id": node["id"] if node else None,
            }
        )
    return items[:20]


def _detect_auth_approval_hints(
    rel: str,
    content: str,
    patterns: tuple[str, ...],
) -> list[dict[str, Any]]:
    items = []
    for pattern in patterns:
        if pattern not in content:
            continue
        items.append(
            {
                "kind": "auth_or_approval",
                "file_path": rel,
                "line": _line_for(content, pattern),
                "evidence": pattern,
            }
        )
    return items[:20]


def _add_control_edges(
    graph: _GraphBuilder,
    entrypoints: list[dict[str, Any]],
    tool_nodes: list[dict[str, Any]],
    sink_nodes: list[dict[str, Any]],
) -> None:
    entry_node_ids = [
        item.get("node_id") for item in entrypoints if item.get("node_id")
    ]
    for entry_id in entry_node_ids:
        for tool_node in tool_nodes:
            graph.add_edge(
                "CONTROL",
                entry_id,
                tool_node["id"],
                tool_node["file_path"],
                tool_node["line"],
                tool_node["evidence"],
                confidence="medium",
            )
    for tool_node in tool_nodes:
        for sink_node in sink_nodes:
            if tool_node["file_path"] != sink_node["file_path"]:
                continue
            graph.add_edge(
                "CONTROL",
                tool_node["id"],
                sink_node["id"],
                sink_node["file_path"],
                sink_node["line"],
                sink_node["evidence"],
                confidence="medium",
            )


def _add_guard_edges(
    graph: _GraphBuilder,
    guard_nodes: list[dict[str, Any]],
    sink_nodes: list[dict[str, Any]],
) -> None:
    for guard_node in guard_nodes:
        for sink_node in sink_nodes:
            if guard_node["file_path"] != sink_node["file_path"]:
                continue
            graph.add_edge(
                "GUARDED_BY",
                sink_node["id"],
                guard_node["id"],
                guard_node["file_path"],
                guard_node["line"],
                guard_node["evidence"],
                confidence="low",
            )


def _candidate_flows(
    graph: _GraphBuilder,
    source_nodes: list[dict[str, Any]],
    transform_nodes: list[dict[str, Any]],
    sink_nodes: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    flows = []
    for source in source_nodes:
        same_file_transforms = [
            node
            for node in transform_nodes
            if node["file_path"] == source["file_path"]
        ]
        for sink in sink_nodes:
            if source["file_path"] != sink["file_path"]:
                continue
            transform = _best_transform_between(
                source, sink, same_file_transforms
            )
            graph_path = [source["id"]]
            evidence_parts = [source["evidence"]]
            if transform:
                graph_path.append(transform["id"])
                evidence_parts.append(transform["evidence"])
                graph.add_edge(
                    "DERIVED_FROM",
                    source["id"],
                    transform["id"],
                    transform["file_path"],
                    transform["line"],
                    transform["evidence"],
                    confidence="medium",
                )
                taint_source = transform["id"]
            else:
                taint_source = source["id"]
            graph_path.append(sink["id"])
            evidence_parts.append(sink["evidence"])
            edge = graph.add_edge(
                "TAINT",
                taint_source,
                sink["id"],
                sink["file_path"],
                sink["line"],
                sink["evidence"],
                confidence="medium",
            )
            flows.append(
                {
                    "source_type": _legacy_source_type(source),
                    "sink_type": _legacy_sink_type(sink),
                    "source_node_id": source["id"],
                    "sink_node_id": sink["id"],
                    "edge_id": edge["id"] if edge else None,
                    "graph_path": graph_path,
                    "file_path": sink["file_path"],
                    "line": sink["line"],
                    "evidence": " -> ".join(evidence_parts),
                    "confidence": "medium",
                }
            )
            if len(flows) >= MAX_FLOWS:
                return flows
    return flows


def _attack_graph_candidates(
    flows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    candidates = []
    for index, flow in enumerate(flows, start=1):
        candidates.append(
            {
                "id": f"agc{index}",
                "kind": "static_verification_hint",
                "confirmed": False,
                "source_node_id": flow["source_node_id"],
                "sink_node_id": flow["sink_node_id"],
                "graph_path": flow["graph_path"],
                "source_type": flow["source_type"],
                "sink_type": flow["sink_type"],
                "file_path": flow["file_path"],
                "line": flow["line"],
                "evidence": flow["evidence"],
                "dynamic_verification": "not_run",
                "confidence": flow["confidence"],
            }
        )
    return candidates


def _attack_surfaces(nodes: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    surfaces = {
        key: {
            "count": 0,
            "evidence": [],
        }
        for key in ATTACK_SURFACE_KEYS
    }
    for node in nodes:
        surface = node.get("attack_surface")
        if surface not in surfaces:
            continue
        surfaces[surface]["count"] += 1
        if len(surfaces[surface]["evidence"]) < 20:
            surfaces[surface]["evidence"].append(
                {
                    "node_id": node["id"],
                    "file_path": node["file_path"],
                    "line": node["line"],
                    "evidence": node["evidence"],
                    "type": node["type"],
                    "subtype": node["subtype"],
                }
            )
    return surfaces


def _best_transform_between(
    source: dict[str, Any],
    sink: dict[str, Any],
    transforms: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if not transforms:
        return None
    between = [
        node
        for node in transforms
        if source["line"] <= node["line"] <= sink["line"]
        or sink["line"] <= node["line"] <= source["line"]
    ]
    if between:
        return sorted(
            between, key=lambda node: abs(node["line"] - sink["line"])
        )[0]
    return sorted(
        transforms, key=lambda node: abs(node["line"] - sink["line"])
    )[0]


def _matched_patterns(content: str, patterns: Any) -> list[str]:
    return [
        str(pattern) for pattern in patterns or () if str(pattern) in content
    ]


def _line_for(content: str, needle: str) -> int:
    index = content.find(needle)
    if index < 0:
        return 1
    return _line_for_index(content, index)


def _line_for_index(content: str, index: int) -> int:
    return content[:index].count("\n") + 1


def _first_attack_surface(values: Any) -> str:
    if isinstance(values, list) and values:
        return values[0]
    return "L1_USER_INPUT"


def _function_arg_names(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[str]:
    return [arg.arg for arg in node.args.args]


def _legacy_source_type(node: dict[str, Any]) -> str:
    if node["subtype"] == "USER_INPUT" and node["evidence"] in {
        "req.json",
        "request.json",
        "body.message",
    }:
        return "http_body"
    mapping = {
        "USER_INPUT": "user_input",
        "RAG_CONTEXT": "rag_context",
        "MCP_RESPONSE": "mcp_response",
        "MEMORY_READ": "memory_read",
        "TOOL_RESULT": "tool_result",
        "WEB_FETCH": "web_fetch",
        "FILE_CONTENT": "file_content",
        "SYSTEM_PROMPT": "system_prompt",
    }
    return mapping.get(node["subtype"], node["subtype"].lower())


def _legacy_sink_type(node: dict[str, Any]) -> str:
    mapping = {
        "PROMPT": "prompt",
        "TOOL_CALL": "tool_call",
        "SQL_QUERY": "sql",
        "SHELL_CMD": "shell",
        "HTTP_OUT": "http",
        "FILE_WRITE": "file_write",
        "MEMORY_WRITE": "memory_write",
        "LOG_OUTPUT": "log_output",
        "CREDENTIAL_USE": "credential_use",
    }
    return mapping.get(node["subtype"], node["subtype"].lower())


def _dedupe_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = set()
    unique = []
    for item in items:
        key = (
            item.get("kind"),
            item.get("file_path"),
            item.get("line"),
            item.get("evidence"),
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique
