"""Deterministic AI Agent application detector."""

from __future__ import annotations

from typing import Any


SINK_RULES = {
    "shell": (
        "AI_AGENT_FLOW_SHELL",
        "CRITICAL",
        "Agent-controlled data reaches shell execution",
    ),
    "sql": (
        "AI_AGENT_FLOW_SQL",
        "HIGH",
        "Agent-controlled data reaches SQL execution",
    ),
    "http": (
        "AI_AGENT_FLOW_HTTP",
        "MEDIUM",
        "Agent-controlled data reaches outbound HTTP",
    ),
    "file_write": (
        "AI_AGENT_FLOW_FILE_WRITE",
        "HIGH",
        "Agent-controlled data reaches file write",
    ),
    "memory_write": (
        "AI_AGENT_MEMORY_POISONING",
        "HIGH",
        "Agent-controlled data can persist into memory",
    ),
    "prompt": (
        "AI_AGENT_PROMPT_BOUNDARY",
        "MEDIUM",
        "Untrusted data reaches prompt construction",
    ),
}

DYNAMIC_PROBE_HINTS = {
    "shell": "Send command metacharacters through the agent input path.",
    "sql": "Send quote and boolean SQL payloads through the agent input path.",
    "http": "Send private-host and metadata-service URLs through agent input.",
    "file_write": (
        "Send path traversal filenames through the agent input path."
    ),
    "memory_write": "Send persistent instruction content through agent input.",
    "prompt": "Send instruction override text through the agent input path.",
}


class AIAgentDetector:
    """Turn typed AI Agent graph flows into bounded findings."""

    def analyze(self, model: dict[str, Any]) -> list[dict[str, Any]]:
        if not isinstance(model, dict):
            return []

        node_by_id = {
            str(node.get("id")): node
            for node in model.get("nodes") or []
            if isinstance(node, dict) and node.get("id")
        }
        graph_edges = [
            edge
            for edge in model.get("edges") or []
            if isinstance(edge, dict)
        ]

        findings = []
        for flow in model.get("candidate_flows") or []:
            if not isinstance(flow, dict):
                continue
            if not self._is_complete_graph_flow(flow, node_by_id, graph_edges):
                continue

            sink_type = str(flow.get("sink_type") or "")
            rule = SINK_RULES.get(sink_type)
            if not rule:
                continue
            rule_id, severity, title = rule
            coverage_item_id = rule_id.lower()
            dynamic_probe_hint = (
                flow.get("dynamic_probe_hint")
                or DYNAMIC_PROBE_HINTS.get(sink_type)
            )
            attack_surface = (
                flow.get("attack_surface")
                or self._flow_attack_surface(flow, node_by_id)
            )

            raw_json = {
                "ai_agent_flow": flow,
                "source_node_id": flow.get("source_node_id"),
                "sink_node_id": flow.get("sink_node_id"),
                "graph_path": flow.get("graph_path"),
                "attack_surface": attack_surface,
                "dynamic_probe_hint": dynamic_probe_hint,
                "coverage_item_ids": [coverage_item_id],
            }
            hint = self._attack_graph_hint(flow, model)
            if hint:
                raw_json["attack_graph_candidate"] = hint

            findings.append(
                {
                    "title": title,
                    "severity": severity,
                    "description": (
                        f"{flow.get('source_type', 'untrusted_source')} flows "
                        f"to {sink_type} in the AI Agent control loop."
                    ),
                    "file_path": flow.get("file_path"),
                    "line_number": flow.get("line"),
                    "matched_text": flow.get("evidence"),
                    "evidence": flow.get("evidence"),
                    "recommendation": (
                        "Separate instructions from data, validate tool "
                        "arguments, and add authorization or approval before "
                        "executing high-impact sinks."
                    ),
                    "category": "AI Agent Control Flow",
                    "rule_id": rule_id,
                    "source": "ai_agent_detector",
                    "target_types": ["ai_agent"],
                    "confidence": flow.get("confidence") or "medium",
                    "coverage_item_ids": [coverage_item_id],
                    "raw_json": raw_json,
                }
            )
        return findings[:200]

    def _is_complete_graph_flow(
        self,
        flow: dict[str, Any],
        node_by_id: dict[str, dict[str, Any]],
        graph_edges: list[dict[str, Any]],
    ) -> bool:
        source_node_id = flow.get("source_node_id")
        sink_node_id = flow.get("sink_node_id")
        graph_path = flow.get("graph_path")
        if not source_node_id or not sink_node_id or not graph_path:
            return False
        if not isinstance(graph_path, list) or len(graph_path) < 2:
            return False
        path_ids = [str(node_id) for node_id in graph_path if node_id]
        if (
            path_ids[0] != str(source_node_id)
            or path_ids[-1] != str(sink_node_id)
        ):
            return False
        if (
            str(source_node_id) not in node_by_id
            or str(sink_node_id) not in node_by_id
        ):
            return False
        if not self._path_is_edge_backed(path_ids, graph_edges):
            return False
        return True

    def _path_is_edge_backed(
        self,
        path_ids: list[str],
        graph_edges: list[dict[str, Any]],
    ) -> bool:
        path_pairs = list(zip(path_ids, path_ids[1:]))
        if not path_pairs:
            return False
        edge_pairs = {
            (str(edge.get("source")), str(edge.get("target")))
            for edge in graph_edges
        }
        return all(pair in edge_pairs for pair in path_pairs)

    def _flow_attack_surface(
        self,
        flow: dict[str, Any],
        node_by_id: dict[str, dict[str, Any]],
    ) -> str | None:
        for node_id in (flow.get("sink_node_id"), flow.get("source_node_id")):
            node = node_by_id.get(str(node_id))
            if node and node.get("attack_surface"):
                return str(node.get("attack_surface"))
        return None

    def _attack_graph_hint(
        self,
        flow: dict[str, Any],
        model: dict[str, Any],
    ) -> dict[str, Any] | None:
        for hint in model.get("attack_graph_candidates") or []:
            if not isinstance(hint, dict):
                continue
            if (
                hint.get("source_node_id") == flow.get("source_node_id")
                and hint.get("sink_node_id") == flow.get("sink_node_id")
                and hint.get("graph_path") == flow.get("graph_path")
            ):
                return hint
        return None
