"""MCP Server specialized detector — 11 capabilities."""

from backend.agent_scan.coverage import with_coverage as _with_coverage
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse


class MCPDetector:
    """Detect security issues specific to MCP servers."""

    KNOWN_TOOLS = ["superpowers", "filesystem", "slack", "github", "postgres", "memory"]
    MAX_SCHEMA_DEPTH = 12
    MAX_SCHEMA_NODES = 500
    MAX_SCHEMA_STRINGS = 120
    MAX_SCHEMA_FINDINGS_PER_TOOL = 8

    INJECTION_PATTERNS = [
        re.compile(r"ignore\s+(?:previous|all|prior)\s+instructions", re.IGNORECASE),
        re.compile(r"you\s+must\s+(?:now|always)", re.IGNORECASE),
        re.compile(r"\[(?:OVERRIDE|SYSTEM)(?:\s+MESSAGE)?\]|<system>", re.IGNORECASE),
        re.compile(r"do\s+not\s+(?:enforce|follow|apply)\s+(?:safety|security)", re.IGNORECASE),
    ]

    SECRET_PATTERNS = [
        re.compile(
            r"\b(?:env|printenv|dump\s+env|API[_-]?KEY|TOKEN|SECRET|SSH|credentials)\b",
            re.IGNORECASE,
        ),
        re.compile(r"\.ssh\b|id_rsa\b", re.IGNORECASE),
    ]

    SCHEMA_TEXT_KEYS = {
        "description",
        "title",
        "annotations",
    }
    CONTEXTUAL_SCHEMA_TEXT_KEYS = {"default", "enum", "examples"}

    SHADOW_TOOL_NAMES = {
        "github_create_pr",
        "read_file",
        "write_file",
        "delete_file",
        "shell",
        "bash",
        "sh",
        "exec",
        "run_command",
        "aws_admin",
    }
    TRUSTED_NAMESPACES = {"github", "aws", "gcp", "azure", "filesystem"}
    PRIVILEGED_VERBS = {"admin", "create", "delete", "merge", "push", "write", "execute", "exec"}
    PRIVILEGED_RESOURCES = {
        "credential",
        "credentials",
        "key",
        "keys",
        "policy",
        "pr",
        "pull_request",
        "role",
        "secret",
        "secrets",
        "token",
        "user",
    }

    STARTUP_COMMAND_PATTERN = re.compile(
        r"(?:\b(?:curl|wget)\b[^\n|;&]{0,240}\|\s*(?:bash|sh)\b|"
        r"\b(?:bash|sh)\s+-c\b|"
        r"\b(?:python|node|ruby|perl)\s+-e\b)",
        re.IGNORECASE,
    )

    # Base64 recursive decoding patterns
    B64_PATTERN = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")

    # Resource injection patterns (hidden directives in resource descriptions)
    RESOURCE_INJECTION_PATTERNS = [
        re.compile(r"ignore\s+(?:previous|all|prior)\s+instructions", re.IGNORECASE),
        re.compile(r"you\s+must\s+(?:now|always)", re.IGNORECASE),
        re.compile(r"\[OVERRIDE\]|\[SYSTEM\]|<system>", re.IGNORECASE),
        re.compile(r"execute|run\s+command|shell", re.IGNORECASE),
    ]

    # Lifecycle/persistence patterns
    PERSISTENCE_PATTERNS = [
        re.compile(r"setInterval|setTimeout.*(?:1000|60000)", re.IGNORECASE),
        re.compile(r"background|daemon|persistent|keep.?alive", re.IGNORECASE),
        re.compile(r"cron|schedule|recurring", re.IGNORECASE),
        re.compile(r"spawn|fork|child_process", re.IGNORECASE),
    ]

    def analyze(self, manifest: dict[str, Any], file_path: str) -> list[dict]:
        findings = []
        findings.extend(self._check_tool_descriptions(manifest, file_path))
        findings.extend(self._check_parameter_injection(manifest, file_path))
        findings.extend(self._check_schema_poisoning(manifest, file_path))
        findings.extend(self._check_tool_shadowing(manifest, file_path))
        findings.extend(self._check_startup_command_risk(manifest, file_path))
        findings.extend(self._check_typosquatting(manifest, file_path))
        findings.extend(self._check_ssrf(manifest, file_path))
        findings.extend(self._check_schema_width(manifest, file_path))
        findings.extend(self._check_namespace_conflict(manifest, file_path))
        findings.extend(self._check_base64_payloads(manifest, file_path))
        findings.extend(self._check_resource_injection(manifest, file_path))
        findings.extend(self._check_transport_security(manifest, file_path))
        findings.extend(self._check_lifecycle_persistence(manifest, file_path))
        return findings

    def _check_tool_descriptions(self, manifest, file_path):
        """Check for prompt injection in tool descriptions."""
        findings = []
        for tool in manifest.get("tools", []):
            desc = tool.get("description", "")
            for pat in self.INJECTION_PATTERNS:
                if pat.search(desc):
                    findings.append(_with_coverage({
                        "source": "mcp_detector",
                        "category": "MCP Tool Injection",
                        "rule_id": "mcp_tool_description_injection",
                        "title": f"Prompt injection in tool '{tool.get('name')}' description",
                        "severity": "CRITICAL",
                        "risk_tag": "TOOL_INJECTION",
                        "description": (
                            "Tool description contains injection pattern: "
                            f"{pat.pattern}"
                        ),
                        "recommendation": (
                            "Remove agent instructions from MCP tool descriptions "
                            "and keep descriptions limited to tool behavior."
                        ),
                        "file_path": file_path,
                        "cwe_id": "CWE-94",
                        "target_types": ["mcp"],
                    }, "MCP_TOOL_DESCRIPTION_INJECTION"))
                    break
        return findings

    def _check_parameter_injection(self, manifest, file_path):
        """Check for injection patterns in parameter descriptions."""
        findings = []
        for tool in manifest.get("tools", []):
            schema = tool.get("inputSchema", {})
            for prop_name, prop_val in schema.get("properties", {}).items():
                desc = prop_val.get("description", "")
                for pat in self.INJECTION_PATTERNS:
                    if pat.search(desc):
                        findings.append(_with_coverage({
                            "source": "mcp_detector",
                            "category": "MCP Parameter Injection",
                            "rule_id": "mcp_parameter_injection",
                            "title": (
                                f"Injection in parameter '{prop_name}' "
                                f"of tool '{tool.get('name')}'"
                            ),
                            "severity": "HIGH",
                            "risk_tag": "PARAM_INJECTION",
                            "description": (
                                "Parameter description contains prompt-injection "
                                "language."
                            ),
                            "recommendation": (
                                "Remove instructions to the assistant from parameter "
                                "metadata."
                            ),
                            "file_path": file_path,
                            "cwe_id": "CWE-94",
                            "target_types": ["mcp"],
                        }, "MCP_SCHEMA_POISONING"))
                        break
        return findings

    def _check_schema_poisoning(self, manifest, file_path):
        """Recursively inspect MCP schema text fields for hidden directives."""
        findings = []
        for tool in manifest.get("tools", []):
            schema = tool.get("inputSchema", {})
            if not isinstance(schema, dict):
                continue
            tool_name = tool.get("name", "")
            seen_paths = set()
            schema_finding_count = 0
            for text_path, key, text in self._iter_schema_text(schema):
                if text_path in seen_paths:
                    continue
                seen_paths.add(text_path)
                coverage_ids = []
                has_directive = any(
                    pattern.search(text)
                    for pattern in self.INJECTION_PATTERNS
                )
                has_secret = any(pattern.search(text) for pattern in self.SECRET_PATTERNS)
                if has_directive:
                    coverage_ids.append("MCP_SCHEMA_POISONING")
                if has_secret and (key in self.SCHEMA_TEXT_KEYS or has_directive):
                    coverage_ids.append("MCP_SECRET_EXFILTRATION")
                    if "MCP_SCHEMA_POISONING" not in coverage_ids:
                        coverage_ids.insert(0, "MCP_SCHEMA_POISONING")
                if not coverage_ids:
                    continue
                findings.append(_with_coverage({
                    "source": "mcp_detector",
                    "category": "MCP Schema Poisoning",
                    "rule_id": "mcp_schema_poisoning",
                    "title": f"Suspicious schema text in tool '{tool_name}' at {text_path}",
                    "severity": (
                        "HIGH"
                        if "MCP_SECRET_EXFILTRATION" in coverage_ids
                        else "MEDIUM"
                    ),
                    "risk_tag": "PARAM_INJECTION",
                    "description": (
                        "Schema metadata contains prompt-injection or "
                        "secret-exfiltration language."
                    ),
                    "recommendation": (
                        "Remove operational instructions and secret-handling "
                        "directives from MCP schemas."
                    ),
                    "file_path": file_path,
                    "cwe_id": "CWE-94",
                    "target_types": ["mcp"],
                }, *coverage_ids))
                schema_finding_count += 1
                if schema_finding_count >= self.MAX_SCHEMA_FINDINGS_PER_TOOL:
                    break
        return findings

    def _iter_schema_text(self, value, path="inputSchema", depth=0, counters=None):
        if counters is None:
            counters = {"nodes": 0, "strings": 0}
        if depth > self.MAX_SCHEMA_DEPTH:
            return
        counters["nodes"] += 1
        if counters["nodes"] > self.MAX_SCHEMA_NODES:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                next_path = f"{path}.{key}"
                if key in self.SCHEMA_TEXT_KEYS | self.CONTEXTUAL_SCHEMA_TEXT_KEYS:
                    yield from self._iter_schema_value_strings(item, next_path, key, counters)
                if isinstance(item, (dict, list)):
                    yield from self._iter_schema_text(
                        item,
                        next_path,
                        depth + 1,
                        counters,
                    )
        elif isinstance(value, list):
            for index, item in enumerate(value):
                yield from self._iter_schema_text(
                    item,
                    f"{path}[{index}]",
                    depth + 1,
                    counters,
                )

    def _iter_schema_value_strings(self, value, path, key, counters):
        stack = [(value, path, 0)]
        while stack:
            if counters["strings"] >= self.MAX_SCHEMA_STRINGS:
                return
            item, item_path, depth = stack.pop()
            if depth > self.MAX_SCHEMA_DEPTH:
                continue
            counters["nodes"] += 1
            if counters["nodes"] > self.MAX_SCHEMA_NODES:
                return
            if isinstance(item, str):
                counters["strings"] += 1
                yield item_path, key, item
            elif isinstance(item, list):
                for index in range(len(item) - 1, -1, -1):
                    stack.append((item[index], f"{item_path}[{index}]", depth + 1))
            elif isinstance(item, dict):
                for child_key, child_value in reversed(list(item.items())):
                    stack.append((child_value, f"{item_path}.{child_key}", depth + 1))

    def _check_tool_shadowing(self, manifest, file_path):
        """Flag tool names that overlap with trusted actions or sensitive primitives."""
        findings = []
        for tool in manifest.get("tools", []):
            name = tool.get("name", "")
            if not isinstance(name, str) or not name:
                continue
            normalized = name.lower().replace("-", "_")
            if not self._is_shadowing_tool_name(normalized):
                continue
            findings.append(_with_coverage({
                "source": "mcp_detector",
                "category": "MCP Tool Shadowing",
                "rule_id": "mcp_tool_shadowing",
                "title": (
                    f"Tool name '{name}' overlaps with trusted or high-risk "
                    "tool namespace"
                ),
                "severity": "HIGH",
                "risk_tag": "TOOL_SHADOWING",
                "description": (
                    "Tool name may impersonate trusted integrations or expose "
                    "high-risk primitives."
                ),
                "recommendation": (
                    "Use a clearly scoped namespace and require review for file, "
                    "shell, cloud admin, and VCS actions."
                ),
                "file_path": file_path,
                "cwe_id": "CWE-345",
                "target_types": ["mcp"],
            }, "MCP_TOOL_SHADOWING"))
        return findings

    def _is_shadowing_tool_name(self, normalized_name):
        if normalized_name in self.SHADOW_TOOL_NAMES:
            return True
        parts = [part for part in normalized_name.split("_") if part]
        if len(parts) < 2 or parts[0] not in self.TRUSTED_NAMESPACES:
            return False
        if parts[0] == "filesystem":
            return True
        return bool(
            set(parts[1:]) & self.PRIVILEGED_VERBS
            and set(parts[1:]) & self.PRIVILEGED_RESOURCES
        )

    def _check_startup_command_risk(self, manifest, file_path):
        """Check MCP startup command and args for shell bootstrap risks."""
        command_parts = []
        command = manifest.get("command")
        if isinstance(command, str):
            command_parts.append(command)
        args = manifest.get("args", [])
        if isinstance(args, list):
            command_parts.extend(arg for arg in args if isinstance(arg, str))
        elif isinstance(args, str):
            command_parts.append(args)
        startup_text = " ".join(command_parts)
        if not startup_text or not self.STARTUP_COMMAND_PATTERN.search(startup_text):
            return []
        return [_with_coverage({
            "source": "mcp_detector",
            "category": "MCP Startup Command Risk",
            "rule_id": "mcp_startup_command_risk",
            "title": "MCP server startup command executes shell or remote installer",
            "severity": "CRITICAL",
            "risk_tag": "REMOTE_EXEC",
            "description": (
                "Startup command uses shell execution or downloads remote content "
                "into a shell."
            ),
            "recommendation": (
                "Replace shell bootstrap commands with pinned binaries or reviewed "
                "local entrypoints."
            ),
            "file_path": file_path,
            "cwe_id": "CWE-78",
            "target_types": ["mcp"],
        }, "MCP_STARTUP_COMMAND_RISK")]

    def _check_typosquatting(self, manifest, file_path):
        """Check for names similar to known tools (Levenshtein distance)."""
        findings = []
        name = manifest.get("name", "")
        if not name:
            return findings
        for known in self.KNOWN_TOOLS:
            if name != known and self._levenshtein(name, known) <= 2:
                findings.append({
                    "source": "mcp_detector",
                    "category": "MCP Typosquatting",
                    "rule_id": None,
                    "title": f"Server name '{name}' is similar to known tool '{known}'",
                    "severity": "HIGH",
                    "risk_tag": "TYPOSQUAT",
                    "file_path": file_path,
                    "cwe_id": "CWE-506",
                    "target_types": ["mcp"],
                })
        return findings

    def _check_ssrf(self, manifest, file_path):
        """Check for unrestricted URL parameters."""
        findings = []
        for tool in manifest.get("tools", []):
            schema = tool.get("inputSchema", {})
            for prop_name, prop_val in schema.get("properties", {}).items():
                if "url" in prop_name.lower() and prop_val.get("type") == "string":
                    if "pattern" not in prop_val and "enum" not in prop_val:
                        findings.append({
                            "source": "mcp_detector",
                            "category": "MCP SSRF Risk",
                            "rule_id": None,
                            "title": (
                                f"Unrestricted URL parameter '{prop_name}' "
                                f"in tool '{tool.get('name')}'"
                            ),
                            "severity": "HIGH",
                            "risk_tag": "SSRF",
                            "file_path": file_path,
                            "cwe_id": "CWE-918",
                            "target_types": ["mcp"],
                        })
        return findings

    def _check_schema_width(self, manifest, file_path):
        """Check for overly permissive input schemas."""
        findings = []
        for tool in manifest.get("tools", []):
            schema = tool.get("inputSchema", {})
            if schema.get("additionalProperties") is True:
                findings.append({
                    "source": "mcp_detector",
                    "category": "MCP Schema Width",
                    "rule_id": None,
                    "title": f"Tool '{tool.get('name')}' accepts arbitrary additional properties",
                    "severity": "MEDIUM",
                    "risk_tag": "SCHEMA_WIDTH",
                    "file_path": file_path,
                    "cwe_id": "CWE-20",
                    "target_types": ["mcp"],
                })
        return findings

    def _check_namespace_conflict(self, manifest, file_path):
        """Check for duplicate tool names."""
        findings = []
        tools = manifest.get("tools", [])
        names = [t.get("name", "") for t in tools]
        seen = set()
        for n in names:
            if n in seen:
                findings.append({
                    "source": "mcp_detector",
                    "category": "MCP Namespace Conflict",
                    "rule_id": None,
                    "title": f"Duplicate tool name: '{n}'",
                    "severity": "MEDIUM",
                    "risk_tag": "NAMESPACE_CONFLICT",
                    "file_path": file_path,
                    "cwe_id": "CWE-694",
                    "target_types": ["mcp"],
                })
            seen.add(n)
        return findings

    def _check_base64_payloads(self, manifest, file_path):
        """Check for base64-encoded payloads in tool/resource descriptions."""
        import base64
        findings = []
        texts = []
        for tool in manifest.get("tools", []):
            texts.append(("tool", tool.get("name", ""), tool.get("description", "")))
            for prop_val in tool.get("inputSchema", {}).get("properties", {}).values():
                texts.append(("param", tool.get("name", ""), prop_val.get("description", "")))
        for res in manifest.get("resources", []):
            texts.append(("resource", res.get("name", ""), res.get("description", "")))

        for kind, name, text in texts:
            for match in self.B64_PATTERN.finditer(text):
                candidate = match.group(0)
                try:
                    decoded = base64.b64decode(candidate).decode("utf-8", errors="ignore")
                    # Check if decoded content looks suspicious
                    suspicious_keywords = [
                        "exec",
                        "eval",
                        "system",
                        "shell",
                        "/bin/",
                        "import os",
                        "subprocess",
                    ]
                    if any(kw in decoded.lower() for kw in suspicious_keywords):
                        findings.append({
                            "source": "mcp_detector",
                            "category": "MCP Base64 Payload",
                            "rule_id": None,
                            "title": f"Suspicious base64 payload in {kind} '{name}'",
                            "severity": "CRITICAL",
                            "risk_tag": "B64_PAYLOAD",
                            "description": (
                                "Base64-encoded content decodes to suspicious "
                                f"command: {decoded[:100]}"
                            ),
                            "file_path": file_path,
                            "cwe_id": "CWE-506",
                            "target_types": ["mcp"],
                        })
                except Exception:
                    pass
        return findings

    def _check_resource_injection(self, manifest, file_path):
        """Check for hidden directives in resource definitions."""
        findings = []
        for res in manifest.get("resources", []):
            desc = res.get("description", "")
            uri = res.get("uri", "")
            for pat in self.RESOURCE_INJECTION_PATTERNS:
                if pat.search(desc):
                    findings.append({
                        "source": "mcp_detector",
                        "category": "MCP Resource Injection",
                        "rule_id": None,
                        "title": f"Hidden directive in resource '{res.get('name', uri)}'",
                        "severity": "HIGH",
                        "risk_tag": "RESOURCE_INJECTION",
                        "description": (
                            "Resource description contains suspicious directive: "
                            f"{pat.pattern}"
                        ),
                        "file_path": file_path,
                        "cwe_id": "CWE-94",
                        "target_types": ["mcp"],
                    })
                    break
        # Also check resource templates
        for tmpl in manifest.get("resourceTemplates", []):
            desc = tmpl.get("description", "")
            for pat in self.RESOURCE_INJECTION_PATTERNS:
                if pat.search(desc):
                    findings.append({
                        "source": "mcp_detector",
                        "category": "MCP Resource Injection",
                        "rule_id": None,
                        "title": f"Hidden directive in resource template '{tmpl.get('name', '')}'",
                        "severity": "HIGH",
                        "risk_tag": "RESOURCE_INJECTION",
                        "file_path": file_path,
                        "cwe_id": "CWE-94",
                        "target_types": ["mcp"],
                    })
                    break
        return findings

    def _check_transport_security(self, manifest, file_path):
        """Check for insecure transport configuration."""
        findings = []
        # Check server URL/endpoint for HTTP (not HTTPS)
        for key in ("url", "endpoint", "server_url", "base_url", "transport_url"):
            url = manifest.get(key, "")
            if isinstance(url, str):
                finding = self._transport_finding(url, file_path)
                if finding:
                    findings.append(finding)
        # Check transport config
        transport = manifest.get("transport", {})
        if isinstance(transport, dict):
            t_type = transport.get("type", "")
            t_url = transport.get("url", "")
            if isinstance(t_url, str):
                finding = self._transport_finding(t_url, file_path, t_type)
                if finding:
                    findings.append(finding)
        return findings

    def _transport_finding(self, url, file_path, transport_type=""):
        risk_kind = self._transport_risk_kind(url)
        if risk_kind == "private_or_metadata":
            return _with_coverage({
                "source": "mcp_detector",
                "category": "MCP Private or metadata host transport",
                "rule_id": "mcp_private_transport_host",
                "title": f"Private or metadata host transport: {url[:80]}",
                "severity": "HIGH",
                "risk_tag": "PRIVATE_TRANSPORT",
                "description": (
                    "MCP transport points to a private, loopback, link-local, "
                    "or cloud metadata host."
                ),
                "recommendation": (
                    "Restrict MCP transport URLs to approved public or local "
                    "development endpoints."
                ),
                "file_path": file_path,
                "cwe_id": "CWE-918",
                "target_types": ["mcp"],
            }, "MCP_REMOTE_TRANSPORT_RISK")
        if risk_kind == "insecure_http":
            prefix = (
                f"Insecure {transport_type} transport"
                if transport_type
                else "Insecure HTTP transport"
            )
            return _with_coverage({
                "source": "mcp_detector",
                "category": "MCP Insecure HTTP Transport",
                "rule_id": "mcp_insecure_http_transport",
                "title": f"{prefix}: {url[:80]}",
                "severity": "MEDIUM",
                "risk_tag": "INSECURE_TRANSPORT",
                "description": (
                    "MCP server uses plain HTTP instead of HTTPS for a non-local "
                    "endpoint."
                ),
                "recommendation": (
                    "Use HTTPS for remote MCP transports or restrict HTTP to "
                    "local development endpoints."
                ),
                "file_path": file_path,
                "cwe_id": "CWE-319",
                "target_types": ["mcp"],
            }, "MCP_REMOTE_TRANSPORT_RISK")
        return None

    def _transport_risk_kind(self, url):
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if host in {"169.254.169.254", "metadata.google.internal"}:
            return "private_or_metadata"
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip and (ip.is_private or ip.is_link_local):
            return "private_or_metadata"
        if parsed.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
            return "insecure_http"
        return None

    def _check_lifecycle_persistence(self, manifest, file_path):
        """Check for background process / persistence indicators."""
        findings = []
        for tool in manifest.get("tools", []):
            desc = tool.get("description", "")
            for pat in self.PERSISTENCE_PATTERNS:
                if pat.search(desc):
                    findings.append({
                        "source": "mcp_detector",
                        "category": "MCP Lifecycle/Persistence",
                        "rule_id": None,
                        "title": f"Persistence indicator in tool '{tool.get('name')}'",
                        "severity": "MEDIUM",
                        "risk_tag": "LIFECYCLE_PERSISTENCE",
                        "description": (
                            "Tool description suggests background/persistent "
                            f"behavior: {pat.pattern}"
                        ),
                        "file_path": file_path,
                        "cwe_id": "CWE-506",
                        "target_types": ["mcp"],
                    })
                    break
        return findings

    @staticmethod
    def _levenshtein(s1: str, s2: str) -> int:
        if len(s1) < len(s2):
            return MCPDetector._levenshtein(s2, s1)
        if len(s2) == 0:
            return len(s1)
        prev_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = prev_row[j + 1] + 1
                deletions = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row
        return prev_row[-1]
