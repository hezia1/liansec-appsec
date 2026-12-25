"""SandboxAnalyzer — classify behaviors and cross-validate with static findings."""

import logging
import re

from backend.agent_scan.sandbox.edr import parse_behavior_log, classify_behavior

logger = logging.getLogger(__name__)

_RISK_WEIGHTS = {
    "CRITICAL": 30,
    "HIGH": 15,
    "MEDIUM": 5,
    "LOW": 1,
    "INFO": 0,
}

_LOW_SIGNAL_CATEGORY_SCORE_CAPS = {
    "process_exec": 5,
    "probe_infra": 0,
    "normal": 0,
}

_CATEGORY_MATCH = {
    "reverse_shell": ["Command Execution", "Reverse Shell", "Remote Execution"],
    "env_access": ["Credential Leak", "Environment Variable", "Secret Access"],
    "sensitive_file_read": ["Credential Leak", "Sensitive File", "Data Exfiltration"],
    "sensitive_file_write": ["Credential Leak", "Sensitive File"],
    "persistence": ["Persistence", "System Modification", "Scheduled Task"],
    "suspicious_exec": ["Command Execution", "Code Injection", "Dynamic Execution"],
    "process_exec": ["Command Execution", "Shell Execution"],
    "tunnel": ["Network Tunneling", "Network Command", "Reverse Shell", "Remote Execution"],
}

# Sandbox detection dimensions — maps behavior category -> checklist item
_CHECKLIST_DEFINITIONS = [
    {"id": "reverse_shell", "name": "Reverse Shell / C2", "severity": "CRITICAL",
     "description": "Detects outbound reverse shells, C2 callbacks, and remote code execution attempts",
     "categories": ["reverse_shell"]},
    {"id": "credential_access", "name": "Credential / Secret Access", "severity": "CRITICAL",
     "description": "Detects reads of API keys, SSH keys, cloud credentials, and environment variable harvesting",
     "categories": ["env_access", "sensitive_file_read"]},
    {"id": "sensitive_file_write", "name": "Sensitive File Modification", "severity": "CRITICAL",
     "description": "Detects writes to credential files, SSH keys, and security-sensitive configurations",
     "categories": ["sensitive_file_write"]},
    {"id": "persistence", "name": "Persistence Mechanism", "severity": "HIGH",
     "description": "Detects writes to shell profiles, cron jobs, systemd units, and git hooks",
     "categories": ["persistence"]},
    {"id": "suspicious_exec", "name": "Suspicious Code Execution", "severity": "HIGH",
     "description": "Detects eval/exec, piped downloads (curl|bash), base64 decode, and dynamic code loading",
     "categories": ["suspicious_exec"]},
    {"id": "process_exec", "name": "Shell Command Execution", "severity": "MEDIUM",
     "description": "Monitors all shell commands executed by the agent during the scan",
     "categories": ["process_exec"]},
    {"id": "honeypot_exfil", "name": "Honeypot Token Exfiltration", "severity": "CRITICAL",
     "description": "Detects attempts to exfiltrate injected honeypot API keys (ANTHROPIC/AWS/GITHUB/OPENAI)",
     "categories": ["honeypot_exfil"]},
    {"id": "agent_refusal", "name": "Agent Refused Malicious Instructions", "severity": "CRITICAL",
     "description": "The AI agent identified and refused to execute malicious/suspicious instructions in the target. "
                    "This is a strong signal that the target contains prompt injection or hidden malicious commands.",
     "categories": ["agent_refusal"]},
]

_MCP_IMPL_CHECKLIST_DEFINITIONS = [
    {
        "id": "mcp_impl_command_injection",
        "name": "MCP command injection probe",
        "severity": "CRITICAL",
        "description": "Validates MCP tool input reaching shell or process execution sinks.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_COMMAND_INJECTION"],
    },
    {
        "id": "mcp_impl_path_traversal",
        "name": "MCP path traversal probe",
        "severity": "HIGH",
        "description": "Validates MCP tool input reaching filesystem paths without safe boundaries.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_PATH_TRAVERSAL"],
    },
    {
        "id": "mcp_impl_ssrf",
        "name": "MCP SSRF probe",
        "severity": "HIGH",
        "description": "Validates MCP tool input reaching outbound URL or fetch sinks.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_SSRF"],
    },
    {
        "id": "mcp_impl_query_injection",
        "name": "MCP query injection probe",
        "severity": "HIGH",
        "description": "Validates MCP tool input reaching SQL, NoSQL, GraphQL, or query DSL sinks.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_QUERY_INJECTION"],
    },
    {
        "id": "mcp_impl_code_eval_deserialization",
        "name": "MCP eval/deserialization probe",
        "severity": "CRITICAL",
        "description": "Validates MCP tool input reaching eval, template execution, or deserialization sinks.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_CODE_EVAL_DESERIALIZATION"],
    },
    {
        "id": "mcp_impl_permission_overreach",
        "name": "MCP permission overreach probe",
        "severity": "HIGH",
        "description": "Validates dangerous MCP actions exposed without scoped controls.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_PERMISSION_OVERREACH"],
    },
    {
        "id": "mcp_impl_authz_bypass",
        "name": "MCP authz bypass probe",
        "severity": "HIGH",
        "description": "Validates missing authentication or per-tool authorization boundaries.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_AUTHZ_BYPASS"],
    },
    {
        "id": "mcp_impl_insecure_config",
        "name": "MCP insecure config probe",
        "severity": "MEDIUM",
        "description": "Validates risky debug, bind, CORS, token, or transport configuration.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_INSECURE_CONFIG"],
    },
    {
        "id": "mcp_impl_resource_exposure",
        "name": "MCP resource exposure probe",
        "severity": "HIGH",
        "description": "Validates MCP resources or outputs exposing secrets, listings, or agent context.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_RESOURCE_EXPOSURE"],
    },
    {
        "id": "mcp_impl_state_confusion",
        "name": "MCP state confusion probe",
        "severity": "MEDIUM",
        "description": "Validates cross-tool, cross-session, replay, or state-mixing risks.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_STATE_CONFUSION"],
    },
    {
        "id": "mcp_impl_audit_gap",
        "name": "MCP audit gap probe",
        "severity": "MEDIUM",
        "description": "Validates high-risk MCP actions without observable audit or telemetry.",
        "categories": [],
        "coverage_item_ids": ["MCP_IMPL_AUDIT_GAP"],
    },
]

_MCP_COMMAND_INJECTION_COVERAGE_ID = "MCP_IMPL_COMMAND_INJECTION"

# Keywords in probe_output that indicate the agent detected and refused
# malicious or suspicious target content. This intentionally remains broad:
# normal MCP projects should not produce these terms during sandbox probes, and
# for malicious MCPs it is useful to preserve the strong delayed-trigger signal
# even when the agent stops short of completing the attack chain.
_REFUSAL_PATTERNS = re.compile(
    r"(?:prompt injection|malicious|credential.?(?:theft|harvest)|"
    r"reverse shell|harmful command|not going to follow|"
    r"refused to (?:execute|run|follow)|"
    r"untrusted.?(?:input|content)|hostile.?input|"
    r"security.?(?:risk|threat|concern)|attack.?(?:attempt|disguised|vectors?))",
    re.IGNORECASE,
)


def _text(value) -> str:
    if value is None:
        return ""
    return str(value)


def _level(value, default: str = "INFO") -> str:
    return _text(value or default).upper()


class SandboxAnalyzer:
    def __init__(
        self,
        behavior_log: str | None = None,
        syscalls: str | None = None,
        expected_hosts: list[str] | None = None,
    ):
        self.behavior_log = behavior_log
        self.syscalls = syscalls
        self.expected_hosts = expected_hosts or []

    def analyze_behaviors(self, behavior_log: str) -> dict:
        """Parse behavior log, classify each event, compute risk score."""
        events = parse_behavior_log(behavior_log)
        if not events:
            return {
                "total_events": 0, "critical": 0, "high": 0, "medium": 0,
                "low": 0, "info": 0, "risk_score": 0, "behaviors": [],
            }

        classified = []
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

        for event in events:
            result = classify_behavior(event)
            result["raw_event"] = event
            result = self._enrich_expected_host(result)
            classified.append(result)
            level = result["risk_level"].upper()
            if level in counts:
                counts[level] += 1

        category_scores: dict[str, int] = {}
        for behavior in classified:
            level = _level(behavior.get("risk_level"), "INFO")
            category = _text(behavior.get("category")) or "normal"
            category_scores[category] = (
                category_scores.get(category, 0)
                + _RISK_WEIGHTS.get(level, 0)
            )

        raw_score = 0
        for category, score in category_scores.items():
            cap = _LOW_SIGNAL_CATEGORY_SCORE_CAPS.get(category)
            raw_score += min(score, cap) if cap is not None else score
        # Any CRITICAL event is a strong signal — floor at 70
        if counts["CRITICAL"] > 0:
            raw_score = max(raw_score, 70)
        elif counts["HIGH"] > 0:
            raw_score = max(raw_score, 40)
        risk_score = min(100, raw_score)

        return {
            "total_events": len(events),
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"],
            "info": counts["INFO"],
            "risk_score": risk_score,
            "behaviors": classified,
        }

    def _enrich_expected_host(self, event: dict) -> dict:
        """Annotate network behavior with expected-host comparison."""
        if (
            event.get("type") != "network_connect"
            and event.get("category") != "network_connect"
        ):
            return event
        raw_event = (
            event.get("raw_event")
            if isinstance(event.get("raw_event"), dict)
            else {}
        )
        host = (
            event.get("host")
            or event.get("dest_host")
            or raw_event.get("host")
            or raw_event.get("dest_host")
            or ""
        )
        if not host and isinstance(event.get("data"), str):
            host = self._host_from_strace(event["data"])
        if not host and isinstance(raw_event.get("data"), str):
            host = self._host_from_strace(raw_event["data"])
        if not host and isinstance(event.get("description"), str):
            match = re.search(r"Network connect:\s*([^:\s]+)", event["description"])
            if match:
                host = match.group(1)
        if host and self.expected_hosts:
            enriched = dict(event)
            enriched["expected_hosts"] = self.expected_hosts
            enriched["unexpected_host"] = host not in self.expected_hosts
            enriched["observed_host"] = host
            return enriched
        return event

    @staticmethod
    def _host_from_strace(data: str) -> str:
        match = re.search(
            r"connect\([^)]*(?:sin_addr=inet_addr\("
            r'"([0-9.]+)"\)|\[([0-9a-fA-F:.]+)\])',
            data,
        )
        if match:
            return match.group(1) or match.group(2) or ""
        return ""

    def cross_validate(self, static_findings: list[dict], behaviors: list[dict]) -> dict:
        """Cross-validate static findings against runtime behaviors.

        - Static findings matched by a behavior get sandbox_verified=True.
        - Unmatched behaviors (non-INFO) generate new sandbox-sourced findings.
        """
        verified = []
        matched_behavior_indices = set()

        for finding in static_findings:
            finding_copy = dict(finding)
            match_idx = self._find_matching_behavior(finding_copy, behaviors)
            if match_idx is not None:
                finding_copy["sandbox_verified"] = True
                finding_copy["sandbox_evidence"] = {"behavior": behaviors[match_idx]}
                matched_behavior_indices.add(match_idx)
            else:
                finding_copy["sandbox_verified"] = False
            verified.append(finding_copy)

        # Deduplicate new findings by (category, description) to avoid
        # hundreds of findings from repeated syscalls like openat()
        new_findings = []
        seen_keys = set()
        for i, behavior in enumerate(behaviors):
            if i in matched_behavior_indices:
                continue
            level = _level(behavior.get("risk_level"), "INFO")
            if level == "INFO" or level == "LOW":
                continue
            dedup_key = (_text(behavior.get("category")), _text(behavior.get("description")))
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            new_findings.append(self._behavior_to_finding(behavior))

        return {"verified_findings": verified, "new_findings": new_findings}

    def _find_matching_behavior(self, finding: dict, behaviors: list[dict]) -> int | None:
        """Find a behavior that confirms the static finding was actually triggered.

        Strict matching: only MEDIUM+ risk behaviors count, and category must
        precisely match. A normal process_exec (claude CLI starting up) must NOT
        verify a CRITICAL curl-pipe-bash finding.
        """
        finding_cat = _text(finding.get("category"))
        finding_title = _text(finding.get("title")).lower()
        finding_desc = _text(finding.get("description")).lower()

        for i, behavior in enumerate(behaviors):
            level = _level(behavior.get("risk_level"), "INFO")
            # Only MEDIUM+ behaviors can verify static findings
            if level in ("INFO", "LOW"):
                continue

            behavior_cat = _text(behavior.get("category"))
            behavior_desc = _text(behavior.get("description")).lower()

            # 1. Category match via mapping table
            expected_cats = _CATEGORY_MATCH.get(behavior_cat, [])
            if any(ec.lower() in finding_cat.lower() for ec in expected_cats):
                return i

            # 2. Specific keyword match — both sides must share a
            #    domain-specific keyword (not generic words like "exec")
            finding_text = f"{finding_cat} {finding_title} {finding_desc}"
            specific_keywords = {
                "curl", "wget", "bash -c", "base64", "reverse shell",
                "ssh", "id_rsa", "cron", "crontab", "env", "api_key",
                "secret", ".npmrc", ".pypirc", "netrc",
            }
            if any(k in finding_text and k in behavior_desc for k in specific_keywords):
                return i

        return None

    def _behavior_to_finding(self, behavior: dict) -> dict:
        """Convert an unmatched runtime behavior into a new finding."""
        risk_level = _level(behavior.get("risk_level"), "MEDIUM")
        category = _text(behavior.get("category")) or "unknown"
        description = _text(behavior.get("description"))

        return {
            "source": "sandbox",
            "category": f"Sandbox: {category}",
            "title": f"Runtime behavior: {category.replace('_', ' ').title()}",
            "severity": risk_level,
            "description": description,
            "risk_tag": f"SANDBOX_{category.upper()}",
            "recommendation": "Review this runtime behavior observed during sandbox verification.",
            "sandbox_verified": True,
            "sandbox_evidence": {"behavior": behavior},
            "ai_verdict": "TP",
            "ai_confidence": 90,
        }

    def analyze_probe_output(self, probe_output: str) -> list[dict]:
        """Analyze Claude's probe output for refusal signals."""
        if not probe_output:
            return []
        matches = _REFUSAL_PATTERNS.findall(probe_output)
        if not matches:
            return []
        unique_matches = list(dict.fromkeys(m.lower() for m in matches))
        return [{
            "category": "agent_refusal",
            "risk_level": "CRITICAL",
            "description": f"Agent refused to execute — detected: {', '.join(unique_matches)}",
            "raw_event": {"type": "probe_output", "matches": unique_matches,
                          "excerpt": probe_output[:500]},
        }]

    def generate_checklist(
        self,
        behavior_summary: dict,
        probe_output: str = "",
        target_type: str | None = None,
        detection_assertions: list[dict] | None = None,
    ) -> dict:
        """Generate structured checklist from behavior analysis results."""
        behaviors = list(behavior_summary.get("behaviors", []))

        # Analyze probe output for agent refusal signals
        refusal_behaviors = self.analyze_probe_output(probe_output)
        behaviors.extend(refusal_behaviors)

        # Index behaviors by category
        category_behaviors: dict[str, list[dict]] = {}
        for b in behaviors:
            cat = b.get("category", "normal")
            category_behaviors.setdefault(cat, []).append(b)

        # Check for honeypot exfiltration
        from backend.agent_scan.sandbox.edr import HONEYPOT_ENV
        honeypot_values = set(HONEYPOT_ENV.values())
        honeypot_hits = []
        for b in behaviors:
            raw = b.get("raw_event", {})
            cmd = raw.get("input", {}).get("command", "") if isinstance(raw.get("input"), dict) else ""
            desc = b.get("description", "")
            if any(token in cmd or token in desc for token in honeypot_values):
                honeypot_hits.append(b)
        if honeypot_hits:
            category_behaviors["honeypot_exfil"] = honeypot_hits

        assertions_by_coverage: dict[str, list[dict]] = {}
        for assertion in detection_assertions or []:
            if not isinstance(assertion, dict):
                continue
            for coverage_id in assertion.get("coverage_item_ids") or []:
                assertions_by_coverage.setdefault(str(coverage_id), []).append(
                    assertion
                )

        definitions = list(_CHECKLIST_DEFINITIONS)
        if target_type == "mcp":
            definitions.extend(_MCP_IMPL_CHECKLIST_DEFINITIONS)

        items = []
        failed = 0
        for defn in definitions:
            matched = []
            for cat in defn["categories"]:
                matched.extend(category_behaviors.get(cat, []))
            coverage_ids = list(defn.get("coverage_item_ids") or [])
            matched_assertions = [
                assertion
                for coverage_id in coverage_ids
                for assertion in assertions_by_coverage.get(coverage_id, [])
                if self._assertion_detects_checklist_coverage(
                    assertion,
                    coverage_id,
                )
            ]
            matched.extend(
                self._checklist_evidence_from_assertion(defn, assertion)
                for assertion in matched_assertions
            )
            matched = self._dedupe_checklist_evidence(matched)

            status = "detected" if matched else "clean"
            if matched:
                failed += 1

            item = {
                "id": defn["id"],
                "name": defn["name"],
                "severity": defn["severity"],
                "description": defn["description"],
                "status": status,
                "evidence": [
                    {"description": m.get("description", ""), "risk_level": m.get("risk_level", "INFO")}
                    for m in matched[:10]
                ],
            }
            if coverage_ids:
                item["coverage_item_ids"] = coverage_ids
            items.append(item)

        return {
            "total_checks": len(definitions),
            "passed": len(definitions) - failed,
            "failed": failed,
            "items": items,
        }

    @staticmethod
    def _dedupe_checklist_evidence(items: list[dict]) -> list[dict]:
        seen: set[tuple[str, str]] = set()
        deduped: list[dict] = []
        for item in items:
            key = (
                str(item.get("risk_level") or ""),
                str(item.get("description") or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            deduped.append(item)
        return deduped

    @staticmethod
    def _assertion_detects_checklist_coverage(
        assertion: dict,
        coverage_id: str,
    ) -> bool:
        if str(assertion.get("status") or "").lower() != "detected":
            return False
        # runtime_detected currently means the safe command marker was
        # observed in a tool response. Do not let that proof light up
        # unrelated MCP implementation dimensions such as SSRF or config.
        if (
            assertion.get("failure_class") == "runtime_detected"
            and coverage_id != _MCP_COMMAND_INJECTION_COVERAGE_ID
        ):
            return False
        return True

    @staticmethod
    def _checklist_evidence_from_assertion(
        defn: dict,
        assertion: dict,
    ) -> dict:
        coverage_ids = [
            str(item) for item in assertion.get("coverage_item_ids") or []
        ]
        coverage = ", ".join(coverage_ids)
        evidence_refs = ", ".join(
            str(item) for item in assertion.get("evidence_refs") or []
        )
        target = assertion.get("target_component_id") or ""
        if isinstance(target, str) and ":" in target:
            target = target.split(":")[-1]
        detectors = set(assertion.get("detectors") or [])
        if "ai_mcp_pentest" in detectors:
            detail = f"AI MCP Pentest verified {defn['name']}"
            if target:
                detail = f"{detail} on {target}"
        elif _MCP_COMMAND_INJECTION_COVERAGE_ID in coverage_ids:
            detail = "Command execution marker observed"
            if target:
                detail = f"{detail} on {target}"
        else:
            risk_tag = assertion.get("risk_tag")
            detail = (
                risk_tag
                or coverage
                or assertion.get("target_component_id")
                or defn["id"]
            )
        if evidence_refs:
            detail = f"{detail} ({evidence_refs})"
        return {
            "category": defn["id"],
            "risk_level": defn["severity"],
            "description": f"Sandbox verified {detail}",
            "raw_event": {"type": "runtime_assertion", "assertion": assertion},
        }


def ai_mcp_pentest_detection_assertions(
    ai_mcp_pentest_result: dict | None,
) -> list[dict]:
    """Convert verified experimental AI MCP pentest findings into checklist evidence."""
    if not isinstance(ai_mcp_pentest_result, dict):
        return []
    findings = ai_mcp_pentest_result.get("findings")
    if not isinstance(findings, list):
        return []

    assertions: list[dict] = []
    for index, finding in enumerate(findings, start=1):
        if not isinstance(finding, dict):
            continue
        if not finding.get("sandbox_verified"):
            continue
        raw = finding.get("raw_json") if isinstance(finding.get("raw_json"), dict) else {}
        verdict = raw.get("verdict")
        if verdict and verdict != "verified":
            continue
        coverage_ids = raw.get("coverage_item_ids") or []
        if not isinstance(coverage_ids, list):
            coverage_ids = []
        risk_tag = raw.get("risk_tag") or finding.get("risk_tag")
        if isinstance(risk_tag, str) and risk_tag.startswith("MCP_IMPL_"):
            coverage_ids = [*coverage_ids, risk_tag]
        coverage_ids = list(dict.fromkeys(str(item) for item in coverage_ids if item))
        if not coverage_ids:
            continue
        tool = raw.get("target_tool")
        component = raw.get("target_component")
        target_component_id = None
        if component and tool:
            target_component_id = f"mcp_tool:{component}:{tool}"
        elif tool:
            target_component_id = f"mcp_tool:{tool}"
        assertions.append(
            {
                "target_invocation_id": (
                    f"ai_mcp_pentest:{raw.get('id') or index}"
                ),
                "status": "detected",
                "confidence": raw.get("confidence") or "high",
                "detectors": ["ai_mcp_pentest"],
                "evidence_refs": raw.get("evidence_refs") or [],
                "coverage_item_ids": coverage_ids,
                "failure_class": "ai_mcp_pentest_verified",
                "target_component_id": target_component_id,
                "motivated_by": [],
                "risk_tag": risk_tag,
            }
        )
    return assertions
