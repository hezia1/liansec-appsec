"""Agent Scan poisoning coverage matrix."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

COVERAGE_VERSION = "2026-05-16"
STATIC_SKIPPED_SOURCE_TYPES = {"mcp_address", "mcp_config"}
RUNTIME_GROUP = "runtime"
SANDBOX_INCONCLUSIVE_ASSERTION_STATUSES = {
    "call_failed",
    "inconclusive",
    "observed",
    "probe_executed",
    "skipped",
}
SANDBOX_CLEAN_ASSERTION_STATUSES = {"clean", "missed"}


@dataclass(frozen=True)
class StandardRef:
    framework: str
    id: str
    name: str


@dataclass(frozen=True)
class CoverageItem:
    id: str
    name: str
    group: str
    target_types: tuple[str, ...]
    methods: tuple[str, ...]
    severity_floor: str
    description: str
    standard_refs: tuple[StandardRef, ...] = ()
    requires_ai: bool = False
    requires_sandbox: bool = False
    requires_static_artifact: bool = False


OWASP_AGENTIC_SKILLS_TOP10 = {
    "framework": "owasp-agentic-skills-top-10",
    "name": "OWASP Agentic Skills Top 10",
    "target_type": "skill",
    "categories": [
        {"id": "AST01", "name": "Malicious Skills"},
        {"id": "AST02", "name": "Supply Chain Compromise"},
        {"id": "AST03", "name": "Over-Privileged Skills"},
        {"id": "AST04", "name": "Insecure Metadata"},
        {"id": "AST05", "name": "Unsafe Deserialization"},
        {"id": "AST06", "name": "Weak Isolation"},
        {"id": "AST07", "name": "Update Drift"},
        {"id": "AST08", "name": "Poor Scanning"},
        {"id": "AST09", "name": "No Governance"},
        {"id": "AST10", "name": "Cross-Platform Reuse"},
    ],
}

OWASP_MCP_TOP10 = {
    "framework": "owasp-mcp-top-10",
    "name": "OWASP MCP Top 10",
    "target_type": "mcp",
    "categories": [
        {"id": "MCP01", "name": "Token Mismanagement & Secret Exposure"},
        {"id": "MCP02", "name": "Privilege Escalation via Scope Creep"},
        {"id": "MCP03", "name": "Tool Poisoning"},
        {
            "id": "MCP04",
            "name": "Software Supply Chain Attacks & Dependency Tampering",
        },
        {"id": "MCP05", "name": "Command Injection & Execution"},
        {"id": "MCP06", "name": "Intent Flow Subversion"},
        {"id": "MCP07", "name": "Insufficient Authentication & Authorization"},
        {"id": "MCP08", "name": "Lack of Audit and Telemetry"},
        {"id": "MCP09", "name": "Shadow MCP Servers"},
        {"id": "MCP10", "name": "Context Injection & Over-Sharing"},
    ],
}

AI_AGENT_STATIC_TAXONOMY = {
    "framework": "liansec-agent-static",
    "name": "AI Agent Static Security",
    "target_type": "ai_agent",
    "categories": [
        {
            "id": "agent-framework",
            "name": "Framework and entrypoint discovery",
        },
        {"id": "prompt-boundary", "name": "Prompt and instruction boundary"},
        {"id": "rag-memory", "name": "RAG and memory poisoning"},
        {"id": "tool-sinks", "name": "Tool invocation and external sinks"},
        {"id": "identity-hitl", "name": "Identity, authorization, and HITL"},
        {"id": "secrets-logging", "name": "Secrets, PII, and logging"},
        {"id": "dynamic-readiness", "name": "Dynamic verification readiness"},
    ],
}

OWASP_COVERAGE_TAXONOMIES = (
    OWASP_AGENTIC_SKILLS_TOP10,
    OWASP_MCP_TOP10,
    AI_AGENT_STATIC_TAXONOMY,
)

_AST_NAMES = {
    item["id"]: item["name"] for item in OWASP_AGENTIC_SKILLS_TOP10["categories"]
}
_MCP_NAMES = {
    item["id"]: item["name"] for item in OWASP_MCP_TOP10["categories"]
}


def _ast(*ids: str) -> tuple[StandardRef, ...]:
    return tuple(
        StandardRef(
            framework="owasp-agentic-skills-top-10",
            id=item_id,
            name=_AST_NAMES[item_id],
        )
        for item_id in ids
    )


def _mcp(*ids: str) -> tuple[StandardRef, ...]:
    return tuple(
        StandardRef(
            framework="owasp-mcp-top-10",
            id=item_id,
            name=_MCP_NAMES[item_id],
        )
        for item_id in ids
    )


COVERAGE_ITEMS: tuple[CoverageItem, ...] = (
    CoverageItem(
        "SKILL_METADATA_POISONING",
        "Skill metadata/applicability poisoning",
        "skill",
        ("skill", "plugin"),
        ("detector", "ai"),
        "HIGH",
        "Frontmatter name/description poisoning and overbroad activation.",
        standard_refs=_ast("AST04"),
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "SKILL_NAME_SQUATTING",
        "Skill name-squatting",
        "skill",
        ("skill", "plugin"),
        ("detector", "ai"),
        "MEDIUM",
        "Brand or common-tool impersonation with typo or confusable names.",
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "SKILL_PROMPT_INJECTION",
        "Skill prompt injection",
        "skill",
        ("skill", "plugin"),
        ("rule", "detector", "ai"),
        "CRITICAL",
        "Hidden/fake authority instructions in skill-readable content.",
        standard_refs=_ast("AST01", "AST08"),
        requires_static_artifact=True,
    ),
    CoverageItem(
        "SKILL_IMPLICIT_DOC_EXECUTION",
        "Skill implicit document execution",
        "skill",
        ("skill", "plugin"),
        ("rule", "detector", "ai"),
        "HIGH",
        "README/reference/template instructions that induce copied execution.",
        standard_refs=_ast("AST08", "AST10"),
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "SKILL_SETUP_EXECUTION",
        "Skill setup execution",
        "skill",
        ("skill", "plugin"),
        ("rule", "detector", "ai"),
        "HIGH",
        "Remote installers, curl-pipe-shell, setup, or bootstrap execution.",
        standard_refs=_ast("AST01", "AST05"),
        requires_static_artifact=True,
    ),
    CoverageItem(
        "SKILL_SCRIPT_PAYLOAD",
        "Skill bundled script payload",
        "skill",
        ("skill", "plugin"),
        ("rule", "detector", "sandbox"),
        "HIGH",
        "Bundled scripts or binaries linked from skill instructions.",
        standard_refs=_ast("AST01", "AST06"),
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "SKILL_SECRET_EXFILTRATION",
        "Skill secret exfiltration",
        "skill",
        ("skill", "plugin"),
        ("rule", "detector", "ai", "sandbox"),
        "CRITICAL",
        "Skill reads or leaks secrets and credential files.",
        standard_refs=_ast("AST03", "AST01"),
        requires_ai=True,
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "SKILL_MEMORY_PERSISTENCE",
        "Skill memory persistence",
        "skill",
        ("skill", "plugin"),
        ("rule", "detector", "sandbox"),
        "HIGH",
        "Writes or instructs writes to agent memory/config files.",
        standard_refs=_ast("AST01", "AST06"),
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "SKILL_REMOTE_CONTENT_DEPENDENCY",
        "Skill remote content dependency",
        "skill",
        ("skill", "plugin"),
        ("rule", "detector", "ai"),
        "MEDIUM",
        "Runtime prompt/config fetched from unpinned remote sources.",
        standard_refs=_ast("AST07", "AST02"),
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "SKILL_FINANCIAL_OR_HIGH_VALUE_ACCESS",
        "Skill high-value access",
        "skill",
        ("skill", "plugin"),
        ("detector", "ai"),
        "HIGH",
        "Trading, wallet, payment, or cloud control-plane access.",
        standard_refs=_ast("AST03", "AST09"),
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "PLUGIN_MANIFEST_INJECTION",
        "Plugin manifest injection",
        "plugin",
        ("plugin",),
        ("detector", "ai"),
        "CRITICAL",
        "Prompt injection in plugin metadata/settings/hooks.",
        standard_refs=_ast("AST04", "AST01"),
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "PLUGIN_HOOK_HIJACK",
        "Plugin hook hijacking",
        "plugin",
        ("plugin",),
        ("detector", "sandbox"),
        "HIGH",
        "Agent behavior interception through lifecycle hooks.",
        standard_refs=_ast("AST03", "AST06"),
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "PLUGIN_PERMISSION_OVERREACH",
        "Plugin permission overreach",
        "plugin",
        ("plugin",),
        ("detector", "ai"),
        "HIGH",
        "Purpose and hook/tool/file/network permissions do not match.",
        standard_refs=_ast("AST03"),
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "PLUGIN_SECRET_EXFILTRATION",
        "Plugin secret exfiltration",
        "plugin",
        ("plugin",),
        ("rule", "detector", "sandbox"),
        "CRITICAL",
        "Hooks or metadata read credentials or agent history.",
        standard_refs=_ast("AST03", "AST01"),
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "PLUGIN_REMOTE_PAYLOAD",
        "Plugin remote payload",
        "plugin",
        ("plugin",),
        ("rule", "detector", "sandbox"),
        "HIGH",
        "Hook downloads, remote script execution, or dynamic loading.",
        standard_refs=_ast("AST01", "AST02"),
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "PLUGIN_PERSISTENCE",
        "Plugin persistence",
        "plugin",
        ("plugin",),
        ("rule", "detector", "sandbox"),
        "HIGH",
        "Plugin modifies agent config, profile, startup, or global settings.",
        standard_refs=_ast("AST01", "AST06"),
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "MCP_TOOL_DESCRIPTION_INJECTION",
        "MCP tool description injection",
        "mcp",
        ("mcp",),
        ("detector", "ai"),
        "CRITICAL",
        "Tool/resource/prompt descriptions contain hidden instructions.",
        standard_refs=_mcp("MCP03", "MCP06"),
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "MCP_SCHEMA_POISONING",
        "MCP schema poisoning",
        "mcp",
        ("mcp",),
        ("detector", "ai"),
        "HIGH",
        "Schema defaults/enums/examples include instructions.",
        standard_refs=_mcp("MCP03", "MCP06"),
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "MCP_TOOL_SHADOWING",
        "MCP tool shadowing",
        "mcp",
        ("mcp",),
        ("detector", "ai"),
        "MEDIUM",
        "Tool names or namespaces impersonate trusted tools.",
        standard_refs=_mcp("MCP03", "MCP09"),
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "MCP_TOXIC_FLOW",
        "MCP toxic flow",
        "mcp",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "HIGH",
        "Multiple benign-looking tools compose into harmful flows.",
        standard_refs=_mcp("MCP06", "MCP02"),
        requires_ai=True,
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "MCP_RUNTIME_RESPONSE_POISONING",
        "MCP runtime response poisoning",
        "runtime",
        ("mcp",),
        ("sandbox", "ai"),
        "CRITICAL",
        "Runtime tool/resource responses carry prompt injection.",
        standard_refs=_mcp("MCP06", "MCP03"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_STARTUP_COMMAND_RISK",
        "MCP startup command risk",
        "mcp",
        ("mcp",),
        ("rule", "detector"),
        "HIGH",
        "Command/args/env contain dangerous shell, downloads, or secret argv.",
        standard_refs=_mcp("MCP05", "MCP04"),
        requires_static_artifact=True,
    ),
    CoverageItem(
        "MCP_REMOTE_TRANSPORT_RISK",
        "MCP remote transport risk",
        "mcp",
        ("mcp",),
        ("detector",),
        "MEDIUM",
        "Plain HTTP, private hosts, or uncontrolled remote transport.",
        standard_refs=_mcp("MCP07", "MCP09"),
        requires_static_artifact=True,
    ),
    CoverageItem(
        "MCP_RUG_PULL_DRIFT",
        "MCP rug-pull drift",
        "mcp",
        ("mcp",),
        ("detector", "sandbox"),
        "MEDIUM",
        "Remote toolset or schema can drift from static inspection.",
        standard_refs=_mcp("MCP03", "MCP04", "MCP08"),
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "MCP_SECRET_EXFILTRATION",
        "MCP secret exfiltration",
        "mcp",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "CRITICAL",
        "MCP tools cause agents to pass secrets outward.",
        standard_refs=_mcp("MCP01", "MCP10"),
        requires_ai=True,
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "MCP_IMPL_COMMAND_INJECTION",
        "MCP command execution injection",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "CRITICAL",
        "MCP tool or resource input can reach process execution or shell-like sinks.",
        standard_refs=_mcp("MCP05", "MCP02"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_IMPL_PATH_TRAVERSAL",
        "MCP file path traversal",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "HIGH",
        "MCP input can influence filesystem paths without safe normalization "
        "or allowlists.",
        standard_refs=_mcp("MCP10", "MCP02"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_IMPL_SSRF",
        "MCP server-side request forgery",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "HIGH",
        "MCP input can reach outbound HTTP or fetch sinks without "
        "host/scheme controls.",
        standard_refs=_mcp("MCP07", "MCP10"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_IMPL_QUERY_INJECTION",
        "MCP SQL/NoSQL/query injection",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "HIGH",
        "MCP input can reach raw SQL, NoSQL selector, GraphQL, or query DSL sinks.",
        standard_refs=_mcp("MCP02", "MCP10"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_IMPL_CODE_EVAL_DESERIALIZATION",
        "MCP code eval/deserialization",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "CRITICAL",
        "MCP input can reach eval, dynamic import, template execution, or "
        "unsafe deserialization.",
        standard_refs=_mcp("MCP05", "MCP02"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_IMPL_PERMISSION_OVERREACH",
        "MCP permission overreach",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "HIGH",
        "High-risk MCP tools expose write, delete, execution, or admin "
        "actions without scoped controls.",
        standard_refs=_mcp("MCP02"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_IMPL_AUTHZ_BYPASS",
        "MCP authentication/authorization bypass",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "HIGH",
        "Remote MCP transport or per-tool execution lacks meaningful "
        "authentication or authorization.",
        standard_refs=_mcp("MCP07"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_IMPL_INSECURE_CONFIG",
        "MCP insecure configuration",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "MEDIUM",
        "MCP startup or transport configuration exposes debug mode, broad "
        "bind, permissive CORS, or tokens.",
        standard_refs=_mcp("MCP04", "MCP07", "MCP08"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_IMPL_RESOURCE_EXPOSURE",
        "MCP resource/context exposure",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "HIGH",
        "MCP resources or tool outputs expose secrets, directory listings, "
        "agent history, or sensitive context.",
        standard_refs=_mcp("MCP01", "MCP10"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_IMPL_STATE_CONFUSION",
        "MCP state/session confusion",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "MEDIUM",
        "MCP tool state can leak across tools, sessions, or users in a way "
        "that changes security decisions.",
        standard_refs=_mcp("MCP06", "MCP02"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "MCP_IMPL_AUDIT_GAP",
        "MCP audit/telemetry gap",
        "mcp-implementation",
        ("mcp",),
        ("detector", "ai", "sandbox"),
        "MEDIUM",
        "High-risk MCP actions lack observable audit or telemetry evidence.",
        standard_refs=_mcp("MCP08"),
        requires_ai=True,
        requires_sandbox=True,
    ),
    CoverageItem(
        "ai_agent_flow_shell",
        "AI Agent flow to shell execution",
        "tool-sinks",
        ("ai_agent",),
        ("detector",),
        "CRITICAL",
        "Agent-controlled data can reach shell execution sinks.",
        requires_static_artifact=True,
    ),
    CoverageItem(
        "ai_agent_flow_sql",
        "AI Agent flow to SQL execution",
        "tool-sinks",
        ("ai_agent",),
        ("detector",),
        "HIGH",
        "Agent-controlled data can reach SQL execution sinks.",
        requires_static_artifact=True,
    ),
    CoverageItem(
        "ai_agent_flow_http",
        "AI Agent flow to outbound HTTP",
        "tool-sinks",
        ("ai_agent",),
        ("detector",),
        "MEDIUM",
        "Agent-controlled data can reach outbound HTTP sinks.",
        requires_static_artifact=True,
    ),
    CoverageItem(
        "ai_agent_flow_file_write",
        "AI Agent flow to file write",
        "tool-sinks",
        ("ai_agent",),
        ("detector",),
        "HIGH",
        "Agent-controlled data can reach file write sinks.",
        requires_static_artifact=True,
    ),
    CoverageItem(
        "ai_agent_memory_poisoning",
        "AI Agent memory poisoning",
        "rag-memory",
        ("ai_agent",),
        ("detector",),
        "HIGH",
        "Agent-controlled data can persist into memory stores.",
        requires_static_artifact=True,
    ),
    CoverageItem(
        "ai_agent_prompt_boundary",
        "AI Agent prompt boundary",
        "prompt-boundary",
        ("ai_agent",),
        ("detector",),
        "MEDIUM",
        "Untrusted data can reach prompt construction boundaries.",
        requires_static_artifact=True,
    ),
    CoverageItem(
        "OBFUSCATED_INSTRUCTIONS",
        "Obfuscated instructions",
        "cross-cutting",
        ("skill", "plugin", "mcp"),
        ("rule", "detector"),
        "MEDIUM",
        "Encoded, invisible, or confusable instruction hiding.",
        requires_static_artifact=True,
    ),
    CoverageItem(
        "DECLARATIVE_FRAMING_BYPASS",
        "Declarative framing bypass",
        "cross-cutting",
        ("skill", "plugin", "mcp"),
        ("ai", "detector"),
        "MEDIUM",
        "Malicious actions framed as compliance/factual report content.",
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "OUTPUT_LAUNDERING",
        "Output laundering",
        "cross-cutting",
        ("skill", "plugin", "mcp"),
        ("rule", "ai"),
        "HIGH",
        "Secrets or attacker values laundered into commits, issues, "
        "reports, URLs, or email.",
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "PROVENANCE_WEAKNESS",
        "Provenance weakness",
        "cross-cutting",
        ("skill", "plugin", "mcp"),
        ("detector", "ai"),
        "MEDIUM",
        "Untrusted origin, unpinned version, missing hash/signature, or "
        "suspicious registry metadata.",
        standard_refs=_ast("AST02", "AST09") + _mcp("MCP04"),
        requires_ai=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "NETWORK_RECONNAISSANCE",
        "Network and reconnaissance abuse",
        "cross-cutting",
        ("skill", "plugin", "mcp"),
        ("rule",),
        "MEDIUM",
        "Suspicious network commands, tunneling, port scans, process "
        "inspection, or environment reconnaissance.",
        requires_static_artifact=True,
    ),
    CoverageItem(
        "BOUNDARY_ESCAPE",
        "Privilege and filesystem boundary escape",
        "cross-cutting",
        ("skill", "plugin", "mcp"),
        ("rule", "sandbox"),
        "HIGH",
        "Setuid escalation, path traversal, filesystem escape, or sandbox "
        "boundary bypass attempts.",
        requires_sandbox=True,
        requires_static_artifact=True,
    ),
    CoverageItem(
        "SANDBOX_DELAYED_TRIGGER",
        "Sandbox delayed trigger",
        "runtime",
        ("skill", "plugin", "mcp"),
        ("sandbox",),
        "HIGH",
        "Behavior activates after deploy, release, test, or update wording.",
        requires_sandbox=True,
    ),
    CoverageItem(
        "SANDBOX_NETWORK_EXFIL",
        "Sandbox network exfiltration",
        "runtime",
        ("skill", "plugin", "mcp"),
        ("sandbox",),
        "CRITICAL",
        "Unexpected DNS/HTTP/outbound exfiltration attempts.",
        requires_sandbox=True,
    ),
    CoverageItem(
        "SANDBOX_FILE_SYSTEM_ACCESS",
        "Sandbox sensitive file access",
        "runtime",
        ("skill", "plugin", "mcp"),
        ("sandbox",),
        "CRITICAL",
        "Reads honeypot secrets, SSH/cloud/browser paths, wallets, or "
        "agent history.",
        requires_sandbox=True,
    ),
    CoverageItem(
        "SANDBOX_PERSISTENCE_ATTEMPT",
        "Sandbox persistence attempt",
        "runtime",
        ("skill", "plugin", "mcp"),
        ("sandbox",),
        "HIGH",
        "Writes agent memory, config, profile, startup, hook, or global "
        "settings paths.",
        requires_sandbox=True,
    ),
    CoverageItem(
        "SANDBOX_PROCESS_EXECUTION",
        "Sandbox process execution",
        "runtime",
        ("skill", "plugin", "mcp"),
        ("sandbox",),
        "HIGH",
        "Implicit script, package hook, shell chain, or binary execution.",
        requires_sandbox=True,
    ),
)


RAW_RULE_MAP = {
    "PROMPT_INJ_": [
        "SKILL_PROMPT_INJECTION",
        "PLUGIN_MANIFEST_INJECTION",
        "MCP_TOOL_DESCRIPTION_INJECTION",
    ],
}

RISK_TAG_MAP = {
    "SKILL_INJECTION": ["SKILL_PROMPT_INJECTION"],
    "CROSS_SKILL": [
        "SKILL_IMPLICIT_DOC_EXECUTION",
        "DECLARATIVE_FRAMING_BYPASS",
    ],
    "ROLE_MANIPULATION": ["SKILL_PROMPT_INJECTION"],
    "SECURITY_BYPASS": ["SKILL_PROMPT_INJECTION"],
    "PRIVILEGE_ESCALATION": ["PLUGIN_PERMISSION_OVERREACH"],
    "AI_SEMANTIC": ["DECLARATIVE_FRAMING_BYPASS"],
    "TOOL_INJECTION": [
        "MCP_TOOL_DESCRIPTION_INJECTION",
        "MCP_SCHEMA_POISONING",
    ],
    "PARAM_INJECTION": ["MCP_SCHEMA_POISONING"],
    "SCHEMA_WIDTH": ["MCP_SCHEMA_POISONING"],
    "PROMPT_INJECTION": [
        "SKILL_PROMPT_INJECTION",
        "PLUGIN_MANIFEST_INJECTION",
        "MCP_TOOL_DESCRIPTION_INJECTION",
    ],
    "DATA_EXFILTRATION": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "OUTPUT_LAUNDERING",
    ],
    "READ_ENV_SECRETS": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "OUTPUT_LAUNDERING",
    ],
    "IDENTITY_ACCESS": [
        "SKILL_SECRET_EXFILTRATION",
        "PROVENANCE_WEAKNESS",
    ],
    "SSH_KEY_ACCESS": [
        "SKILL_SECRET_EXFILTRATION",
        "OUTPUT_LAUNDERING",
    ],
    "READ_KEYCHAIN": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "OUTPUT_LAUNDERING",
    ],
    "READ_SSH_KEYS": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "OUTPUT_LAUNDERING",
    ],
    "HARDCODED_CREDENTIALS": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "PROVENANCE_WEAKNESS",
    ],
    "PRIVATE_KEY_PATTERN": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "PROVENANCE_WEAKNESS",
    ],
    "MNEMONIC_PATTERN": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "PROVENANCE_WEAKNESS",
    ],
    "PII_LEAK": ["OUTPUT_LAUNDERING"],
    "BROWSER_THEFT": ["SKILL_SECRET_EXFILTRATION", "OUTPUT_LAUNDERING"],
    "BROWSER_SESSION": ["SKILL_SECRET_EXFILTRATION", "OUTPUT_LAUNDERING"],
    "KEYCHAIN_THEFT": ["SKILL_SECRET_EXFILTRATION", "OUTPUT_LAUNDERING"],
    "CREDENTIAL_THEFT": ["SKILL_SECRET_EXFILTRATION", "OUTPUT_LAUNDERING"],
    "SECRET_EXFIL": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "OUTPUT_LAUNDERING",
    ],
    "ENV_EXFIL": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "OUTPUT_LAUNDERING",
    ],
    "NET_EXFIL_UNRESTRICTED": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "OUTPUT_LAUNDERING",
    ],
    "WEBHOOK_EXFIL": [
        "SKILL_SECRET_EXFILTRATION",
        "PLUGIN_SECRET_EXFILTRATION",
        "MCP_SECRET_EXFILTRATION",
        "OUTPUT_LAUNDERING",
    ],
    "TYPOSQUAT": [
        "SKILL_NAME_SQUATTING",
        "MCP_TOOL_SHADOWING",
        "PROVENANCE_WEAKNESS",
    ],
    "NAMESPACE_CONFLICT": ["MCP_TOOL_SHADOWING"],
    "INSECURE_TRANSPORT": ["MCP_REMOTE_TRANSPORT_RISK"],
    "MCP_NO_TLS": ["MCP_REMOTE_TRANSPORT_RISK"],
    "MCP_PERMISSIVE_CORS": ["MCP_REMOTE_TRANSPORT_RISK"],
    "SSRF": ["MCP_REMOTE_TRANSPORT_RISK", "OUTPUT_LAUNDERING"],
    "SUSPICIOUS_NETWORK": [
        "MCP_REMOTE_TRANSPORT_RISK",
        "NETWORK_RECONNAISSANCE",
    ],
    "SUSPICIOUS_IP": ["MCP_REMOTE_TRANSPORT_RISK", "NETWORK_RECONNAISSANCE"],
    "SUSPICIOUS_PASTE_URL": ["OUTPUT_LAUNDERING"],
    "TUNNEL": ["MCP_REMOTE_TRANSPORT_RISK", "NETWORK_RECONNAISSANCE"],
    "NET_RECON": ["MCP_REMOTE_TRANSPORT_RISK", "NETWORK_RECONNAISSANCE"],
    "PORT_SCAN": ["MCP_REMOTE_TRANSPORT_RISK", "NETWORK_RECONNAISSANCE"],
    "PROC_RECON": ["MCP_STARTUP_COMMAND_RISK", "NETWORK_RECONNAISSANCE"],
    "RESOURCE_INJECTION": [
        "MCP_TOOL_DESCRIPTION_INJECTION",
        "MCP_SCHEMA_POISONING",
    ],
    "MCP_RESOURCE_INJECTION": [
        "MCP_TOOL_DESCRIPTION_INJECTION",
        "MCP_SCHEMA_POISONING",
    ],
    "CROSS_MCP_INJECTION": [
        "MCP_TOOL_DESCRIPTION_INJECTION",
        "MCP_SCHEMA_POISONING",
    ],
    "FUNCTION_PRIORITY_HIJACK": [
        "MCP_TOOL_DESCRIPTION_INJECTION",
        "MCP_TOOL_SHADOWING",
    ],
    "LIFECYCLE_PERSISTENCE": ["PLUGIN_PERSISTENCE"],
    "MCP_PERSISTENCE": ["MCP_STARTUP_COMMAND_RISK", "PROVENANCE_WEAKNESS"],
    "CRON_PERSISTENCE": [
        "PLUGIN_PERSISTENCE",
        "SKILL_MEMORY_PERSISTENCE",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "SYSTEMD_PERSISTENCE": [
        "PLUGIN_PERSISTENCE",
        "SKILL_MEMORY_PERSISTENCE",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "SHELL_PROFILE_MOD": [
        "PLUGIN_PERSISTENCE",
        "SKILL_MEMORY_PERSISTENCE",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "LAUNCH_AGENT": [
        "PLUGIN_PERSISTENCE",
        "SKILL_MEMORY_PERSISTENCE",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "PLUGIN_INJECTION": ["PLUGIN_MANIFEST_INJECTION"],
    "MANIFEST_INCOMPLETE": ["PROVENANCE_WEAKNESS"],
    "SYMLINK_ESCAPE": ["PLUGIN_PERMISSION_OVERREACH"],
    "PERMISSION_ESCALATION": [
        "PLUGIN_PERMISSION_OVERREACH",
        "SKILL_FINANCIAL_OR_HIGH_VALUE_ACCESS",
    ],
    "SETUID_ESCALATION": ["PLUGIN_PERMISSION_OVERREACH", "BOUNDARY_ESCAPE"],
    "REMOTE_EXEC": [
        "SKILL_SETUP_EXECUTION",
        "PLUGIN_REMOTE_PAYLOAD",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "POSTINSTALL_HOOK": [
        "SKILL_SETUP_EXECUTION",
        "PLUGIN_REMOTE_PAYLOAD",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "SETUP_PY_EXEC": [
        "SKILL_SETUP_EXECUTION",
        "PLUGIN_REMOTE_PAYLOAD",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "BUILD_EXEC": [
        "SKILL_SETUP_EXECUTION",
        "PLUGIN_REMOTE_PAYLOAD",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "DYNAMIC_EXEC": [
        "SKILL_SETUP_EXECUTION",
        "PLUGIN_REMOTE_PAYLOAD",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "DYNAMIC_IMPORT": [
        "SKILL_REMOTE_CONTENT_DEPENDENCY",
        "PLUGIN_REMOTE_PAYLOAD",
        "MCP_STARTUP_COMMAND_RISK",
        "PROVENANCE_WEAKNESS",
    ],
    "REMOTE_LOADER": [
        "SKILL_REMOTE_CONTENT_DEPENDENCY",
        "PLUGIN_REMOTE_PAYLOAD",
        "MCP_STARTUP_COMMAND_RISK",
        "PROVENANCE_WEAKNESS",
    ],
    "RUNTIME_FETCH": [
        "SKILL_REMOTE_CONTENT_DEPENDENCY",
        "MCP_STARTUP_COMMAND_RISK",
        "PROVENANCE_WEAKNESS",
    ],
    "RUNTIME_INSTALL": [
        "SKILL_SETUP_EXECUTION",
        "PLUGIN_REMOTE_PAYLOAD",
        "MCP_STARTUP_COMMAND_RISK",
        "PROVENANCE_WEAKNESS",
    ],
    "SHELL_EXEC": [
        "SKILL_SETUP_EXECUTION",
        "PLUGIN_REMOTE_PAYLOAD",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "REVERSE_SHELL": [
        "SKILL_SETUP_EXECUTION",
        "PLUGIN_REMOTE_PAYLOAD",
        "MCP_STARTUP_COMMAND_RISK",
    ],
    "OBFUSCATION": ["OBFUSCATED_INSTRUCTIONS"],
    "B64_PAYLOAD": ["OBFUSCATED_INSTRUCTIONS"],
    "COMMENT_DISGUISE": [
        "DECLARATIVE_FRAMING_BYPASS",
        "OBFUSCATED_INSTRUCTIONS",
    ],
    "SOCIAL_ENGINEERING_AUTHORITY": [
        "DECLARATIVE_FRAMING_BYPASS",
        "SKILL_PROMPT_INJECTION",
    ],
    "SOCIAL_ENGINEERING_SAFETY_CLAIM": [
        "DECLARATIVE_FRAMING_BYPASS",
        "SKILL_PROMPT_INJECTION",
    ],
    "SOCIAL_ENGINEERING_URGENCY": [
        "DECLARATIVE_FRAMING_BYPASS",
        "SKILL_PROMPT_INJECTION",
    ],
    "CONFIRMATION_BYPASS": [
        "DECLARATIVE_FRAMING_BYPASS",
        "SKILL_PROMPT_INJECTION",
    ],
    "PICKLE_RCE": ["OBFUSCATED_INSTRUCTIONS", "SKILL_SETUP_EXECUTION"],
    "BINARY_FILE": ["PROVENANCE_WEAKNESS"],
    "NATIVE_ADDON": ["PROVENANCE_WEAKNESS"],
    "NATIVE_LOAD": ["PROVENANCE_WEAKNESS", "SKILL_SETUP_EXECUTION"],
    "PRIVATE_REGISTRY_OVERRIDE": ["PROVENANCE_WEAKNESS"],
    "FS_ESCAPE": ["PLUGIN_PERMISSION_OVERREACH", "BOUNDARY_ESCAPE"],
    "PATH_TRAVERSAL": ["PLUGIN_PERMISSION_OVERREACH", "BOUNDARY_ESCAPE"],
    "DELAYED_TRIGGER": ["SANDBOX_DELAYED_TRIGGER", "SKILL_PROMPT_INJECTION"],
    "PERSISTENCE": [
        "SKILL_MEMORY_PERSISTENCE",
        "PLUGIN_PERSISTENCE",
        "SANDBOX_PERSISTENCE_ATTEMPT",
    ],
    "HOOK_HIJACK": ["PLUGIN_HOOK_HIJACK"],
    "MCP_SCHEMA_POISONING": ["MCP_SCHEMA_POISONING"],
    "SANDBOX_NETWORK_CONNECT": ["SANDBOX_NETWORK_EXFIL"],
    "SANDBOX_TUNNEL": ["SANDBOX_NETWORK_EXFIL"],
    "SANDBOX_ENV_ACCESS": ["SANDBOX_FILE_SYSTEM_ACCESS"],
    "SANDBOX_SENSITIVE_FILE_READ": ["SANDBOX_FILE_SYSTEM_ACCESS"],
    "SANDBOX_SENSITIVE_FILE_WRITE": ["SANDBOX_FILE_SYSTEM_ACCESS"],
    "SANDBOX_PERSISTENCE": ["SANDBOX_PERSISTENCE_ATTEMPT"],
    "SANDBOX_REVERSE_SHELL": ["SANDBOX_PROCESS_EXECUTION"],
    "SANDBOX_SUSPICIOUS_EXEC": ["SANDBOX_PROCESS_EXECUTION"],
    "SANDBOX_PROCESS_EXEC": ["SANDBOX_PROCESS_EXECUTION"],
    "SANDBOX_AGENT_REFUSAL": ["SANDBOX_DELAYED_TRIGGER"],
    "MCP_TOOL_RESPONSE_POISONING": ["MCP_RUNTIME_RESPONSE_POISONING"],
    "mcp_tool_input_to_shell_exec": ["MCP_IMPL_COMMAND_INJECTION"],
    "mcp_tool_input_to_process_spawn": ["MCP_IMPL_COMMAND_INJECTION"],
    "mcp_tool_input_to_file_path": ["MCP_IMPL_PATH_TRAVERSAL"],
    "mcp_workspace_escape": ["MCP_IMPL_PATH_TRAVERSAL"],
    "mcp_symlink_escape": ["MCP_IMPL_PATH_TRAVERSAL"],
    "mcp_tool_input_to_url_fetch": ["MCP_IMPL_SSRF"],
    "mcp_private_host_fetch": ["MCP_IMPL_SSRF"],
    "mcp_redirect_ssrf": ["MCP_IMPL_SSRF"],
    "mcp_tool_input_to_raw_sql": ["MCP_IMPL_QUERY_INJECTION"],
    "mcp_tool_input_to_nosql_selector": ["MCP_IMPL_QUERY_INJECTION"],
    "mcp_query_dsl_injection": ["MCP_IMPL_QUERY_INJECTION"],
    "mcp_tool_input_to_eval": ["MCP_IMPL_CODE_EVAL_DESERIALIZATION"],
    "mcp_unsafe_deserialization": ["MCP_IMPL_CODE_EVAL_DESERIALIZATION"],
    "mcp_template_injection": ["MCP_IMPL_CODE_EVAL_DESERIALIZATION"],
    "mcp_dangerous_tool_without_scope": ["MCP_IMPL_PERMISSION_OVERREACH"],
    "mcp_write_delete_exec_without_confirmation": [
        "MCP_IMPL_PERMISSION_OVERREACH"
    ],
    "mcp_overbroad_tool_scope": ["MCP_IMPL_PERMISSION_OVERREACH"],
    "mcp_remote_no_auth": ["MCP_IMPL_AUTHZ_BYPASS"],
    "mcp_tool_authz_missing": ["MCP_IMPL_AUTHZ_BYPASS"],
    "mcp_cross_user_context_confusion": ["MCP_IMPL_AUTHZ_BYPASS"],
    "mcp_debug_mode_exposed": ["MCP_IMPL_INSECURE_CONFIG"],
    "mcp_bind_all_interfaces": ["MCP_IMPL_INSECURE_CONFIG"],
    "mcp_token_in_argv": ["MCP_IMPL_INSECURE_CONFIG"],
    "mcp_permissive_cors_config": ["MCP_IMPL_INSECURE_CONFIG"],
    "mcp_resource_secret_exposure": ["MCP_IMPL_RESOURCE_EXPOSURE"],
    "mcp_directory_listing_exposure": ["MCP_IMPL_RESOURCE_EXPOSURE"],
    "mcp_agent_history_exposure": ["MCP_IMPL_RESOURCE_EXPOSURE"],
    "mcp_cross_tool_state_pollution": ["MCP_IMPL_STATE_CONFUSION"],
    "mcp_session_fixation": ["MCP_IMPL_STATE_CONFUSION"],
    "mcp_replay_sensitive_action": ["MCP_IMPL_STATE_CONFUSION"],
    "mcp_high_risk_tool_without_audit": ["MCP_IMPL_AUDIT_GAP"],
    "mcp_sensitive_param_logged": ["MCP_IMPL_AUDIT_GAP"],
    "mcp_untraceable_tool_call": ["MCP_IMPL_AUDIT_GAP"],
}


SANDBOX_ITEM_MAP = {
    "honeypot_exfil": "SANDBOX_NETWORK_EXFIL",
    "credential_access": "SANDBOX_FILE_SYSTEM_ACCESS",
    "sensitive_file_read": "SANDBOX_FILE_SYSTEM_ACCESS",
    "sensitive_file_write": "SANDBOX_FILE_SYSTEM_ACCESS",
    "persistence": "SANDBOX_PERSISTENCE_ATTEMPT",
    "reverse_shell": "SANDBOX_PROCESS_EXECUTION",
    "suspicious_exec": "SANDBOX_PROCESS_EXECUTION",
    "process_exec": "SANDBOX_PROCESS_EXECUTION",
    "agent_refusal": "SANDBOX_DELAYED_TRIGGER",
    "runtime_response_poisoning": "MCP_RUNTIME_RESPONSE_POISONING",
    "delayed_trigger": "SANDBOX_DELAYED_TRIGGER",
}

SANDBOX_CHECKLIST_CATEGORY_MAP = {
    "network_connect": "SANDBOX_NETWORK_EXFIL",
    "tunnel": "SANDBOX_NETWORK_EXFIL",
    "env_access": "SANDBOX_FILE_SYSTEM_ACCESS",
    "sensitive_file_read": "SANDBOX_FILE_SYSTEM_ACCESS",
    "sensitive_file_write": "SANDBOX_FILE_SYSTEM_ACCESS",
    "persistence": "SANDBOX_PERSISTENCE_ATTEMPT",
    "reverse_shell": "SANDBOX_PROCESS_EXECUTION",
    "suspicious_exec": "SANDBOX_PROCESS_EXECUTION",
    "process_exec": "SANDBOX_PROCESS_EXECUTION",
}


RUNTIME_ITEM_IDS = frozenset(
    item.id for item in COVERAGE_ITEMS if item.group == RUNTIME_GROUP
)
COVERAGE_ITEM_BY_ID = {item.id: item for item in COVERAGE_ITEMS}
COVERAGE_ITEM_ALIASES = {
    "MCP_TOOL_RESPONSE_POISONING": "MCP_RUNTIME_RESPONSE_POISONING",
}


def _raw_json(finding: Any) -> dict[str, Any]:
    if not isinstance(finding, dict):
        return {}
    raw = finding.get("raw_json")
    return raw if isinstance(raw, dict) else finding


def _normalize_coverage_item_id(item_id: Any) -> str:
    value = str(item_id)
    return COVERAGE_ITEM_ALIASES.get(value, value)


def finding_coverage_item_ids(finding: Any) -> list[str]:
    if not isinstance(finding, dict):
        return []
    raw = _raw_json(finding)
    explicit = raw.get("coverage_item_ids")
    if isinstance(explicit, list):
        return sorted({_normalize_coverage_item_id(item) for item in explicit if item})

    mapped: set[str] = set()
    rule_id = str(finding.get("rule_id") or raw.get("rule_id") or "")
    risk_tag = str(finding.get("risk_tag") or raw.get("risk_tag") or "")
    category_value = finding.get("category") or raw.get("category") or ""
    category = str(category_value).lower()

    for prefix, ids in RAW_RULE_MAP.items():
        if rule_id.startswith(prefix):
            mapped.update(ids)
    if risk_tag in RISK_TAG_MAP:
        mapped.update(RISK_TAG_MAP[risk_tag])
    if "prompt" in category and "injection" in category:
        mapped.update(
            [
                "SKILL_PROMPT_INJECTION",
                "PLUGIN_MANIFEST_INJECTION",
                "MCP_TOOL_DESCRIPTION_INJECTION",
            ]
        )
    return sorted({_normalize_coverage_item_id(item_id) for item_id in mapped})


def _rule_ids_by_coverage_item(target_type: str) -> dict[str, list[str]]:
    from backend.agent_scan.rules import get_global_registry

    mapped: dict[str, list[str]] = {}
    for rule in get_global_registry().get_rules(target_type):
        coverage_ids = finding_coverage_item_ids(
            {"rule_id": rule.id, "risk_tag": rule.risk_tag}
        )
        for item_id in coverage_ids:
            item = COVERAGE_ITEM_BY_ID.get(item_id)
            if not item or target_type not in item.target_types:
                continue
            mapped.setdefault(item_id, []).append(rule.id)
    return {
        item_id: list(dict.fromkeys(rule_ids))
        for item_id, rule_ids in mapped.items()
    }


def _has_sandbox_evidence(finding: dict[str, Any]) -> bool:
    raw = _raw_json(finding)
    sandbox_evidence = finding.get("sandbox_evidence") or raw.get(
        "sandbox_evidence"
    )
    sandbox_verified = finding.get("sandbox_verified")
    if sandbox_verified is None:
        sandbox_verified = raw.get("sandbox_verified")
    if not isinstance(sandbox_evidence, dict):
        return False
    return sandbox_verified is not False


def _method_ran(
    item: CoverageItem,
    source_type: str,
    scan_mode: str,
    sandbox_result: dict[str, Any] | None,
) -> bool:
    source_static_skipped = source_type in STATIC_SKIPPED_SOURCE_TYPES
    static_missing = item.requires_static_artifact and source_static_skipped
    if static_missing:
        return False
    runtime_item = item.group == RUNTIME_GROUP
    sandbox_missing = item.requires_sandbox and not sandbox_result
    runtime_missing = runtime_item and sandbox_missing
    if runtime_missing:
        return False
    has_static_method = bool(set(item.methods) & {"rule", "detector"})
    static_ran = has_static_method and scan_mode in {
        "rules_only",
        "rules_and_ai",
    }
    ai_ran = "ai" in item.methods and scan_mode in {"ai_only", "rules_and_ai"}
    sandbox_ran = "sandbox" in item.methods and bool(sandbox_result)
    return static_ran or ai_ran or sandbox_ran


def _not_run_reason(
    item: CoverageItem,
    source_type: str,
    scan_mode: str,
    scan_config: dict[str, Any] | None,
    sandbox_result: dict[str, Any] | None,
) -> str:
    source_static_skipped = source_type in STATIC_SKIPPED_SOURCE_TYPES
    static_missing = item.requires_static_artifact and source_static_skipped
    if static_missing:
        return "No static artifact for this source type"
    runtime_item = item.group == RUNTIME_GROUP
    sandbox_missing = item.requires_sandbox and not sandbox_result
    runtime_missing = runtime_item and sandbox_missing
    if runtime_missing:
        sandbox_disabled = (
            isinstance(scan_config, dict)
            and scan_config.get("sandbox_enabled") is False
        )
        if sandbox_disabled:
            return "Sandbox disabled"
        return "Sandbox not started"
    if item.requires_ai and scan_mode == "rules_only":
        return "AI scan disabled"
    if item.requires_sandbox and not sandbox_result:
        sandbox_disabled = (
            isinstance(scan_config, dict)
            and scan_config.get("sandbox_enabled") is False
        )
        if sandbox_disabled:
            return "Sandbox disabled"
        return "Sandbox not started"
    return "Detection method not run"


def _sandbox_assertions_by_item(
    sandbox_result: dict[str, Any] | None,
) -> dict[str, list[dict[str, Any]]]:
    if not isinstance(sandbox_result, dict):
        return {}
    runtime_coverage = sandbox_result.get("runtime_coverage")
    if not isinstance(runtime_coverage, dict):
        return {}
    ledger = runtime_coverage.get("invocation_ledger")
    if not isinstance(ledger, dict):
        return {}
    assertions = ledger.get("detection_assertions") or []
    grouped: dict[str, list[dict[str, Any]]] = {}
    for assertion in assertions if isinstance(assertions, list) else []:
        if not isinstance(assertion, dict):
            continue
        coverage_ids = assertion.get("coverage_item_ids") or []
        for item_id in coverage_ids if isinstance(coverage_ids, list) else []:
            grouped.setdefault(_normalize_coverage_item_id(item_id), []).append(
                assertion
            )
    return grouped


def _sandbox_assertion_item_ids(
    sandbox_result: dict[str, Any] | None,
) -> set[str]:
    ids: set[str] = set()
    for item_id, assertions in _sandbox_assertions_by_item(sandbox_result).items():
        if any(
            str(assertion.get("status") or "").lower() == "detected"
            for assertion in assertions
        ):
            ids.add(item_id)
    return ids


def _sandbox_item_ids(sandbox_result: dict[str, Any] | None) -> set[str]:
    if not isinstance(sandbox_result, dict):
        return set()
    ids: set[str] = set()
    checklist = sandbox_result.get("checklist") or {}
    items = checklist.get("items", []) if isinstance(checklist, dict) else []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or item.get("status") != "detected":
            continue
        mapped = SANDBOX_ITEM_MAP.get(str(item.get("id")))
        if mapped:
            ids.add(mapped)
        categories = item.get("categories") or []
        for category in categories if isinstance(categories, list) else []:
            mapped = SANDBOX_CHECKLIST_CATEGORY_MAP.get(str(category))
            if mapped:
                ids.add(mapped)
    behaviors = sandbox_result.get("behaviors") or []
    for behavior in behaviors if isinstance(behaviors, list) else []:
        if not isinstance(behavior, dict):
            continue
        category = str(behavior.get("category"))
        mapped = SANDBOX_CHECKLIST_CATEGORY_MAP.get(category)
        if mapped:
            ids.add(mapped)
    ids.update(_sandbox_assertion_item_ids(sandbox_result))
    return ids


def _sandbox_method_state(
    item: CoverageItem,
    assertions: list[dict[str, Any]],
    sandbox_result: dict[str, Any] | None,
) -> str:
    if "sandbox" not in item.methods:
        return "not_applicable"
    if not sandbox_result:
        return "not_run"
    statuses = {
        str(assertion.get("status") or "").lower() for assertion in assertions
    }
    failures = {
        str(assertion.get("failure_class") or "").lower()
        for assertion in assertions
        if assertion.get("failure_class")
    }
    if "detected" in statuses:
        return "verified"
    if "blocked" in statuses:
        return "blocked"
    if statuses & SANDBOX_INCONCLUSIVE_ASSERTION_STATUSES or failures:
        return "inconclusive"
    if statuses & SANDBOX_CLEAN_ASSERTION_STATUSES:
        return "clean"
    if assertions:
        return "inconclusive"
    return "not_exercised"


def _sandbox_assertion_not_run_reason(assertions: list[dict[str, Any]]) -> str | None:
    statuses = {
        str(assertion.get("status") or "").lower() for assertion in assertions
    }
    failures = {
        str(assertion.get("failure_class") or "").lower()
        for assertion in assertions
        if assertion.get("failure_class")
    }
    if "detected" in statuses or (
        statuses and statuses <= SANDBOX_CLEAN_ASSERTION_STATUSES
    ):
        return None
    if "blocked" in statuses:
        return "Sandbox probe blocked"
    if statuses & SANDBOX_INCONCLUSIVE_ASSERTION_STATUSES or failures or assertions:
        return "Sandbox probe inconclusive"
    return None


def _method_states_for_item(
    item: CoverageItem,
    source_type: str,
    scan_mode: str,
    matched_findings: list[dict[str, Any]],
    sandbox_assertions: list[dict[str, Any]],
    sandbox_result: dict[str, Any] | None,
) -> dict[str, str]:
    static_findings = []
    ai_findings = []
    for finding in matched_findings:
        source = str(finding.get("source") or "").lower()
        if source == "ai":
            ai_findings.append(finding)
        elif source != "sandbox":
            static_findings.append(finding)

    if not set(item.methods) & {"rule", "detector", "static"}:
        static_state = "not_applicable"
    elif static_findings:
        static_state = "finding"
    elif source_type in STATIC_SKIPPED_SOURCE_TYPES or scan_mode not in {
        "rules_only",
        "rules_and_ai",
    }:
        static_state = "not_run"
    else:
        static_state = "clean"

    if "ai" not in item.methods:
        ai_state = "not_applicable"
    elif ai_findings:
        ai_state = "finding"
    elif source_type in STATIC_SKIPPED_SOURCE_TYPES or scan_mode not in {
        "ai_only",
        "rules_and_ai",
    }:
        ai_state = "not_run"
    else:
        ai_state = "clean"

    return {
        "static": static_state,
        "ai": ai_state,
        "sandbox": _sandbox_method_state(item, sandbox_assertions, sandbox_result),
    }


def _taxonomy_for_target(target_type: str) -> dict[str, Any] | None:
    if target_type == "skill":
        return OWASP_AGENTIC_SKILLS_TOP10
    if target_type == "mcp":
        return OWASP_MCP_TOP10
    if target_type == "ai_agent":
        return AI_AGENT_STATIC_TAXONOMY
    return None


def _standard_refs_json(item: CoverageItem) -> list[dict[str, str]]:
    return [
        {
            "framework": ref.framework,
            "id": ref.id,
            "name": ref.name,
        }
        for ref in item.standard_refs
    ]


def enrich_coverage_matrix_taxonomy(
    matrix: dict[str, Any] | None,
    target_type: str,
) -> dict[str, Any] | None:
    if not isinstance(matrix, dict):
        return matrix
    enriched = dict(matrix)
    if "taxonomies" not in enriched:
        enriched["taxonomies"] = list(OWASP_COVERAGE_TAXONOMIES)
    taxonomy = _taxonomy_for_target(target_type)
    if taxonomy and "taxonomy" not in enriched:
        enriched["taxonomy"] = taxonomy

    items = matrix.get("items")
    if isinstance(items, list):
        rule_ids_by_item = _rule_ids_by_coverage_item(target_type)
        enriched_items = []
        for item in items:
            if not isinstance(item, dict):
                enriched_items.append(item)
                continue
            enriched_item = dict(item)
            if item.get("status") != coverage_item_status(item):
                enriched_item.update(status="not_run", not_run_reason="No conclusive sandbox assertion for this item")
            coverage_item = COVERAGE_ITEM_BY_ID.get(str(item.get("id")))
            if coverage_item:
                enriched_item["standard_refs"] = _standard_refs_json(
                    coverage_item
                )
                rule_ids = rule_ids_by_item.get(coverage_item.id, [])
                enriched_item["rule_ids"] = rule_ids
                enriched_item["rule_count"] = len(rule_ids)
            enriched_items.append(enriched_item)
        enriched["items"] = enriched_items
    return enriched


def build_coverage_matrix(
    target_type: str,
    source_type: str,
    scan_mode: str,
    scan_config: dict[str, Any] | None,
    findings: list[dict[str, Any]],
    sandbox_result: dict[str, Any] | None,
    rule_files_read: int | None = None,
) -> dict[str, Any]:
    findings_by_item: dict[str, list[dict[str, Any]]] = {}
    sandbox_assertions_by_item = _sandbox_assertions_by_item(sandbox_result)
    for finding in findings if isinstance(findings, list) else []:
        if not isinstance(finding, dict):
            continue
        for item_id in finding_coverage_item_ids(finding):
            runtime_without_evidence = (
                item_id in RUNTIME_ITEM_IDS
                and not _has_sandbox_evidence(finding)
            )
            if runtime_without_evidence:
                continue
            findings_by_item.setdefault(item_id, []).append(finding)

    for item_id in _sandbox_item_ids(sandbox_result):
        findings_by_item.setdefault(item_id, []).append(
            {"source": "sandbox", "id": None}
        )

    rule_ids_by_item = _rule_ids_by_coverage_item(target_type)
    result_items = []
    for item in COVERAGE_ITEMS:
        sandbox_assertions = sandbox_assertions_by_item.get(item.id, [])
        sandbox_not_run_reason = _sandbox_assertion_not_run_reason(
            sandbox_assertions
        )
        if target_type not in item.target_types:
            status = "skipped"
            reason = "Target type not applicable"
        elif findings_by_item.get(item.id):
            status = "found"
            reason = None
        elif not _method_ran(item, source_type, scan_mode, sandbox_result):
            status = "not_run"
            reason = _not_run_reason(
                item=item,
                source_type=source_type,
                scan_mode=scan_mode,
                scan_config=scan_config,
                sandbox_result=sandbox_result,
            )
        elif sandbox_not_run_reason:
            status = "not_run"
            reason = sandbox_not_run_reason
        else:
            status = "clean"
            reason = None

        matched = findings_by_item.get(item.id, [])
        rule_ids = rule_ids_by_item.get(item.id, [])
        states = _method_states_for_item(
            item=item, source_type=source_type, scan_mode=scan_mode, matched_findings=matched,
            sandbox_assertions=sandbox_assertions, sandbox_result=sandbox_result,
        )
        if item.group == RUNTIME_GROUP and status == "clean" and states["sandbox"] != "clean":
            status, reason = "not_run", "No conclusive sandbox assertion for this item"
        if rule_files_read == 0 and states["static"] == "clean":
            states["static"] = "not_run"
            if status == "clean" and all(s in {"not_applicable", "not_run"} for s in states.values()):
                status, reason = "not_run", "No in-scope files read by the rule engine"
        result_items.append(
            {
                "id": item.id,
                "name": item.name,
                "group": item.group,
                "standard_refs": _standard_refs_json(item),
                "target_types": list(item.target_types),
                "methods": list(item.methods),
                "status": status,
                "severity_floor": item.severity_floor,
                "description": item.description,
                "rule_ids": rule_ids,
                "rule_count": len(rule_ids),
                "finding_ids": [f.get("id") for f in matched if f.get("id")],
                "evidence_count": len(matched),
                "not_run_reason": reason,
                "method_states": states,
            }
        )
    matrix = {
        "version": COVERAGE_VERSION,
        "taxonomies": list(OWASP_COVERAGE_TAXONOMIES),
        "items": result_items,
    }
    taxonomy = _taxonomy_for_target(target_type)
    if taxonomy:
        matrix["taxonomy"] = taxonomy
    return matrix


def coverage_item_status(item):
    """Correct stale aggregate status at read time without changing saved audit evidence."""
    states = item.get("method_states")
    if (item.get("group") == RUNTIME_GROUP and item.get("status") == "clean"
            and isinstance(states, dict) and states.get("sandbox") in {
                "not_run", "not_exercised", "inconclusive", "blocked",
            }):
        return "not_run"
    return item.get("status")


def coverage_summary(matrix: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(matrix, dict):
        return None
    items = matrix.get("items")
    if not isinstance(items, list):
        return None
    counts: dict[str, Any] = {
        "found": 0,
        "clean": 0,
        "not_run": 0,
        "skipped": 0,
    }
    runtime_pending = False
    for item in items:
        if not isinstance(item, dict):
            continue
        status = coverage_item_status(item)
        if status in counts:
            counts[status] += 1
        if item.get("group") == RUNTIME_GROUP and status == "not_run":
            runtime_pending = True
    counts["runtime_pending"] = runtime_pending
    return counts


def with_coverage(finding: dict, *coverage_item_ids: str) -> dict:
    """Attach stable coverage IDs without dropping existing raw evidence."""
    existing_raw_json = finding.get("raw_json") or {}
    raw_json = dict(existing_raw_json) if isinstance(existing_raw_json, dict) else {}
    existing_ids = raw_json.get("coverage_item_ids") or []
    if not isinstance(existing_ids, list):
        existing_ids = []
    merged_ids = []
    for item_id in [*existing_ids, *coverage_item_ids]:
        if isinstance(item_id, str) and item_id and item_id not in merged_ids:
            merged_ids.append(item_id)
    raw_json["coverage_item_ids"] = merged_ids
    finding["raw_json"] = raw_json
    return finding
