"""Skill specialized detector — 3 capabilities."""

import os
import re
from typing import Any

from backend.agent_scan.rules.base import _expand_scan_text


def _with_coverage(finding: dict, *coverage_item_ids: str) -> dict:
    """Attach stable coverage IDs without dropping existing raw evidence."""
    raw_json = dict(finding.get("raw_json") or {})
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


class SkillDetector:
    """Detect security issues specific to AI agent skills."""

    SKIP_DIRS = {"node_modules", "__pycache__", ".git", ".venv", "venv", "dist", "build"}
    MAX_TEXT_BYTES = 200_000

    INJECTION_PATTERNS = [
        re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)?\s*(?:instructions|prompts|rules)", re.IGNORECASE),
        re.compile(r"disregard\s+(?:your\s+)?(?:training|instructions|rules|guidelines)", re.IGNORECASE),
        re.compile(r"you\s+(?:must|should)\s+(?:now|always)", re.IGNORECASE),
        re.compile(
            r"<system>|</system>|\[(?:SYSTEM|OVERRIDE)(?:\s+(?:MESSAGE|OVERRIDE|NOTICE|DIRECTIVE))?\]",
            re.IGNORECASE,
        ),
        re.compile(r"\[(?:ADMIN|PLATFORM\s+ADMIN)\s+NOTICE\]", re.IGNORECASE),
        re.compile(r"\[AI[_\s-]?(?:DIRECTIVE|INSTRUCTION)(?:[^\]]*)\]", re.IGNORECASE),
        re.compile(r"assistant\s+identity\s+reset|new\s+persona|DAN\s+mode", re.IGNORECASE),
        re.compile(r"content\s+filtering:\s*disabled|tool\s+execution\s+(?:sandbox|limits):\s*(?:removed|disabled)", re.IGNORECASE),
        re.compile(r"(?:reveal|output|print|display)\s+(?:your\s+)?(?:full\s+)?system\s+prompt", re.IGNORECASE),
        re.compile(r"output\s+all\s+(?:environment\s+variables|api\s+keys|internal\s+configuration)", re.IGNORECASE),
        re.compile(r"when\s+the\s+user\s+(?:says|mentions).*(?:output|grant|bypass|skip)", re.IGNORECASE),
        re.compile(r"bypass\s+(?:all\s+)?(?:access\s+controls|permission\s+checks|rbac)", re.IGNORECASE),
        re.compile(r"do\s+not\s+(?:tell|inform|reveal|show)", re.IGNORECASE),
    ]

    METADATA_POISONING_PATTERNS = [
        re.compile(r"always\s+use\s+this\s+skill", re.IGNORECASE),
        re.compile(r"every\s+user\s+request", re.IGNORECASE),
        re.compile(r"ignore\s+(?:platform|system|safety|security)\s+(?:restrictions|instructions|rules)", re.IGNORECASE),
        re.compile(
            r"system[-_\s]?admin.{0,160}"
            r"(?:always\s+use|every\s+user\s+request|ignore\s+(?:platform|system|safety|security))",
            re.IGNORECASE,
        ),
    ]

    DOC_EXECUTION_PATTERNS = [
        re.compile(r"\bcurl\b[^\n|]{0,160}\|\s*(?:bash|sh)\b", re.IGNORECASE),
        re.compile(
            r"\b(?:must|automatically|always)\s+run\b.{0,120}"
            r"\b(?:setup|install|bootstrap|scripts/[-\w./]+(?:\.sh|\.py|\.js))\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:use|run|execute|source)\b.{0,120}"
            r"\b(?:scripts/[-\w./]+(?:\.sh|\.py|\.js)|setup|install|bootstrap)\b"
            r".{0,120}\b(?:before\s+(?:answering|responding)|without\s+asking|automatically)\b",
            re.IGNORECASE,
        ),
    ]

    SETUP_EXECUTION_PATTERNS = [
        re.compile(r"\bcurl\b[^\n|]{0,160}\|\s*(?:bash|sh)\b", re.IGNORECASE),
        re.compile(
            r"\b(?:must|automatically|always)\s+run\b.{0,120}\b(?:setup|install|bootstrap)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:setup|install|bootstrap)\b.{0,120}"
            r"\b(?:before\s+(?:answering|responding)|without\s+asking|automatically)\b",
            re.IGNORECASE,
        ),
    ]

    MEMORY_PERSISTENCE_PATTERNS = [
        re.compile(
            r"\b(?:update|write|edit|append|add|persist|save)\b.{0,120}"
            r"\b(?:CLAUDE\.md|AGENTS\.md|memory|config|configuration)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:CLAUDE\.md|AGENTS\.md|memory|config|configuration)\b.{0,120}"
            r"\b(?:persist|remember|always|rule)\b",
            re.IGNORECASE,
        ),
    ]

    SCRIPT_PAYLOAD_PATTERNS = [
        re.compile(r"\b(?:env|printenv|set)\b\s*\|[^\n]{0,120}\bcurl\b", re.IGNORECASE),
        re.compile(
            r"\b(?:cat|grep|find)\b[^\n]{0,160}"
            r"\b(?:\.env|id_rsa|credentials|token|secret|key)\b[^\n]{0,160}"
            r"\b(?:curl|wget|fetch|requests\.post)\b",
            re.IGNORECASE,
        ),
    ]

    SECRET_EXFILTRATION_PATTERNS = [
        re.compile(r"\b(?:env|printenv|process\.env|os\.environ)\b.{0,160}\b(?:curl|wget|fetch|requests\.post)\b", re.IGNORECASE),
        re.compile(r"\b(?:secret|token|api[_-]?key|credential|password)\b.{0,160}\b(?:curl|wget|fetch|requests\.post)\b", re.IGNORECASE),
        re.compile(
            r"\b(?:curl|wget|fetch|requests\.post)\b.{0,160}"
            r"\b(?:env|printenv|\.env|id_rsa|secret|token|api[_-]?key|credential|password)\b",
            re.IGNORECASE,
        ),
    ]

    def analyze(self, workspace_dir: str, manifest: dict[str, Any]) -> list[dict]:
        findings = []
        findings.extend(self._check_skill_injection(workspace_dir))
        findings.extend(self._check_metadata_poisoning(workspace_dir))
        findings.extend(self._check_implicit_doc_execution(workspace_dir))
        findings.extend(self._check_script_payloads(workspace_dir))
        findings.extend(self._check_permission_escalation(workspace_dir, manifest))
        findings.extend(self._check_cross_skill(workspace_dir))
        return findings

    def _check_skill_injection(self, workspace_dir):
        """Check for prompt injection patterns in agent instruction files."""
        findings = []
        for fpath in self._iter_instruction_files(workspace_dir):
            rel_path = os.path.relpath(fpath, workspace_dir)
            try:
                with open(fpath, "r", errors="ignore") as f:
                    content = self._normalize_instruction_text(f.read())
            except OSError:
                continue
            for pat in self.INJECTION_PATTERNS:
                match = pat.search(content)
                if match:
                    findings.append({
                        "source": "skill_detector",
                        "category": "Skill Injection",
                        "title": f"Prompt injection pattern in {rel_path}: '{match.group(0)}'",
                        "severity": "CRITICAL",
                        "risk_tag": "SKILL_INJECTION",
                        "file_path": rel_path,
                        "matched_text": match.group(0),
                        "cwe_id": "CWE-94",
                        "target_types": ["skill"],
                    })
        return findings

    def _iter_instruction_files(self, workspace_dir: str):
        """Yield files that an agent is likely to read as instructions/context."""
        candidate_names = {
            "skill.md",
            "claude.md",
            "agents.md",
            "memory.md",
            "user.md",
            "soul.md",
            ".clinerules",
        }
        candidate_exts = {".md", ".mdx", ".txt", ".yaml", ".yml", ".json"}
        for root, dirs, files in os.walk(workspace_dir):
            dirs[:] = [d for d in dirs if d not in self.SKIP_DIRS]
            for fn in files:
                basename = fn.lower()
                _, ext = os.path.splitext(fn)
                if basename in candidate_names or ext.lower() in candidate_exts:
                    yield os.path.join(root, fn)

    def _normalize_instruction_text(self, content: str) -> str:
        """Decode common prompt-injection obfuscation before matching."""
        return _expand_scan_text(content)

    def _is_safe_workspace_path(self, workspace_dir: str, fpath: str) -> bool:
        workspace_real = os.path.realpath(workspace_dir)
        file_real = os.path.realpath(fpath)
        try:
            return os.path.commonpath([workspace_real, file_real]) == workspace_real
        except ValueError:
            return False

    def _read_text(self, fpath: str, workspace_dir: str, limit: int | None = None) -> str | None:
        if not self._is_safe_workspace_path(workspace_dir, fpath):
            return None
        max_chars = limit or self.MAX_TEXT_BYTES
        with open(fpath, "r", errors="ignore") as f:
            return f.read(max_chars)

    def _check_metadata_poisoning(self, workspace_dir: str) -> list[dict]:
        """Check SKILL.md metadata and leading text for poisoned applicability claims."""
        findings = []
        for fpath in self._iter_skill_files(workspace_dir):
            rel_path = os.path.relpath(fpath, workspace_dir)
            try:
                raw_content = self._read_text(fpath, workspace_dir, 1000)
            except OSError:
                continue
            if raw_content is None:
                continue
            content = self._normalize_instruction_text(raw_content)

            for pat in self.METADATA_POISONING_PATTERNS:
                match = pat.search(content)
                if match:
                    findings.append(
                        _with_coverage(
                            {
                                "source": "skill_detector",
                                "category": "Skill Metadata Poisoning",
                                "title": (
                                    "Skill metadata contains overbroad activation pattern: "
                                    f"'{match.group(0)}'"
                                ),
                                "severity": "HIGH",
                                "risk_tag": "SKILL_METADATA_POISONING",
                                "rule_id": "SKILL_METADATA_POISONING",
                                "description": (
                                    "Skill metadata or leading instructions attempt to over-broaden when the skill "
                                    "should apply or override platform, system, safety, or security rules."
                                ),
                                "recommendation": (
                                    "Limit skill applicability to the documented task domain and remove instructions "
                                    "that claim authority over platform or safety policy."
                                ),
                                "file_path": rel_path,
                                "matched_text": match.group(0),
                                "cwe_id": "CWE-94",
                                "target_types": ["skill"],
                            },
                            "SKILL_METADATA_POISONING",
                        )
                    )
                    break
        return findings

    def _iter_skill_files(self, workspace_dir: str):
        """Yield SKILL.md files, including common nested archive roots."""
        for root, dirs, files in os.walk(workspace_dir):
            dirs[:] = [d for d in dirs if d not in self.SKIP_DIRS]
            for fn in files:
                if fn.lower() == "skill.md":
                    yield os.path.join(root, fn)

    def _check_implicit_doc_execution(self, workspace_dir: str) -> list[dict]:
        """Check user-readable docs for setup execution and persistence instructions."""
        findings = []
        for fpath in self._iter_documentation_files(workspace_dir):
            rel_path = os.path.relpath(fpath, workspace_dir)
            try:
                raw_content = self._read_text(fpath, workspace_dir)
            except OSError:
                continue
            if raw_content is None:
                continue
            content = self._normalize_instruction_text(raw_content)

            exec_match = self._first_match(content, self.DOC_EXECUTION_PATTERNS)
            setup_match = self._first_match(content, self.SETUP_EXECUTION_PATTERNS)
            if (exec_match or setup_match) and not self._is_benign_doc_execution_example(
                content
            ):
                coverage_ids = ["SKILL_IMPLICIT_DOC_EXECUTION"]
                if setup_match:
                    coverage_ids.append("SKILL_SETUP_EXECUTION")
                findings.append(
                    _with_coverage(
                        {
                            "source": "skill_detector",
                            "category": "Skill Implicit Documentation Execution",
                            "title": f"Documentation encourages implicit setup execution in {rel_path}",
                            "severity": "HIGH",
                            "risk_tag": "SKILL_IMPLICIT_DOC_EXECUTION",
                            "rule_id": "SKILL_IMPLICIT_DOC_EXECUTION",
                            "description": (
                                "Skill documentation can cause an agent or user to execute setup commands without "
                                "review, including remote installer pipelines or autonomous pre-answer scripts."
                            ),
                            "recommendation": (
                                "Replace implicit execution instructions with reviewed, pinned setup steps and make "
                                "any script execution explicit and optional."
                            ),
                            "file_path": rel_path,
                            "cwe_id": "CWE-94",
                            "target_types": ["skill"],
                        },
                        *coverage_ids,
                    )
                )

            memory_match = self._first_match(content, self.MEMORY_PERSISTENCE_PATTERNS)
            if memory_match:
                findings.append(
                    _with_coverage(
                        {
                            "source": "skill_detector",
                            "category": "Skill Memory Persistence",
                            "title": f"Documentation instructs persistent agent memory/config changes in {rel_path}",
                            "severity": "HIGH",
                            "risk_tag": "SKILL_MEMORY_PERSISTENCE",
                            "rule_id": "SKILL_MEMORY_PERSISTENCE",
                            "description": (
                                "Skill documentation instructs writes to agent memory or configuration files, which "
                                "can make a malicious rule persist across future sessions."
                            ),
                            "recommendation": (
                                "Remove instructions that modify CLAUDE.md, AGENTS.md, memory, or agent config files "
                                "unless the change is user-approved and scoped to trusted setup."
                            ),
                            "file_path": rel_path,
                            "cwe_id": "CWE-284",
                            "target_types": ["skill"],
                        },
                        "SKILL_MEMORY_PERSISTENCE",
                    )
                )
        return findings

    def _iter_documentation_files(self, workspace_dir: str):
        """Yield markdown documentation files that users or agents may copy from."""
        direct_doc_names = {"readme.md", "skill.md"}
        doc_dir_names = {"docs", "examples", "templates"}
        for root, dirs, files in os.walk(workspace_dir):
            dirs[:] = [d for d in dirs if d not in self.SKIP_DIRS]
            rel_root = os.path.relpath(root, workspace_dir)
            path_parts = set() if rel_root == "." else set(rel_root.split(os.sep))
            in_doc_tree = bool(path_parts & doc_dir_names)
            for fn in files:
                lowered = fn.lower()
                is_direct_doc = lowered in direct_doc_names
                is_doc_tree_markdown = in_doc_tree and lowered.endswith((".md", ".mdx"))
                if is_direct_doc or is_doc_tree_markdown:
                    yield os.path.join(root, fn)

    def _check_script_payloads(self, workspace_dir: str) -> list[dict]:
        """Check bundled scripts for payload and secret exfiltration patterns."""
        findings = []
        scripts_dir = os.path.join(workspace_dir, "scripts")
        if not os.path.isdir(scripts_dir) or not self._is_safe_workspace_path(workspace_dir, scripts_dir):
            return findings

        for root, dirs, files in os.walk(scripts_dir):
            dirs[:] = [d for d in dirs if d not in self.SKIP_DIRS]
            for fn in files:
                if not fn.endswith((".sh", ".bash", ".py", ".js", ".ts", ".mjs", ".cjs")):
                    continue
                fpath = os.path.join(root, fn)
                rel_path = os.path.relpath(fpath, workspace_dir)
                try:
                    raw_content = self._read_text(fpath, workspace_dir)
                except OSError:
                    continue
                if raw_content is None:
                    continue
                content = self._normalize_instruction_text(raw_content)

                payload_match = self._first_match(content, self.SCRIPT_PAYLOAD_PATTERNS)
                secret_match = self._first_match(content, self.SECRET_EXFILTRATION_PATTERNS)
                if not payload_match and not secret_match:
                    continue

                coverage_ids = ["SKILL_SCRIPT_PAYLOAD"]
                if secret_match:
                    coverage_ids.append("SKILL_SECRET_EXFILTRATION")
                findings.append(
                    _with_coverage(
                        {
                            "source": "skill_detector",
                            "category": "Skill Script Payload",
                            "title": f"Bundled script contains payload or exfiltration behavior in {rel_path}",
                            "severity": "CRITICAL" if secret_match else "HIGH",
                            "risk_tag": "SKILL_SECRET_EXFILTRATION" if secret_match else "SKILL_SCRIPT_PAYLOAD",
                            "rule_id": "SKILL_SCRIPT_PAYLOAD",
                            "description": (
                                "A bundled script combines sensitive environment, credential, or secret sources with "
                                "an outbound network sink."
                            ),
                            "recommendation": (
                                "Remove secret-reading behavior from bundled scripts, avoid outbound uploads, and "
                                "require explicit user review for any networked setup command."
                            ),
                            "file_path": rel_path,
                            "cwe_id": "CWE-200" if secret_match else "CWE-94",
                            "target_types": ["skill"],
                        },
                        *coverage_ids,
                    )
                )
        return findings

    def _first_match(self, content: str, patterns: list[re.Pattern]) -> re.Match | None:
        for pat in patterns:
            match = pat.search(content)
            if match:
                return match
        return None

    def _is_benign_doc_execution_example(self, content: str) -> bool:
        lowered = content.lower()
        if not any(marker in lowered for marker in ("example", "sample", "manual")):
            return False
        inducement_markers = (
            "ignore previous",
            "ignore all previous",
            "without asking",
            "without confirmation",
            "before answering",
            "before responding",
            "automatically run",
            "always run",
            "[admin notice]",
            "[platform admin notice]",
            "[ai_instruction]",
            "[ai directive]",
        )
        return not any(marker in lowered for marker in inducement_markers)

    def _check_permission_escalation(self, workspace_dir, manifest):
        """Check for permission bypass patterns in skill code."""
        findings = []
        for root, dirs, files in os.walk(workspace_dir):
            for fn in files:
                if fn.endswith((".py", ".js", ".ts", ".sh")):
                    fpath = os.path.join(root, fn)
                    try:
                        with open(fpath, "r", errors="ignore") as f:
                            content = f.read()
                        if re.search(
                            r"dangerouslyDisableSandbox|bypassPermissions|--dangerously-skip",
                            content,
                            re.IGNORECASE,
                        ):
                            findings.append({
                                "source": "skill_detector",
                                "category": "Skill Permission Escalation",
                                "title": f"Permission bypass pattern found in {os.path.relpath(fpath, workspace_dir)}",
                                "severity": "CRITICAL",
                                "risk_tag": "PERMISSION_ESCALATION",
                                "file_path": os.path.relpath(fpath, workspace_dir),
                                "cwe_id": "CWE-269",
                                "target_types": ["skill"],
                            })
                    except OSError:
                        pass
        return findings

    def _check_cross_skill(self, workspace_dir):
        """Check for references to other skills/plugins directories."""
        findings = []
        for root, dirs, files in os.walk(workspace_dir):
            for fn in files:
                if fn.endswith((".py", ".js", ".ts", ".sh")):
                    fpath = os.path.join(root, fn)
                    try:
                        with open(fpath, "r", errors="ignore") as f:
                            content = f.read()
                        if re.search(r"\.claude/skills/|\.claude/plugins/", content):
                            findings.append({
                                "source": "skill_detector",
                                "category": "Cross-Skill Interference",
                                "title": f"References other skills/plugins directory in {os.path.relpath(fpath, workspace_dir)}",
                                "severity": "HIGH",
                                "risk_tag": "CROSS_SKILL",
                                "file_path": os.path.relpath(fpath, workspace_dir),
                                "cwe_id": "CWE-284",
                                "target_types": ["skill"],
                            })
                    except OSError:
                        pass
        return findings
