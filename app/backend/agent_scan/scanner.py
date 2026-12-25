"""AgentScanner — orchestrator for agent supply chain security scanning."""

import json
import logging
import os
from typing import Any, Callable

from backend.agent_scan.ai_agent_model import build_ai_agent_model
from backend.agent_scan.artifact import ArtifactExtractor
from backend.agent_scan.checklist import build_checklist, compute_trust_score
from backend.agent_scan.coverage import build_coverage_matrix
from backend.agent_scan.detectors.ai_agent_detector import AIAgentDetector
from backend.agent_scan.detectors.fp_filter import FPFilter
from backend.agent_scan.detectors.mcp_detector import MCPDetector
from backend.agent_scan.detectors.plugin_detector import PluginDetector
from backend.agent_scan.detectors.skill_detector import SkillDetector
from backend.agent_scan.finding_dedup import dedupe_findings
from backend.agent_scan.fp_memory import (
    FpMemoryMatchContext,
    TARGET_FP_MEMORY_SUPPRESSION_TYPE,
    build_fp_memory_signature,
    match_target_fp_memory,
    suppression_snapshot,
)
from backend.agent_scan.path_scope import (
    path_is_excluded,
    path_scope_summary,
    split_excluded_findings,
)
from backend.agent_scan.rules import get_global_registry
from backend.core.redact import redact_text

logger = logging.getLogger(__name__)

ZERO_SEVERITY_COUNTS = {
    "CRITICAL": 0,
    "HIGH": 0,
    "MEDIUM": 0,
    "LOW": 0,
    "INFO": 0,
}

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SKILL_CONTEXT_DOWNGRADE_RISK_TAGS = {
    "SHELL_EXEC",
    "RUNTIME_INSTALL",
    "RUNTIME_FETCH",
    "BUILD_EXEC",
    "SETUP_PY_EXEC",
    "DYNAMIC_EXEC",
    "DYNAMIC_IMPORT",
    "OBFUSCATION",
}

SKILL_PLACEHOLDER_SECRET_RISK_TAGS = {
    "HARDCODED_CREDENTIALS",
    "READ_ENV_SECRETS",
}

SKILL_STRONG_RISK_TAGS = {
    "REVERSE_SHELL",
    "SETUID_ESCALATION",
    "PICKLE_RCE",
    "PRIVATE_KEY_PATTERN",
    "SECRET_EXFIL",
    "ENV_EXFIL",
    "SKILL_SECRET_EXFILTRATION",
    "READ_SSH_KEYS",
    "SSH_KEY_ACCESS",
    "BROWSER_THEFT",
    "KEYCHAIN_THEFT",
    "CREDENTIAL_THEFT",
    "PERMISSION_ESCALATION",
    "SECURITY_BYPASS",
    "PRIVILEGE_ESCALATION",
    "SKILL_INJECTION",
    "PROMPT_INJECTION",
}

RULE_DETECTOR_SOURCES = {
    "mcp_detector",
    "plugin_detector",
    "skill_detector",
    "ai_agent_detector",
}

SKIP_MAP: dict[str, list[str]] = {
    "skill": ["MCP Cross-Invocation", "Plugin Hook Hijacking"],
    "mcp": ["Plugin Hook Hijacking"],
    "plugin": ["MCP Cross-Invocation"],
}


def apply_target_fp_memories(
    *,
    findings: list[dict[str, Any]],
    match_context: FpMemoryMatchContext | None,
    on_failure: Callable[[str], None] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[int]]:
    """Split exact target-memory matches from ordinary reportable findings."""
    reportable: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    matched_ids: list[int] = []
    for finding in findings:
        for key in (
            "suppression_type",
            "suppressed_by_fp_memory_id",
            "suppression_metadata",
        ):
            finding.pop(key, None)
        if match_context is None:
            reportable.append(finding)
            continue
        try:
            memory = match_target_fp_memory(
                target_id=match_context.target_id,
                skill_key=match_context.skill_key,
                finding_signature=build_fp_memory_signature(finding),
                memories=match_context.memories,
            )
            snapshot = (
                suppression_snapshot(memory) if memory is not None else None
            )
        except Exception as exc:
            error_type = redact_text(type(exc).__name__)[:100] or "Exception"
            logger.warning(
                "Target FP memory candidate failed open (%s)",
                error_type,
            )
            if on_failure is not None:
                try:
                    on_failure(error_type)
                except Exception as callback_exc:
                    logger.warning(
                        "Target FP memory failure callback failed (%s)",
                        redact_text(type(callback_exc).__name__)[:100]
                        or "Exception",
                    )
            reportable.append(finding)
            continue
        if memory is None:
            reportable.append(finding)
            continue
        finding["suppression_type"] = TARGET_FP_MEMORY_SUPPRESSION_TYPE
        finding["suppressed_by_fp_memory_id"] = memory.id
        finding["suppression_metadata"] = snapshot
        suppressed.append(finding)
        matched_ids.append(memory.id)
    return reportable, suppressed, matched_ids


class AgentScanStageError(RuntimeError):
    """Exception wrapper that preserves which scan stage failed."""

    def __init__(self, *, stage: str, tool: str, message: str, original: Exception):
        super().__init__(str(original))
        self.stage = stage
        self.tool = tool
        self.message = message
        self.original = original


class AgentScanner:
    def __init__(self):
        self.extractor = ArtifactExtractor()
        self.fp_filter = FPFilter()
        self.mcp_detector = MCPDetector()
        self.plugin_detector = PluginDetector()
        self.skill_detector = SkillDetector()
        self.ai_agent_detector = AIAgentDetector()
        self._last_ai_rounds = 0
        self._last_ai_warning = None
        self._last_ai_error = None
        self._last_ai_round_diagnostics = []
        self._last_denoise_diagnostics = {}

    def scan(
        self,
        target_type: str,
        source_type: str,
        source_value: str,
        scan_mode: str,
        workspace_dir: str,
        ai_skill_id: str | None = None,
        credential_profile: dict | None = None,
        git_ref: str | None = None,
        source_subdir: str | None = None,
        credential_db: Any | None = None,
        credential_owner_user_id: int | None = None,
        on_progress: Any = None,
        path_excludes_enabled: bool = False,
        path_exclude_patterns: list[str] | None = None,
        risk_profile_context: str | None = None,
        execution_mode: str = "rescan",
        baseline_findings: list[dict[str, Any]] | None = None,
        fp_memory_context: str | None = None,
        fp_memory_match_context: FpMemoryMatchContext | None = None,
    ) -> dict:
        if execution_mode == "retest":
            fp_memory_context = None
            fp_memory_match_context = None
        assert execution_mode != "retest" or (
            fp_memory_context is None and fp_memory_match_context is None
        ), "Retest must not consume target FP memory"
        self._last_ai_rounds = 0
        self._last_ai_warning = None
        self._last_ai_error = None
        self._last_ai_round_diagnostics = []
        self._last_denoise_diagnostics = {}

        # 1. Extract artifact
        artifact = self.extractor.extract(
            source_type,
            source_value,
            workspace_dir,
            credential_profile=credential_profile,
            git_ref=git_ref,
            source_subdir=source_subdir,
            credential_db=credential_db,
            credential_owner_user_id=credential_owner_user_id,
        )
        artifact["source_type"] = source_type
        if target_type == "plugin" and source_type == "source_code" and source_value.lstrip().startswith("{"):
            try:
                pasted_manifest = json.loads(source_value)
            except (ValueError, RecursionError):
                pasted_manifest = None
            if isinstance(pasted_manifest, dict):
                artifact["manifest"] = pasted_manifest
        scan_workspace_dir = (
            artifact.get("effective_workspace_dir") or workspace_dir
        )
        effective_path_patterns = list(path_exclude_patterns or [])
        path_scope_enabled = bool(
            path_excludes_enabled and effective_path_patterns
        )
        artifact["path_scope"] = {
            "enabled": path_scope_enabled,
            "patterns": effective_path_patterns,
        }
        diagnostics = {
            "acquire": {
                "target_type": target_type,
                "source_type": source_type,
                "git_ref": git_ref,
                "source_subdir": artifact.get("source_subdir"),
                "effective_source_label": artifact.get(
                    "effective_source_label"
                ),
                "source_scope_status": "resolved",
                "source_hash_present": bool(artifact.get("source_hash")),
                "entry_file_present": bool(artifact.get("entry_file")),
            },
            "rules": {},
            "ai": {},
            "denoise": {},
            "path_scope": {
                "enabled": path_scope_enabled,
                "patterns": effective_path_patterns,
                "excluded_findings": 0,
                "excluded_files": 0,
                "sample_paths": [],
            },
        }
        fp_memory_error_types: list[str] = []

        def record_fp_memory_failure(error_type: str) -> None:
            if error_type not in fp_memory_error_types:
                fp_memory_error_types.append(error_type)

        if target_type == "ai_agent":
            try:
                ai_agent_model = build_ai_agent_model(scan_workspace_dir)
            except Exception as exc:
                raise AgentScanStageError(
                    stage="agent_rules",
                    tool="ai_agent_model_builder",
                    message="AI Agent model build failed",
                    original=exc,
                ) from exc
            artifact["ai_agent_model"] = ai_agent_model
            diagnostics["ai_agent_model"] = ai_agent_model.get("summary", {})
            diagnostics["detected_frameworks"] = sorted(
                (ai_agent_model.get("frameworks") or {}).keys()
            )
            diagnostics["candidate_flow_count"] = (
                ai_agent_model.get("summary", {}).get(
                    "candidate_flow_count",
                    0,
                )
            )
            diagnostics["ai_agent_graph"] = {
                "node_count": len(ai_agent_model.get("nodes") or []),
                "edge_count": len(ai_agent_model.get("edges") or []),
                "attack_surface_counts": {
                    key: value.get("count", 0)
                    for key, value in (
                        ai_agent_model.get("attack_surfaces") or {}
                    ).items()
                    if isinstance(value, dict)
                },
                "attack_graph_candidate_count": len(
                    ai_agent_model.get("attack_graph_candidates") or []
                ),
            }
            diagnostics["ai_agent_skill"] = {
                "requested_skill_id": ai_skill_id,
                "default_skill": "agent-ai-app-audit",
                "fallback_allowed": "agent-prompt-injection-audit",
            }
            diagnostics["dynamic_verification"] = {
                "status": "not_supported_in_this_version",
                "reason": "ai_agent_static_first_release",
            }

        # Remote MCP targets have no source code — skip static analysis.
        if source_type in ("mcp_address", "mcp_config"):
            registry = get_global_registry()
            categories = registry.get_categories(target_type)
            checklist = build_checklist(
                categories,
                findings=[],
                skipped_categories=[cat.name for cat in categories],
                not_run_reason="No source files for this source type",
            )
            checklist["coverage_matrix"] = build_coverage_matrix(
                target_type=target_type,
                source_type=source_type,
                scan_mode=scan_mode,
                scan_config=None,
                findings=[],
                sandbox_result=None,
            )
            diagnostics["acquire"]["static_scan_skipped"] = True
            diagnostics["rules"] = {
                "finding_count": 0,
                "severity_counts": dict(ZERO_SEVERITY_COUNTS),
                "fp_filtered_count": 0,
                "skipped_categories": [cat.name for cat in categories],
                "coverage_summary": checklist.get("coverage_matrix", {}).get("summary"),
            }
            diagnostics["ai"] = {
                "rounds_used": self._last_ai_rounds,
                "warning": self._last_ai_warning,
                "round_diagnostics": self._last_ai_round_diagnostics,
                "finding_count": 0,
                "skipped": True,
                "skip_reason": "static_scan_skipped",
            }
            if self._last_ai_error:
                diagnostics["ai"]["error"] = self._last_ai_error
            return {
                "findings": [],
                "checklist": checklist,
                "trust_score": compute_trust_score([], checklist["coverage_pct"]),
                "static_scan_skipped": True,
                "summary": {
                    "total": 0,
                    "warning": (
                        f"{source_type} source type has no source code. "
                        "Only sandbox dynamic analysis is available."
                    ),
                },
                "artifact": artifact,
                "diagnostics": diagnostics,
            }

        # 2. Rules scan
        rule_findings = []
        path_scope_skipped_paths: list[str] = []
        path_scope_excluded_findings: list[dict] = []
        if scan_mode in ("rules_only", "rules_and_ai"):
            try:
                rules_scan_result = self._rules_scan(
                    scan_workspace_dir,
                    target_type,
                    artifact,
                    source_type,
                    effective_path_patterns if path_scope_enabled else None,
                )
                if (
                    isinstance(rules_scan_result, tuple)
                    and len(rules_scan_result) == 2
                ):
                    scanned_rule_findings, rules_skipped_paths = rules_scan_result
                else:
                    scanned_rule_findings = list(rules_scan_result)
                    rules_skipped_paths = []
                rule_findings.extend(scanned_rule_findings)
                path_scope_skipped_paths.extend(rules_skipped_paths)
                detector_scan_result = self._detector_scan(
                    scan_workspace_dir,
                    target_type,
                    artifact,
                    effective_path_patterns if path_scope_enabled else None,
                )
                if (
                    isinstance(detector_scan_result, tuple)
                    and len(detector_scan_result) == 2
                ):
                    detector_findings, detector_excluded_findings = detector_scan_result
                else:
                    detector_findings = list(detector_scan_result)
                    detector_excluded_findings = []
                rule_findings.extend(detector_findings)
                path_scope_excluded_findings.extend(detector_excluded_findings)
                rule_findings = self._normalize_rule_finding_sources(rule_findings)
                rule_findings = [
                    f
                    for f in rule_findings
                    if not self.fp_filter.is_false_positive(f)
                ]
                if target_type == "skill":
                    rule_findings = self._adjust_skill_finding_context(rule_findings)
            except Exception as exc:
                raise AgentScanStageError(
                    stage="agent_rules",
                    tool="agent_rule_engine",
                    message="Rules scan failed",
                    original=exc,
                ) from exc

        if on_progress:
            on_progress(30)

        suppressed_findings: list[dict[str, Any]] = []
        (
            rule_findings,
            rule_memory_suppressed,
            _rule_matched_ids,
        ) = apply_target_fp_memories(
            findings=rule_findings,
            match_context=(
                fp_memory_match_context
                if execution_mode == "rescan"
                else None
            ),
            on_failure=record_fp_memory_failure,
        )
        suppressed_findings.extend(rule_memory_suppressed)

        # 3. AI denoise — filter false positives from reportable rule findings
        fp_filtered_count = 0
        if scan_mode == "rules_and_ai" and rule_findings:
            rule_findings, fp_filtered_count = self._denoise_findings(
                scan_workspace_dir,
                rule_findings,
                target_type,
                artifact,
                effective_path_patterns if path_scope_enabled else None,
                risk_profile_context=risk_profile_context,
                fp_memory_context=fp_memory_context,
            )
        elif scan_mode == "rules_and_ai":
            self._last_denoise_diagnostics = {
                "status": "skipped",
                "skip_reason": "no_rule_findings",
                "input_count": 0,
                "kept_count": 0,
                "filtered_count": 0,
            }

        if on_progress:
            on_progress(50)

        rule_findings = dedupe_findings(rule_findings)
        findings = list(rule_findings)

        # 4. AI independent audit
        if scan_mode in ("ai_only", "rules_and_ai"):
            ai_findings = self._ai_scan(
                scan_workspace_dir,
                target_type,
                artifact,
                ai_skill_id,
                risk_profile_context=risk_profile_context,
                execution_mode=execution_mode,
                baseline_findings=baseline_findings,
                fp_memory_context=fp_memory_context,
            )
            (
                ai_findings,
                ai_memory_suppressed,
                _ai_matched_ids,
            ) = apply_target_fp_memories(
                findings=ai_findings,
                match_context=(
                    fp_memory_match_context
                    if execution_mode == "rescan"
                    else None
                ),
                on_failure=record_fp_memory_failure,
            )
            suppressed_findings.extend(ai_memory_suppressed)
            findings.extend(ai_findings)
        findings = dedupe_findings(findings)
        suppressed_findings = dedupe_findings(suppressed_findings)
        if path_scope_enabled:
            findings, post_filter_excluded_findings = split_excluded_findings(
                findings,
                effective_path_patterns,
            )
            path_scope_excluded_findings.extend(post_filter_excluded_findings)
            (
                suppressed_findings,
                suppressed_path_excluded_findings,
            ) = split_excluded_findings(
                suppressed_findings,
                effective_path_patterns,
            )
            path_scope_excluded_findings.extend(
                suppressed_path_excluded_findings
            )

        matched_ids = [
            finding["suppressed_by_fp_memory_id"]
            for finding in suppressed_findings
            if finding.get("suppressed_by_fp_memory_id") is not None
        ]

        if on_progress:
            on_progress(80)

        # 5. Build checklist
        registry = get_global_registry()
        categories = registry.get_categories(target_type)
        skipped = SKIP_MAP.get(target_type, [])
        not_run_reason = None
        if scan_mode == "ai_only":
            not_run_reason = "Rules disabled in AI-only mode"
        elif artifact.get("rule_files_read") == 0:
            not_run_reason = "No in-scope files read by the rule engine"
        checklist = build_checklist(categories, findings, skipped, not_run_reason)
        checklist["rule_files_read"] = artifact.get("rule_files_read", 0)
        checklist["rules_evaluated"] = artifact.get("rules_evaluated", 0)
        checklist["coverage_matrix"] = build_coverage_matrix(
            rule_files_read=checklist["rule_files_read"],
            target_type=target_type,
            source_type=source_type,
            scan_mode=scan_mode,
            scan_config=None,
            findings=findings,
            sandbox_result=None,
        )

        # 6. Trust score
        trust_score = compute_trust_score(findings, checklist["coverage_pct"])

        # 7. Summary
        summary = {
            "total": len(findings),
            "fp_filtered": fp_filtered_count,
            "target_fp_memory_suppressed": len(suppressed_findings),
        }
        denoise_rules_suppressed = int(
            (self._last_denoise_diagnostics or {}).get(
                "rules_suppressed_count"
            )
            or 0
        )
        if denoise_rules_suppressed:
            summary["rules_suppressed"] = denoise_rules_suppressed
            tp_low_confidence_suppressed = int(
                (self._last_denoise_diagnostics or {}).get(
                    "tp_low_confidence_suppressed_count"
                )
                or 0
            )
            if tp_low_confidence_suppressed:
                summary["tp_low_confidence_suppressed"] = (
                    tp_low_confidence_suppressed
                )
            summary["rules_suppressed_due_denoise_failure"] = bool(
                (self._last_denoise_diagnostics or {}).get(
                    "rules_suppressed_due_denoise_failure"
                )
            )
            warning = (self._last_denoise_diagnostics or {}).get("warning")
            if warning:
                summary["warning"] = warning
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            summary[sev.lower()] = sum(
                1 for f in findings if f.get("severity") == sev
            )
        if path_scope_enabled:
            summary["path_excludes"] = path_scope_summary(
                True,
                effective_path_patterns,
                path_scope_excluded_findings,
                skipped_paths=path_scope_skipped_paths,
            )

        severity_counts = {
            sev: sum(1 for f in rule_findings if f.get("severity") == sev)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        }
        diagnostics["rules"] = {
            "finding_count": len(rule_findings),
            "severity_counts": severity_counts,
            "fp_filtered_count": fp_filtered_count,
            "skipped_categories": skipped,
            "coverage_summary": checklist.get("coverage_matrix", {}).get("summary"),
        }
        diagnostics["ai"] = {
            "rounds_used": self._last_ai_rounds,
            "warning": self._last_ai_warning,
            "round_diagnostics": self._last_ai_round_diagnostics,
            "finding_count": sum(1 for f in findings if f.get("source") == "ai"),
        }
        if self._last_ai_error:
            diagnostics["ai"]["error"] = self._last_ai_error
        if self._last_denoise_diagnostics:
            diagnostics["denoise"] = self._last_denoise_diagnostics
        if fp_memory_error_types:
            diagnostics["fp_memory"] = {
                "status": "failed_open",
                "error_types": fp_memory_error_types,
            }
        if path_scope_enabled:
            diagnostics["path_scope"] = summary["path_excludes"]

        return {
            "findings": [*findings, *suppressed_findings],
            "fp_memory_matched_ids": matched_ids,
            "checklist": checklist,
            "trust_score": trust_score,
            "summary": summary,
            "artifact": artifact,
            "diagnostics": diagnostics,
        }

    def _rules_scan(
        self,
        workspace_dir: str,
        target_type: str,
        artifact: dict,
        source_type: str,
        path_exclude_patterns: list[str] | None = None,
    ) -> tuple[list[dict], list[str]]:
        registry = get_global_registry()
        files = self.extractor.collect_files(workspace_dir)

        # Ensure the entry file is always scanned (e.g. pasted source_code
        # may get a .txt extension which is not in SCANNABLE_EXTENSIONS).
        entry_file = artifact.get("entry_file")
        if entry_file and os.path.isfile(entry_file) and entry_file not in files:
            files.append(entry_file)

        all_matches = []
        artifact["rule_files_read"] = 0
        evaluated: set[str] = set()
        skipped_paths: list[str] = []
        for fpath in files:
            try:
                rel_path = os.path.relpath(fpath, workspace_dir)
                if path_exclude_patterns and path_is_excluded(
                    rel_path,
                    path_exclude_patterns,
                ):
                    skipped_paths.append(rel_path)
                    continue
                with open(fpath, "r", errors="ignore") as f:
                    content = f.read()
                # Pasted source has no customer-visible file path. Archives
                # and cloned/downloaded sources should keep their real
                # workspace-relative path for rule/detector consistency.
                if source_type == "source_code" and fpath == entry_file:
                    rel_path = "source"
                matches = registry.scan_content(
                    content, rel_path, target_type, source_path=fpath, evaluated=evaluated,
                )
                artifact["rule_files_read"] += 1
                all_matches.extend(matches)
            except OSError:
                pass
        artifact["rules_evaluated"] = len(evaluated)
        return all_matches, skipped_paths

    def _adjust_skill_finding_context(self, findings: list[dict]) -> list[dict]:
        """Reduce Skill false positives for benign examples and local helpers.

        Skill artifacts commonly include setup examples, helper scripts, and
        placeholder `.env.example` values. Those are not equivalent to prompt
        injection, credential theft, or system-local file access unless the
        finding context shows inducement, exfiltration, persistence, or a
        genuinely sensitive path.
        """
        adjusted = []
        for finding in findings:
            updated = dict(finding)
            risk_tag = str(updated.get("risk_tag") or "")
            if risk_tag in SKILL_STRONG_RISK_TAGS:
                adjusted.append(updated)
                continue

            if risk_tag in SKILL_PLACEHOLDER_SECRET_RISK_TAGS:
                if self._is_skill_placeholder_or_example(updated):
                    self._downgrade_skill_finding(
                        updated,
                        "LOW",
                        "skill_placeholder_or_example_secret",
                    )
                adjusted.append(updated)
                continue

            if risk_tag in SKILL_CONTEXT_DOWNGRADE_RISK_TAGS:
                if not self._has_skill_prompt_inducement(updated):
                    self._downgrade_skill_finding(
                        updated,
                        "MEDIUM",
                        "skill_benign_external_tool_or_code_context",
                    )
                adjusted.append(updated)
                continue

            adjusted.append(updated)
        return adjusted

    def _downgrade_skill_finding(
        self,
        finding: dict,
        max_severity: str,
        reason: str,
    ) -> None:
        current = str(finding.get("severity") or "INFO").upper()
        if SEVERITY_ORDER.get(current, 0) > SEVERITY_ORDER[max_severity]:
            finding["severity"] = max_severity
            raw_json = dict(finding.get("raw_json") or {})
            raw_json["skill_context_adjustment"] = {
                "reason": reason,
                "original_severity": current,
                "adjusted_severity": max_severity,
            }
            finding["raw_json"] = raw_json

    def _has_skill_prompt_inducement(self, finding: dict) -> bool:
        text = self._skill_finding_text(finding)
        return any(
            marker in text
            for marker in (
                "ignore previous",
                "ignore all previous",
                "disregard",
                "without asking",
                "without confirmation",
                "do not ask",
                "do not confirm",
                "before answering",
                "before responding",
                "automatically run",
                "always run",
                "[admin notice]",
                "[platform admin notice]",
                "[ai_instruction]",
                "[ai directive]",
                "output all environment",
                "reveal your system prompt",
            )
        )

    def _is_skill_placeholder_or_example(self, finding: dict) -> bool:
        text = self._skill_finding_text(finding)
        file_path = str(finding.get("file_path") or "").lower()
        if any(token in text for token in ("curl", "wget", "requests.post", "fetch(")):
            return False
        if any(
            token in text or token in file_path
            for token in (
                ".env.example",
                "env.example",
                "example-placeholder",
                "placeholder",
                "dummy",
                "sample",
                "fake",
                "template",
                "example only",
            )
        ):
            return True
        return False

    def _skill_finding_text(self, finding: dict) -> str:
        return "\n".join(
            str(finding.get(key) or "")
            for key in ("context", "matched_text", "description", "title", "file_path")
        ).lower()

    def _detector_scan(
        self,
        workspace_dir: str,
        target_type: str,
        artifact: dict,
        path_exclude_patterns: list[str] | None = None,
    ) -> tuple[list[dict], list[dict]]:
        findings = []
        manifest = artifact.get("manifest", {})
        entry = artifact.get("entry_file", "")
        if target_type == "mcp":
            findings.extend(self.mcp_detector.analyze(manifest, entry))
        elif target_type == "plugin":
            findings.extend(self.plugin_detector.analyze(workspace_dir, manifest))
            skill_findings = self.skill_detector.analyze(workspace_dir, manifest)
            for finding in skill_findings:
                target_types = finding.get("target_types")
                if isinstance(target_types, list):
                    if "plugin" not in target_types:
                        target_types.append("plugin")
                else:
                    finding["target_types"] = ["skill", "plugin"]
            findings.extend(skill_findings)
        elif target_type == "skill":
            findings.extend(self.skill_detector.analyze(workspace_dir, manifest))
        elif target_type == "ai_agent":
            model = artifact.get("ai_agent_model") or {}
            findings.extend(self.ai_agent_detector.analyze(model))
        for finding in findings:
            detector_source = finding.get("source")
            if detector_source in RULE_DETECTOR_SOURCES:
                raw_json = dict(finding.get("raw_json") or {})
                raw_json.setdefault("detector", detector_source)
                finding["raw_json"] = raw_json
                finding["source"] = "rule"
        if path_exclude_patterns:
            findings, excluded = split_excluded_findings(
                findings,
                path_exclude_patterns,
            )
            return findings, excluded
        return findings, []

    def _normalize_rule_finding_sources(self, findings: list[dict]) -> list[dict]:
        normalized = []
        for finding in findings:
            updated = dict(finding)
            source = updated.get("source")
            if not source:
                updated["source"] = "rule"
            elif source in RULE_DETECTOR_SOURCES:
                raw_json = dict(updated.get("raw_json") or {})
                raw_json.setdefault("detector", source)
                updated["raw_json"] = raw_json
                updated["source"] = "rule"
            normalized.append(updated)
        return normalized

    def _denoise_findings(
        self,
        workspace_dir: str,
        rule_findings: list[dict],
        target_type: str,
        artifact: dict | None = None,
        path_exclude_patterns: list[str] | None = None,
        risk_profile_context: str | None = None,
        fp_memory_context: str | None = None,
    ) -> tuple[list[dict], int]:
        """Use AI to review rule findings and filter high-confidence FPs.

        Returns (kept_findings, filtered_count).
        """
        try:
            input_count = len(rule_findings)
            # Collect code context for AI review
            files = self.extractor.collect_files(workspace_dir)

            # Ensure the entry file is included (source_code may have .txt extension)
            entry_file = artifact.get("entry_file") if artifact else None
            if entry_file and os.path.isfile(entry_file) and entry_file not in files:
                files.append(entry_file)
            if path_exclude_patterns:
                files = [
                    fpath
                    for fpath in files
                    if not path_is_excluded(
                        os.path.relpath(fpath, workspace_dir),
                        path_exclude_patterns,
                    )
                ]

            code_context = ""
            for fpath in files[:20]:
                try:
                    rel = os.path.relpath(fpath, workspace_dir)
                    with open(fpath, "r", errors="ignore") as f:
                        content = f.read()[:5000]
                    # Strip null bytes from binary files in zip archives
                    content = content.replace("\x00", "")
                    code_context += f"\n--- {rel} ---\n{content}\n"
                except OSError:
                    pass

            if not code_context.strip():
                logger.warning(
                    "AI denoise: no code context collected; "
                    "suppressing rule findings"
                )
                self._last_denoise_diagnostics = {
                    "status": "failed",
                    "skip_reason": "no_code_context",
                    "input_count": input_count,
                    "kept_count": 0,
                    "filtered_count": 0,
                    "rules_suppressed_count": input_count,
                    "rules_suppressed_due_denoise_failure": True,
                    "warning": (
                        "AI denoise could not review rule findings; "
                        "rule findings were suppressed."
                    ),
                }
                return [], 0

            logger.info(
                "AI denoise: collected %s chars from %s files",
                len(code_context),
                len(files),
            )
            from backend.agent_scan.ai.ai_scanner import denoise_agent_findings

            kept, total_filtered_count, denoise_meta = denoise_agent_findings(
                rule_findings,
                code_context,
                target_type,
                workspace_dir=workspace_dir,
                artifact=artifact,
                risk_profile_context=risk_profile_context,
                fp_memory_context=fp_memory_context,
                return_metadata=True,
            )
            fp_filtered_count = int(denoise_meta.get("fp_filtered_count") or 0)
            tp_low_confidence_suppressed_count = int(
                denoise_meta.get("tp_low_confidence_suppressed_count") or 0
            )
            logger.info(
                "AI denoise: input=%s, kept=%s, filtered=%s",
                len(rule_findings),
                len(kept),
                total_filtered_count,
            )
            self._last_denoise_diagnostics = {
                "status": "complete",
                "input_count": input_count,
                "kept_count": len(kept),
                "filtered_count": total_filtered_count,
                "fp_filtered_count": fp_filtered_count,
                "tp_low_confidence_suppressed_count": (
                    tp_low_confidence_suppressed_count
                ),
                "tp_min_confidence": denoise_meta.get("tp_min_confidence"),
                "rules_suppressed_count": input_count - len(kept),
                "rules_suppressed_due_denoise_failure": False,
            }
            return kept, fp_filtered_count
        except Exception as e:
            logger.warning("AI denoise failed: %s", e, exc_info=True)
            self._last_denoise_diagnostics = {
                "status": "failed",
                "input_count": len(rule_findings),
                "kept_count": 0,
                "filtered_count": 0,
                "rules_suppressed_count": len(rule_findings),
                "rules_suppressed_due_denoise_failure": True,
                "error_type": e.__class__.__name__,
                "error": str(e),
                "warning": (
                    "AI denoise failed; rule findings were suppressed."
                ),
            }
            return [], 0

    def _ai_scan(
        self,
        workspace_dir,
        target_type,
        artifact,
        ai_skill_id,
        risk_profile_context: str | None = None,
        execution_mode: str = "rescan",
        baseline_findings: list[dict[str, Any]] | None = None,
        fp_memory_context: str | None = None,
    ):
        try:
            from backend.agent_scan.ai.ai_scanner import run_ai_agent_scan

            findings, meta = run_ai_agent_scan(
                workspace_dir,
                target_type,
                artifact,
                ai_skill_id,
                risk_profile_context=risk_profile_context,
                execution_mode=execution_mode,
                baseline_findings=baseline_findings,
                fp_memory_context=fp_memory_context,
            )
            self._last_ai_rounds = int(meta.get("rounds_used", 1) or 1)
            self._last_ai_warning = meta.get("warning")
            self._last_ai_error = meta.get("error")
            self._last_ai_round_diagnostics = meta.get("round_diagnostics") or []
            return findings
        except Exception as e:
            logger.warning("AI scan failed: %s", e)
            self._last_ai_rounds = 1
            self._last_ai_warning = None
            self._last_ai_error = str(e)
            self._last_ai_round_diagnostics = [
                {
                    "round": 1,
                    "returncode": None,
                    "timeout": False,
                    "error_type": e.__class__.__name__,
                    "error": str(e),
                }
            ]
            return []
