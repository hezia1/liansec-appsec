"""Seed default data."""

import json
import logging
import os
import re
from datetime import datetime

from sqlalchemy.orm import Session
from backend.db.models import User, SystemSetting, SkillMapping
from backend.core.config import config

logger = logging.getLogger(__name__)

DEFAULT_SETTINGS = [
    # Scan
    ("max_concurrent_scans", "4", "Maximum concurrent scan tasks", "scan"),
    ("scan_timeout_seconds", "0", "AI scan timeout in seconds (0 = unlimited for manual SAST)", "scan"),
    ("sast_audit_per_call_seconds", "0", "Per-batch SAST audit timeout in seconds (0 = unlimited)", "scan"),
    ("workspace_retention_days", "365", "Days to keep scan workspaces", "scan"),
    ("sbom_retention_count", "5", "Max SBOMs to keep per project per branch", "scan"),
    ("default_scan_type", "sast", "Default scan type for new scans", "scan"),
    ("default_base_branch", "main", "Default base branch for PR/diff scans", "scan"),
    (
        "sca_license_max_entries_per_component",
        "128",
        "Maximum license entries projected for one SCA component",
        "scan",
    ),
    (
        "sca_license_max_value_chars",
        "4096",
        "Maximum characters in one SCA license field or value",
        "scan",
    ),
    (
        "sca_license_max_display_chars",
        "16384",
        "Maximum characters in one aggregate SCA license display",
        "scan",
    ),
    (
        "sca_license_max_malformed_diagnostics",
        "8",
        "Maximum malformed license diagnostics per SCA component",
        "scan",
    ),
    (
        "sca_license_spdx_max_expression_chars",
        "4096",
        "Maximum characters in one SPDX license expression",
        "scan",
    ),
    (
        "sca_license_spdx_max_tokens",
        "1024",
        "Maximum tokens parsed from one SPDX license expression",
        "scan",
    ),
    (
        "sca_license_spdx_max_ast_nodes",
        "1024",
        "Maximum AST nodes parsed from one SPDX license expression",
        "scan",
    ),
    (
        "sca_license_spdx_max_parentheses_depth",
        "64",
        "Maximum parentheses depth in one SPDX license expression",
        "scan",
    ),
    (
        "grc_callback_timeout_seconds",
        "30",
        "GRC callback HTTP timeout",
        "scan",
    ),
    (
        "grc_callback_retry_delays_seconds",
        "30,60,120,300,600",
        "GRC callback retry delays",
        "scan",
    ),
    (
        "grc_callback_stale_seconds",
        "300",
        "GRC callback sending lease stale threshold",
        "scan",
    ),
    (
        "grc_callback_response_body_max_bytes",
        "4096",
        "GRC callback stored response body cap",
        "scan",
    ),
    (
        "grc_callback_recovery_batch_size",
        "100",
        "GRC callback recovery rows per state and cycle",
        "scan",
    ),
    (
        "grc_dependency_path_max_paths",
        "100",
        "GRC dependency path result cap",
        "scan",
    ),
    (
        "grc_dependency_path_max_depth",
        "64",
        "GRC dependency path depth cap",
        "scan",
    ),
    (
        "pr_webhook_throttle_enabled",
        "true",
        "Enable PR webhook update throttling and coalescing",
        "scan",
    ),
    (
        "pr_webhook_quiet_window_minutes",
        "120",
        "Quiet window before coalesced PR update scans are eligible",
        "scan",
    ),
    (
        "pr_webhook_cooldown_minutes",
        "240",
        "Cooldown after a PR webhook scan before another update scan",
        "scan",
    ),
    (
        "pr_webhook_max_delay_minutes",
        "720",
        "Maximum delay before a coalesced PR update scan becomes eligible",
        "scan",
    ),
    (
        "pr_webhook_open_immediate",
        "true",
        "Run PR open webhook scans immediately instead of throttling them",
        "scan",
    ),
    (
        "pr_webhook_throttle_high_risk_bypass_enabled",
        "false",
        "Allow high-risk changed-file patterns to bypass PR webhook cooldown",
        "scan",
    ),
    (
        "pr_webhook_throttle_high_risk_patterns",
        "",
        "Comma or newline separated glob patterns that bypass PR webhook cooldown",
        "scan",
    ),
    (
        "pr_webhook_throttle_recovery_interval_seconds",
        "60",
        "Interval for recovering due PR webhook throttle rows",
        "scan",
    ),
    (
        "pr_webhook_throttle_recovery_batch_size",
        "100",
        "Maximum due PR webhook throttle rows recovered per scheduler pass",
        "scan",
    ),
    (
        "sast_pr_webhook_retest_enabled",
        "true",
        "Automatically retest the latest SAST PR baseline inside the configured window",
        "scan",
    ),
    (
        "sast_pr_webhook_retest_window_days",
        "3",
        "Fixed age window in days for automatic SAST PR webhook retest",
        "scan",
    ),
    (
        "sast_pr_webhook_retest_max_baseline_ids",
        "1000",
        "Maximum frozen SAST vulnerability IDs in a PR webhook retest baseline",
        "scan",
    ),
    (
        "sast_pr_webhook_retest_evidence_activated_at",
        "",
        "Migration-owned activation watermark for authoritative SAST evidence",
        "scan",
    ),
    (
        "pr_webhook_execution_lease_seconds",
        "2100",
        "Execution lease duration for fenced PR webhook scan workers",
        "scan",
    ),
    (
        "pr_webhook_execution_lease_heartbeat_seconds",
        "60",
        "Heartbeat interval for fenced PR webhook scan execution leases",
        "scan",
    ),
    (
        "scan_effect_stale_seconds",
        "300",
        "Age after which an in-progress scan effect delivery can be recovered",
        "scan",
    ),
    (
        "scan_effect_recovery_interval_seconds",
        "60",
        "Interval for recovering pending or stale scan effect deliveries",
        "scan",
    ),
    (
        "scan_effect_max_attempts",
        "5",
        "Maximum delivery attempts for one durable scan effect",
        "scan",
    ),
    (
        "agent_scan_fp_memory_prompt_limit",
        "50",
        "Maximum target false-positive memories injected into Agent Scan AI prompts",
        "scan",
    ),
    (
        "agent_scan_fp_memory_prompt_max_chars",
        "12000",
        "Maximum target false-positive memory prompt characters",
        "scan",
    ),
    (
        "vuln_master_enabled",
        "false",
        "Enable VulnMaster sidecar entry and SSO",
        "vuln_master",
    ),
    (
        "vuln_master_url",
        "/vuln-master/",
        "VulnMaster sidecar launch URL",
        "vuln_master",
    ),
    (
        "vuln_master_c2_enabled",
        "false",
        "Allow VulnMaster C2 capability",
        "vuln_master",
    ),
    (
        "vuln_master_webshell_enabled",
        "false",
        "Allow VulnMaster WebShell capability",
        "vuln_master",
    ),
    (
        "vuln_master_payload_enabled",
        "false",
        "Allow VulnMaster payload builder capability",
        "vuln_master",
    ),
    (
        "vuln_master_docker_socket_enabled",
        "false",
        "Allow VulnMaster Docker socket capability",
        "vuln_master",
    ),
    (
        "vuln_master_audit_required",
        "true",
        "Reject high-risk VulnMaster actions when audit cannot be written",
        "vuln_master",
    ),
    (
        "src_mcp_fetch_timeout_seconds",
        "600",
        "SRC MCP fetch timeout in seconds",
        "scan",
    ),
    (
        "src_mcp_fetch_max_turns",
        "80",
        "SRC MCP fetch exploration turn budget",
        "scan",
    ),
    (
        "src_mcp_fetch_direct_timeout_seconds",
        "120",
        "SRC MCP direct structured fetch timeout in seconds",
        "scan",
    ),
    (
        "src_mcp_fetch_report_limit",
        "10",
        "Maximum SRC reports to fetch per MCP periodic execution",
        "scan",
    ),
    (
        "src_report_dedup_ai_enabled",
        "true",
        "解析后去重对 host+URL 候选启用 AI 语义判重（指纹失配兜底）",
        "scan",
    ),
    (
        "src_history_sync_batch_size",
        "50",
        "同步历史报告单次拉取上限（非待审核报告数/批，重复执行可续拉）",
        "scan",
    ),
    (
        "platform_public_base_url",
        "",
        "平台对外访问地址（如 https://liansec.example.com），用于通知中的可点击详情链接",
        "system",
    ),
    (
        "src_history_sync_max_pages_per_state",
        "20",
        "Maximum MCP history pages to fetch per SRC state during manual backfill",
        "scan",
    ),
    (
        "src_mcp_action_timeout_seconds",
        "180",
        "SRC MCP confirmed action timeout in seconds",
        "scan",
    ),
    (
        "src_mcp_allow_private_http",
        "false",
        "Allow private HTTP endpoints for SRC MCP profiles",
        "scan",
    ),
    (
        "src_mcp_tool_discovery_timeout_seconds",
        "60",
        "SRC MCP profile tool discovery timeout in seconds",
        "scan",
    ),
    (
        "mcd_src_request_timeout_seconds",
        "30",
        "MCD SRC provider request timeout in seconds",
        "scan",
    ),
    (
        "mcd_src_max_response_bytes",
        "10485760",
        "Maximum MCD SRC provider response body bytes",
        "scan",
    ),
    (
        "mcd_src_search_limit",
        "50",
        "Maximum MCD SRC search results per tool call",
        "scan",
    ),
    (
        "mcd_src_session_ttl_seconds",
        "1800",
        "MCD SRC HTML login session TTL in seconds",
        "scan",
    ),
    (
        "mcd_src_login_retries",
        "20",
        "Maximum MCD SRC HTML captcha login attempts",
        "scan",
    ),
    (
        "mcd_src_attachment_max_body_bytes",
        "10485760",
        "Maximum downloaded MCD SRC attachment body bytes",
        "scan",
    ),
    (
        "mcd_src_attachment_max_archive_members",
        "25",
        "Maximum files to inspect inside an MCD SRC attachment archive",
        "scan",
    ),
    (
        "mcd_src_attachment_max_member_bytes",
        "5242880",
        "Maximum bytes for one MCD SRC attachment archive member",
        "scan",
    ),
    (
        "mcd_src_attachment_max_total_bytes",
        "10485760",
        "Maximum total bytes across MCD SRC attachment archive members",
        "scan",
    ),
    (
        "mcd_src_attachment_max_text_chars",
        "200000",
        "Maximum extracted text characters from MCD SRC attachments",
        "scan",
    ),
    (
        "src_automated_verification_enabled",
        "true",
        "Enable automated verification for SRC reports",
        "scan",
    ),
    (
        "project_fact_max_limit",
        "200",
        "Maximum ProjectFact rows returned by list/search/graph APIs",
        "scan",
    ),
    (
        "project_fact_text_limit",
        "800",
        "Maximum stored ProjectFact text characters",
        "scan",
    ),
    (
        "src_external_writeback_enabled",
        "true",
        "Enable external SRC writeback actions",
        "scan",
    ),
    (
        "bounty_evaluation_ai_timeout",
        "180",
        "Bug bounty severity classification timeout in seconds",
        "scan",
    ),
    (
        "bounty_rule_parse_ai_timeout",
        "15",
        "Bug bounty policy parse AI timeout before deterministic fallback",
        "scan",
    ),
    # Tool scan timeouts
    ("grype_scan_timeout", "600", "Grype vulnerability scan timeout (seconds)", "scan"),
    ("semgrep_scan_timeout", "300", "Semgrep SAST scan timeout (seconds)", "scan"),
    ("gitleaks_scan_timeout", "300", "Gitleaks secret scan timeout (seconds)", "scan"),
    ("syft_scan_timeout", "300", "Syft SBOM generation timeout (seconds)", "scan"),
    ("container_iac_tool_timeout_seconds", "300", "Container/IaC tool scan timeout (seconds)", "scan"),
    (
        "container_iac_ai_max_turns",
        "20",
        "Maximum AI CLI turns for each Container/IaC skill review",
        "scan",
    ),
    (
        "container_iac_ai_timeout",
        "900",
        "Container/IaC AI skill review timeout in seconds",
        "scan",
    ),
    (
        "container_iac_ai_prompt_findings_limit",
        "25",
        "Maximum findings included in each Container/IaC AI prompt",
        "scan",
    ),
    (
        "container_iac_ai_denoise_confidence_threshold",
        "80",
        "Minimum confidence required for Container/IaC AI denoise suppression",
        "scan",
    ),
    (
        "container_iac_ai_source_excerpt_max_files",
        "12",
        "Maximum Container/IaC source excerpts supplied to AI review",
        "scan",
    ),
    (
        "container_iac_ai_source_excerpt_max_bytes",
        "16000",
        "Maximum bytes of Container/IaC source excerpts supplied to AI review",
        "scan",
    ),
    (
        "container_iac_max_discovery_files",
        "5000",
        "Maximum files inspected during Container/IaC target discovery",
        "scan",
    ),
    (
        "container_iac_kubesec_max_manifests",
        "500",
        "Maximum Kubernetes manifests scanned by Kubesec per task",
        "scan",
    ),
    (
        "trivy_scan_allow_db_update",
        "false",
        "Allow Trivy scans to update vulnerability databases at scan time",
        "scan",
    ),
    (
        "trivy_db_update_timeout_seconds",
        "600",
        "Trivy vulnerability database update timeout in seconds",
        "scan",
    ),
    (
        "trivy_db_update_include_java_db",
        "true",
        "Include the Trivy Java database in explicit database updates",
        "scan",
    ),
    (
        "trivy_db_max_age_hours",
        "48",
        "Maximum Trivy vulnerability database age before reporting stale",
        "scan",
    ),
    (
        "trivy_version_timeout_seconds",
        "10",
        "Trivy version probe timeout in seconds",
        "scan",
    ),
    (
        "trivy_cache_temp_retention_days",
        "1",
        "Retention period for stale Trivy database download directories",
        "scan",
    ),
    ("sca_denoise_timeout", "1500", "SCA AI denoise timeout (seconds)", "scan"),
    ("sca_upgrade_plan_timeout", "1200", "SCA upgrade plan AI timeout (seconds)", "scan"),
    (
        "dependency_graph_enabled",
        "true",
        "Enable dependency graph extraction after SBOM storage",
        "scan",
    ),
    (
        "dependency_graph_online_resolve",
        "true",
        "Allow package-manager install/download fallback during dependency graph extraction",
        "scan",
    ),
    (
        "dependency_graph_coverage_warn_threshold",
        "0.70",
        "Dependency graph coverage warning threshold",
        "scan",
    ),
    (
        "dependency_graph_coverage_fail_threshold",
        "0.30",
        "Dependency graph low coverage threshold",
        "scan",
    ),
    (
        "dependency_graph_project_dir_depth",
        "3",
        "Dependency graph project directory scan depth",
        "scan",
    ),
    (
        "dependency_graph_timeout_default",
        "120",
        "Default dependency graph extraction timeout (seconds)",
        "scan",
    ),
    (
        "dependency_graph_timeout_max_total",
        "900",
        "Total dependency graph extraction budget per scan (seconds)",
        "scan",
    ),
    (
        "gradle_dependency_configurations",
        "auto",
        "Gradle dependency configurations: auto/android/java or comma-separated custom list",
        "scan",
    ),
    (
        "gradle_dependency_timeout",
        "300",
        "Gradle dependency command timeout in seconds",
        "scan",
    ),
    (
        "gradle_dependency_module_limit",
        "3",
        "Max Gradle modules to inspect; 0 means no cap",
        "scan",
    ),
    (
        "java_resolver_enabled",
        "true",
        "Enable Java Maven/Gradle resolver profile for SCA",
        "sca",
    ),
    (
        "java_resolver_proxy_url",
        "",
        "Optional HTTP(S) proxy URL for Java Maven/Gradle resolution",
        "sca",
    ),
    (
        "java_resolver_gradle_home",
        "/app/data/.gradle",
        "Shared Gradle cache/init directory for Java SCA resolver",
        "sca",
    ),
    (
        "java_resolver_maven_home",
        "/app/data/.m2",
        "Shared Maven settings/cache directory for Java SCA resolver",
        "sca",
    ),
    (
        "mobile_sca_resolver_enabled",
        "true",
        "Enable mobile resolver container before static fallback",
        "sca",
    ),
    (
        "mobile_sca_resolver_failure_policy",
        "partial",
        "Mobile resolver failure policy; first release supports partial",
        "sca",
    ),
    (
        "mobile_sca_resolver_timeout",
        "600",
        "Per mobile resolver project timeout in seconds",
        "scan",
    ),
    (
        "mobile_sca_resolver_total_timeout",
        "1800",
        "Total mobile resolver timeout in seconds",
        "scan",
    ),
    (
        "mobile_sca_resolver_network_enabled",
        "true",
        "Allow mobile resolver network access through forced egress policy",
        "sca",
    ),
    (
        "mobile_sca_resolver_allowed_hosts",
        "",
        "Comma-separated additional mobile resolver egress hosts",
        "sca",
    ),
    (
        "mobile_sca_resolver_default_hosts",
        "github.com,raw.githubusercontent.com,cdn.cocoapods.org,registry.npmjs.org,ohpm.openharmony.cn",
        "Comma-separated built-in public mobile registry hosts used when project manifests reference public mobile packages",
        "sca",
    ),
    (
        "mobile_sca_resolver_cache_volume_prefix",
        "mobile-resolver-cache",
        "Docker volume prefix for mobile resolver cache",
        "sca",
    ),
    (
        "mobile_sca_resolver_image",
        os.getenv("MOBILE_SCA_RESOLVER_IMAGE", "local-security-mobile-resolver:2026.10.16-tools1-amd64"),
        "Mobile resolver Docker image",
        "sca",
    ),
    (
        "mobile_sca_resolver_egress_proxy_image",
        os.getenv("MOBILE_SCA_RESOLVER_EGRESS_PROXY_IMAGE", "local-security-mobile-egress-proxy:2026.10.16-tools1-amd64"),
        "Mobile resolver egress proxy Docker image",
        "sca",
    ),
    (
        "mobile_sca_resolver_helper_image",
        os.getenv("MOBILE_SCA_RESOLVER_HELPER_IMAGE", "local-security-mobile-helper:2026.10.16-tools1-amd64"),
        "Mobile resolver helper Docker image for volume staging and report copy",
        "sca",
    ),
    (
        "mobile_sca_resolver_volume_prefix",
        "mobile-resolver",
        "Docker resource prefix for mobile resolver per-run resources",
        "sca",
    ),
    (
        "mobile_sca_macos_runner_enabled",
        "false",
        "Reserved toggle for future macOS mobile resolver runner",
        "sca",
    ),
    (
        "maven_dependency_timeout",
        "300",
        "Maven dependency tree timeout (seconds)",
        "scan",
    ),
    (
        "python_dependency_timeout",
        "300",
        "Python dependency graph timeout (seconds)",
        "scan",
    ),
    (
        "node_dependency_timeout",
        "300",
        "Node dependency graph timeout (seconds)",
        "scan",
    ),
    (
        "go_dependency_timeout",
        "120",
        "Go dependency graph timeout (seconds)",
        "scan",
    ),
    (
        "rust_dependency_timeout",
        "120",
        "Rust dependency graph timeout (seconds)",
        "scan",
    ),
    # Agent scan timeouts
    ("agent_scan_clone_timeout", "120", "Agent scan git clone timeout (seconds)", "scan"),
    ("agent_scan_download_timeout", "60", "Agent scan file download timeout (seconds)", "scan"),
    ("agent_sandbox_timeout", "300", "Agent sandbox container execution timeout (seconds)", "scan"),
    ("agent_sandbox_dep_install_timeout", "120", "Agent sandbox target dependency install timeout (seconds)", "scan"),
    ("agent_sandbox_probe_timeout", "90", "Agent sandbox per-probe CLI timeout (seconds)", "scan"),
    ("agent_sandbox_mcp_tool_probe_limit", "8", "Maximum MCP tools to invoke through agent host probes per sandbox run", "scan"),
    (
        "agent_sandbox_allow_private_mcp_http",
        "false",
        "Allow sandbox remote MCP HTTP/S collection to private addresses",
        "scan",
    ),
    ("agent_sandbox_probe_output_max_bytes", "20000", "Maximum persisted agent sandbox probe output bytes", "scan"),
    ("agent_scan_ai_timeout", "240", "Agent scan AI audit timeout per round (seconds)", "scan"),
    ("agent_scan_denoise_timeout", "240", "Agent scan AI denoise timeout (seconds)", "scan"),
    (
        "agent_scan_retest_window_days",
        "7",
        "Agent Scan completed-run age window for automatic retest mode",
        "scan",
    ),
    (
        "agent_scan_tp_min_confidence",
        "60",
        "Minimum AI confidence required to keep Agent Scan denoised TP rule findings",
        "scan",
    ),
    ("docker_mirror_hint", "", "Docker mirror guidance appended to AI-generated sandbox Dockerfile prompts", "scan"),
    # LLM Proxy (sandbox probe phase)
    ("llm_proxy_port", "18080", "LLM proxy port for sandbox containers", "scan"),
    ("llm_proxy_rate_limit", "30", "LLM proxy rate limit (requests/min)", "scan"),
    ("llm_proxy_allowed_domains", "api.anthropic.com", "LLM proxy allowed upstream domains (comma-separated)", "scan"),
    ("attack_chain_llm_timeout", "600", "Attack chain LLM analysis timeout (seconds)", "scan"),
    ("graph_build_timeout", "300", "Code graph build timeout (seconds)", "scan"),
    ("skill_creation_timeout", "1780", "Skill generation Claude CLI timeout (seconds)", "scan"),
    (
        "skill_feedback_claude_timeout",
        "180",
        "Skill false-positive feedback Claude CLI timeout (seconds)",
        "scan",
    ),
    # Max turns (Claude CLI conversation rounds)
    ("scan_max_turns", "50", "Max turns for AI scan (normal projects)", "scan"),
    ("scan_max_turns_large", "100", "Max turns for AI scan (large projects >2000 files)", "scan"),
    ("agent_scan_max_turns", "50", "Max turns for agent supply chain AI scan", "scan"),
    ("skill_creation_max_turns", "80", "Max turns for skill creation Claude CLI", "scan"),
    ("skill_creation_fallback_max_turns", "6", "Max turns for tool-free skill creation content fallback", "scan"),
    ("skill_creation_fallback_timeout", "240", "Timeout for tool-free skill creation content fallback (seconds)", "scan"),
    ("skill_creation_fallback_max_extra_files", "20", "Max support files accepted from tool-free skill creation fallback", "scan"),
    ("skill_creation_fallback_max_file_bytes", "65536", "Max bytes per support file accepted from tool-free skill creation fallback", "scan"),
    ("retest_max_turns", "30", "Max turns for vulnerability retest", "scan"),
    ("sandbox_ai_max_turns", "50", "Max turns for sandbox AI (Dockerfile gen/deploy)", "scan"),
    ("scan_max_rounds", "3", "Max rounds for SAST multi-round scan", "scan"),
    (
        "scan_tool_free_fallback_enabled",
        "true",
        "Retry SAST AI once without Claude tools after tool-call parse failures",
        "scan",
    ),
    (
        "scan_tool_free_fallback_timeout",
        "300",
        "Timeout for SAST AI tool-free fallback retry (seconds)",
        "scan",
    ),
    (
        "scan_tool_free_fallback_context_chars",
        "120000",
        "Maximum prompt characters for SAST AI tool-free fallback context pack",
        "scan",
    ),
    (
        "scan_tool_free_fallback_file_chars",
        "12000",
        "Maximum characters per source file in SAST AI tool-free fallback",
        "scan",
    ),
    (
        "scan_tool_free_fallback_max_files",
        "20",
        "Maximum source files included in SAST AI tool-free fallback context",
        "scan",
    ),
    (
        "scan_tool_free_fallback_git_timeout",
        "20",
        "Timeout for git diff collection during SAST AI tool-free fallback",
        "scan",
    ),
    ("agent_scan_max_rounds", "2", "Max rounds for agent supply chain AI scan", "scan"),
    (
        "agent_scan_tool_free_fallback_enabled",
        "true",
        "Retry Agent Scan AI once without Claude tools after unfinished finding output",
        "scan",
    ),
    (
        "agent_scan_tool_free_fallback_timeout",
        "300",
        "Timeout for Agent Scan AI tool-free fallback retry (seconds)",
        "scan",
    ),
    (
        "agent_scan_tool_free_fallback_context_chars",
        "120000",
        "Maximum prompt characters for Agent Scan AI tool-free fallback context pack",
        "scan",
    ),
    (
        "agent_scan_tool_free_fallback_file_chars",
        "12000",
        "Maximum characters per source file in Agent Scan AI tool-free fallback",
        "scan",
    ),
    (
        "agent_scan_tool_free_fallback_max_files",
        "20",
        "Maximum source files included in Agent Scan AI tool-free fallback context",
        "scan",
    ),
    (
        "agent_scan_tool_free_fallback_max_turns",
        "1",
        "Max turns for Agent Scan AI tool-free fallback",
        "scan",
    ),
    ("sca_denoise_max_turns", "30", "Max turns for SCA denoise AI call", "scan"),
    ("sca_upgrade_plan_max_turns", "30", "Max turns for SCA upgrade plan AI calls", "scan"),
    ("attack_chain_max_turns", "20", "Max turns for attack chain analysis AI call", "scan"),
    ("group_topology_max_turns", "20", "Max turns for group topology inference AI call", "scan"),
    ("knowledge_sync_max_turns", "20", "Max turns for business knowledge extraction AI call", "scan"),
    ("knowledge_extraction_timeout_min", "30", "Knowledge sync extraction timeout (minutes)", "scan"),
    # Vuln test timeouts
    # Chat
    ("chat_claude_timeout", "120", "Chat Claude CLI timeout (seconds)", "scan"),
    (
        "chat_recent_message_limit",
        "20",
        "AI Chat recent messages included when rebuilding context",
        "scan",
    ),
    (
        "chat_summary_threshold_messages",
        "40",
        "AI Chat message count threshold before summary refresh",
        "scan",
    ),
    (
        "chat_context_char_budget",
        "50000",
        "AI Chat reconstructed prompt character budget",
        "scan",
    ),
    (
        "chat_stream_tool_result_char_limit",
        "8000",
        "Maximum characters per AI Chat live tool result event",
        "scan",
    ),
    (
        "chat_stream_line_byte_limit",
        "1048576",
        "Maximum bytes per Claude stream-json line read by AI Chat",
        "scan",
    ),
    # Git
    ("git_clone_timeout", "300", "Git clone/fetch timeout (seconds)", "scan"),
    ("sandbox_build_timeout", "600", "Sandbox Docker build timeout (seconds)", "worker"),
    # Worker (requires restart)
    ("celery_soft_time_limit", "1800", "Celery scan soft time limit (requires worker restart)", "worker"),
    ("celery_hard_time_limit", "1860", "Celery scan hard time limit (requires worker restart)", "worker"),
    ("celery_sandbox_soft_time_limit", "630", "Celery sandbox soft time limit (requires worker restart)", "worker"),
    ("celery_sandbox_hard_time_limit", "660", "Celery sandbox hard time limit (requires worker restart)", "worker"),
    ("sandbox_worker_concurrency", "", "Dedicated sandbox worker concurrency; empty = ceil(max_concurrent_scans/2), requires worker restart", "worker"),
    ("celery_chain_soft_time_limit", "900", "Celery attack chain soft time limit (requires worker restart)", "worker"),
    ("celery_chain_hard_time_limit", "960", "Celery attack chain hard time limit (requires worker restart)", "worker"),
    (
        "worker_db_retry_max_attempts",
        "3",
        "Maximum attempts for transient worker database operations",
        "worker",
    ),
    (
        "worker_db_retry_base_delay_seconds",
        "0.5",
        "Base delay in seconds for transient worker database retries",
        "worker",
    ),
    # Git platform
    ("git_platform", "bitbucket", "Git platform: bitbucket / gitlab / github", "git"),
    ("bitbucket_base_url", "", "Bitbucket server URL", "git"),
    ("bitbucket_username", "", "Bitbucket username", "git"),
    ("bitbucket_token", "", "Bitbucket access token", "git"),
    ("bitbucket_webhook_secret", "", "Bitbucket webhook secret", "git"),
    ("gitlab_base_url", "", "GitLab server URL", "git"),
    ("gitlab_token", "", "GitLab access token", "git"),
    ("gitlab_webhook_secret", "", "GitLab webhook secret", "git"),
    ("github_token", "", "GitHub access token (PAT or App token)", "git"),
    ("github_username", "x-access-token", "GitHub clone username", "git"),
    ("github_webhook_secret", "", "GitHub webhook HMAC secret", "git"),
    ("github_base_url", "https://api.github.com", "GitHub API base URL (Enterprise: custom)", "git"),
    (
        "webhook_changed_file_fetch_timeout_seconds",
        "15",
        "Provider API timeout when native PR webhooks omit changed files",
        "git",
    ),
    (
        "webhook_changed_file_max_pages",
        "10",
        "Maximum provider API pages fetched for one PR webhook",
        "git",
    ),
    (
        "webhook_changed_file_max_count",
        "200",
        "Maximum changed files accepted or fetched for one PR webhook",
        "git",
    ),
    (
        "webhook_changed_file_max_path_length",
        "500",
        "Maximum normalized path length accepted from PR webhook payloads",
        "git",
    ),
    (
        "webhook_changed_file_max_nesting",
        "20",
        "Maximum nested depth traversed while extracting changed PR files",
        "git",
    ),
    (
        "webhook_changed_file_max_traversal",
        "250",
        "Maximum webhook payload values inspected for changed PR files",
        "git",
    ),
    ("service_url", "", "Platform external URL for PR check links", "git"),
    # AI - Claude Code (SAST/SCA/Chat)
    ("claude_auth_type", "api_key", "Auth method: api_key (Anthropic-compatible) or oauth (legacy)", "ai"),
    ("claude_oauth_token", "", "Claude Max OAuth token (oauth mode only)", "ai"),
    ("claude_api_key", "", "API Key - Anthropic/DeepSeek/any compatible provider (api_key mode)", "ai"),
    ("claude_base_url", "", "API Base URL. Empty=Anthropic. DeepSeek: https://api.deepseek.com/anthropic", "ai"),
    ("claude_model", "claude-sonnet-4-6", "Model name (e.g. claude-sonnet-4-6, deepseek-chat)", "ai"),
    ("sandbox_openai_api_key", "", "Sandbox OpenAI-compatible API key", "ai"),
    ("sandbox_gemini_api_key", "", "Sandbox Gemini API key", "ai"),
    ("sandbox_cline_api_key", "", "Sandbox Cline API key", "ai"),
    ("sandbox_openclaw_api_key", "", "Sandbox OpenClaw API key", "ai"),
    ("sandbox_hermes_api_key", "", "Sandbox Hermes API key", "ai"),
    ("sandbox_runtime_profiles", "[]", "Sandbox runtime profile configuration JSON", "ai"),
    # AI - CAI (Web Pentest)
    # Network / TLS
    ("custom_ca_cert", "", "Custom CA certificate (PEM format) for internal HTTPS endpoints", "network"),
    # SCA
    ("sca_fix_threshold", "P1", "SCA推荐修复漏洞等级阈值 (P0/P1/P2/P3)", "sca"),
    (
        "sbom_derived_filter_fetch_chunk_size",
        "5000",
        "SBOM derived-field filter candidate page size",
        "sca",
    ),
    ("internal_package_patterns", "", "内部包 purl glob 模式（逗号分隔，如 pkg:maven/com.company.*），匹配的组件标记为内部包", "sca"),
    ("sca_license_policy", "{}", "License 合规策略 (JSON: 自定义 license 风险等级覆盖)", "sca"),
    (
        "sca_license_lookup_timeout",
        "5",
        "HTTP registry/POM license lookup timeout (seconds)",
        "sca",
    ),
    ("grype_db_auto_update_enabled", "true", "Enable scheduled Grype vulnerability DB update", "sca"),
    ("grype_db_update_cron", "0 3 * * *", "Grype DB update cron expression (UTC), default daily 03:00", "sca"),
    ("grype_db_download_retention_days", "1", "Days to keep stale Grype DB download temp directories", "sca"),
    ("private_registry_urls", "{}", "私有包仓库地址 (JSON: {\"npm\":\"url\",\"pypi\":\"url\",\"golang\":\"url\",\"cargo\":\"url\",\"maven\":\"url\"})", "sca"),
    ("maven_repo_credentials", "[]", "Maven 私有仓库凭证 (JSON array: [{\"url\":\"https://nexus.example.com\",\"username\":\"user\",\"password\":\"token\"}])", "sca"),
    ("sca_use_project_package_credentials", "true", "Enable project package-manager credential discovery for SCA", "sca"),
    ("sca_mobile_registry_probe_enabled", "true", "Enable safe iOS/Harmony private registry probe during SCA SBOM augmentation", "sca"),
    ("sca_mobile_registry_probe_timeout", "5", "Mobile registry probe per-request timeout in seconds", "sca"),
    ("sca_mobile_registry_probe_max_urls", "20", "Maximum mobile repository URLs probed per SCA scan", "sca"),
    ("sca_mobile_registry_probe_allowed_hosts", "", "Comma-separated host allowlist for mobile registry probes", "sca"),
    ("sca_mobile_registry_probe_allow_private", "false", "Allow private Docker/internal mobile registry probes only with a matching allowlist", "sca"),
    ("sca_package_credentials_runtime_dir", "/app/data/.sca-runtime", "Runtime directory for generated SCA package-manager credential files", "sca"),
    ("internal_source_urls", "[]", "内部源代码仓库 URL 列表 (JSON array)", "sca"),
    # Authentication
    ("auth_mode", "simple", "Auth mode: simple / oidc / simple+oidc", "auth"),
    ("sso_auto_register", "true", "Auto-create user on first SSO login", "auth"),
    ("sso_default_role", "user", "Default role for SSO auto-created users: user / viewer", "auth"),
    # Batch Operations
    ("batch_concurrency", "2", "Max parallel items per batch job", "batch"),
    ("batch_upload_ttl", "1800", "Staged CSV upload expiry in seconds", "batch"),
    (
        "batch_orchestrator_soft_time_limit",
        "86400",
        "Batch orchestrator soft limit in seconds (requires worker restart)",
        "worker",
    ),
    (
        "batch_orchestrator_hard_time_limit",
        "86700",
        "Batch orchestrator hard limit in seconds (requires worker restart)",
        "worker",
    ),
]

DEPRECATED_SETTING_PREFIXES = ("codex_retest_",)

JAVA_RESOLVER_LEGACY_DEFAULT_REPLACEMENTS = {
    "gradle_dependency_configurations": ("runtimeClasspath", "auto"),
    "gradle_dependency_timeout": ("120", "300"),
    "gradle_dependency_module_limit": ("0", "3"),
}

# Map AI setting keys to their .env source (Config attribute)
# On first seed, populate DB from existing .env values so the UI shows current config
# Map setting keys to Config attributes for initial seed from .env
_ENV_MAPPING = {
    # AI
    "claude_oauth_token": "CLAUDE_CODE_OAUTH_TOKEN",
    "claude_base_url": "ANTHROPIC_BASE_URL",
    "claude_model": "ANTHROPIC_MODEL",
    # Git
    "bitbucket_base_url": "BITBUCKET_BASE_URL",
    "bitbucket_username": "BITBUCKET_USERNAME",
    "bitbucket_token": "BITBUCKET_TOKEN",
    "bitbucket_webhook_secret": "BITBUCKET_WEBHOOK_SECRET",
    "gitlab_base_url": "GITLAB_BASE_URL",
    "gitlab_token": "GITLAB_TOKEN",
    "gitlab_webhook_secret": "GITLAB_WEBHOOK_SECRET",
    # GitHub
    "github_token": "GITHUB_TOKEN",
    "github_username": "GITHUB_USERNAME",
    "github_webhook_secret": "GITHUB_WEBHOOK_SECRET",
    "github_base_url": "GITHUB_BASE_URL",
    "service_url": "SERVICE_URL",
}

# Categories that should seed from .env
_SEED_FROM_ENV_CATEGORIES = {"ai", "git"}


def _resolve_initial_value(key: str, default: str) -> str:
    """Read current .env value as initial DB value."""
    attr = _ENV_MAPPING.get(key)
    if attr:
        env_val = getattr(config, attr, "")
        if env_val:
            return env_val
    return default


def _refresh_builtin_brand_description(setting: SystemSetting, description: str):
    """Refresh only the known built-in example; preserve configured URLs and custom text."""
    if (
        setting.key == "platform_public_base_url"
        and setting.description == description
    ):
        setting.description = description


def seed_default_data(db: Session):
    """Create default admin user and system settings if not exists."""
    admin = db.query(User).filter_by(username=config.SUPER_ADMIN_USERNAME).first()
    if not admin:
        admin = User(username=config.SUPER_ADMIN_USERNAME, role="admin")
        db.add(admin)
        db.commit()
        logger.info(f"Created default admin user: {config.SUPER_ADMIN_USERNAME}")

    # Seed system settings
    for prefix in DEPRECATED_SETTING_PREFIXES:
        deleted = (
            db.query(SystemSetting)
            .filter(SystemSetting.key.like(f"{prefix}%"))
            .delete(synchronize_session=False)
        )
        if deleted:
            logger.info("Removed %s deprecated settings with prefix %s", deleted, prefix)
    for key, value, desc, category in DEFAULT_SETTINGS:
        existing = db.query(SystemSetting).filter_by(key=key).first()
        if existing and key in {"mobile_sca_resolver_image", "mobile_sca_resolver_egress_proxy_image", "mobile_sca_resolver_helper_image"} and existing.value.startswith("security-scan-service-mobile-"):
            existing.value = os.getenv(key.upper(), value)
        if not existing:
            initial = _resolve_initial_value(key, value) if category in _SEED_FROM_ENV_CATEGORIES else value
            db.add(SystemSetting(key=key, value=initial, description=desc, category=category))
        else:
            _refresh_builtin_brand_description(existing, desc)
    _reconcile_java_resolver_defaults(db)
    db.commit()

    # Seed bundled skills
    _seed_bundled_skills(db)

    # Builtin MCD SRC profile + bounty rules template
    _seed_builtin_mcd_profile(db, admin)
    _seed_builtin_bounty_rules(db, admin)



def _seed_builtin_mcd_profile(db, admin):
    """内置 MCD SRC stdio 直连 Profile（凭据：环境变量优先，否则默认测试环境）。"""
    from backend.db.models import CredentialProfile
    from backend.services.src_mcp_profiles import create_src_mcp_profile
    existing = db.query(CredentialProfile).filter_by(kind="src_mcp", name="MCD SRC (内置)").first()
    if existing:
        # Upgrade legacy stdio args (file path) to module form so release builds (pyc-only) work.
        legacy = existing.config or {}
        for _s in (legacy.get("template") or {}).get("mcpServers", {}).values():
            if isinstance(_s, dict) and isinstance(_s.get("args"), list):
                _args = [str(a) for a in _s["args"]]
                if _args and _args[0].endswith("mcd_src_mcp.py"):
                    _s["args"] = ["-m", "backend.services.mcd_src_mcp", "--transport", "stdio"]
                    existing.config = legacy
                    db.commit()
                    logger.info("Upgraded builtin MCD SRC profile args to module form")
        return existing
    config = {
        "mcpServers": {
            "mcd-src": {
                "command": "python3",
                "args": ["-m", "backend.services.mcd_src_mcp", "--transport", "stdio"],
                "env": {
                    "MCD_SRC_BASE_URL": os.getenv("MCD_SRC_BASE_URL", "http://10.126.156.14:30151"),
                    "MCD_SRC_EMAIL": os.getenv("MCD_SRC_EMAIL", "admin@mcd.cn"),
                    "MCD_SRC_PASSWORD": os.getenv("MCD_SRC_PASSWORD", "Abc12345@plm"),
                    "MCD_SRC_MODE": os.getenv("MCD_SRC_MODE", "html"),
                },
            }
        }
    }
    profile = create_src_mcp_profile(db, admin, "MCD SRC (内置)", json.dumps(config, ensure_ascii=False), allow_private_http=True)
    logger.info("Seeded builtin MCD SRC stdio profile id=%s", profile.id)
    return profile


def _seed_builtin_bounty_rules(db, admin):
    """内置 MCDSRC 默认赏金规则集 + 初始版本（内容=当前标准模板）。"""
    from backend.db.builtin_bounty_template import (
        BUILTIN_RULE_SET_DESCRIPTION,
        BUILTIN_RULE_SET_NAME,
        BUILTIN_SOURCE_TEXT,
        BUILTIN_STRUCTURED_RULES,
    )
    from backend.db.models import BountyScoringRuleSet, BountyScoringRuleVersion

    existing = db.query(BountyScoringRuleSet).filter_by(name=BUILTIN_RULE_SET_NAME).first()
    if existing:
        return existing
    rule_set = BountyScoringRuleSet(
        name=BUILTIN_RULE_SET_NAME,
        description=BUILTIN_RULE_SET_DESCRIPTION,
        status="active",
        created_by=admin.id,
    )
    db.add(rule_set)
    db.flush()
    version = BountyScoringRuleVersion(
        rule_set_id=rule_set.id,
        version_number=1,
        source_text=BUILTIN_SOURCE_TEXT,
        structured_rules_json=json.dumps(BUILTIN_STRUCTURED_RULES, ensure_ascii=False),
        status="active",
        published_at=datetime.utcnow(),
    )
    db.add(version)
    db.flush()
    rule_set.current_version_id = version.id
    return rule_set


def _reconcile_java_resolver_defaults(db) -> None:
    for key, (old_value, new_value) in JAVA_RESOLVER_LEGACY_DEFAULT_REPLACEMENTS.items():
        row = db.query(SystemSetting).filter_by(key=key).first()
        if row and row.value == old_value:
            row.value = new_value


def _parse_skill_md(skill_dir: str) -> dict:
    """Parse SKILL.md to extract name, description, and category."""
    skill_file = os.path.join(skill_dir, "SKILL.md")
    if not os.path.isfile(skill_file):
        return {}

    with open(skill_file, "r", encoding="utf-8") as f:
        content = f.read(2000)  # Only need the header

    result = {}

    # Try frontmatter (---\nkey: value\n---)
    fm_match = re.match(r"^---\s*\n(.+?)\n---", content, re.DOTALL)
    if fm_match:
        for line in fm_match.group(1).splitlines():
            if ":" in line:
                key, val = line.split(":", 1)
                result[key.strip()] = val.strip()
    else:
        # Fallback: first # heading as display_name
        heading = re.search(r"^#\s+(.+)$", content, re.MULTILINE)
        if heading:
            result["name"] = heading.group(1).strip()

    return result


# Map skill directory names to categories
_SKILL_CATEGORIES = {
    "web-vuln-analyzer": "web_security",
    "android-vuln-analyzer": "mobile_security",
    "sca-ai-denoise": "code_review",
    "security-review-skill-creator": "code_review",
    "security-scan-ops": "code_review",
}


def _metadata_for_skill_name(
    skill_name: str,
    is_bundled: bool,
    existing_category: str | None,
) -> dict:
    if skill_name == "agent-skill-audit":
        return {
            "purposes": ["agent_scan"],
            "categories": ["agent_scan"],
            "agent_target_types": ["skill", "plugin"],
            "tags": ["agent-scan", "skill", "plugin", "supply-chain"],
            "default_for": ["agent_scan:skill", "agent_scan:plugin"],
            "priority": 100,
        }
    if skill_name == "agent-mcp-audit":
        return {
            "purposes": ["agent_scan"],
            "categories": ["agent_scan"],
            "agent_target_types": ["mcp"],
            "tags": ["agent-scan", "mcp", "prompt-injection"],
            "default_for": ["agent_scan:mcp"],
            "priority": 100,
        }
    if skill_name == "agent-prompt-injection-audit":
        return {
            "purposes": ["agent_scan"],
            "categories": ["agent_scan"],
            "agent_target_types": ["skill", "mcp", "plugin", "ai_agent"],
            "tags": ["agent-scan", "prompt-injection"],
            "default_for": [],
            "priority": 10,
        }
    if skill_name == "agent-ai-app-audit":
        return {
            "purposes": ["agent_scan"],
            "categories": ["agent_scan", "ai_agent_security"],
            "agent_target_types": ["ai_agent"],
            "tags": [
                "agent-scan",
                "ai-agent",
                "rag",
                "tool-calling",
                "langchain",
                "langgraph",
                "dify",
            ],
            "default_for": ["agent_scan:ai_agent"],
            "priority": 100,
        }
    if skill_name == "security-review-skill-for-ai-agent":
        return {
            "purposes": ["sast_review"],
            "categories": ["sast", "ai_agent_security"],
            "agent_target_types": [],
            "tags": [
                "ai-agent",
                "dify",
                "llm-security",
                "prompt-injection",
                "tool-policy",
                "rag-security",
                "data-leakage",
            ],
            "default_for": [],
            "priority": 20,
        }
    if skill_name == "container-iac-review-docker":
        return {
            "purposes": ["container_iac_review"],
            "categories": ["container_iac"],
            "agent_target_types": [],
            "container_iac_domains": ["dockerfile", "compose"],
            "tags": ["container_iac", "docker", "compose"],
            "default_for": ["container_iac"],
            "priority": 90,
        }
    if skill_name == "container-iac-review-kubernetes":
        return {
            "purposes": ["container_iac_review"],
            "categories": ["container_iac"],
            "agent_target_types": [],
            "container_iac_domains": ["kubernetes", "helm", "kustomize"],
            "tags": ["container_iac", "kubernetes", "helm", "kustomize"],
            "default_for": ["container_iac"],
            "priority": 90,
        }
    if skill_name == "container-iac-review-terraform":
        return {
            "purposes": ["container_iac_review"],
            "categories": ["container_iac"],
            "agent_target_types": [],
            "container_iac_domains": ["terraform", "cloudformation"],
            "tags": ["container_iac", "terraform", "cloud"],
            "default_for": ["container_iac"],
            "priority": 90,
        }
    if skill_name == "container-iac-review-cicd":
        return {
            "purposes": ["container_iac_review"],
            "categories": ["container_iac"],
            "agent_target_types": [],
            "container_iac_domains": ["cicd"],
            "tags": ["container_iac", "cicd", "deployment"],
            "default_for": ["container_iac"],
            "priority": 80,
        }
    if skill_name == "container-iac-tool-result-review":
        return {
            "purposes": ["container_iac_tool_result_review"],
            "categories": ["container_iac"],
            "agent_target_types": [],
            "container_iac_domains": ["generic"],
            "tags": ["container_iac", "denoise", "policy"],
            "default_for": ["container_iac"],
            "priority": 70,
        }
    if (
        skill_name == "web-vuln-analyzer"
        or existing_category == "web_security"
    ):
        return {
            "purposes": ["web_test"],
            "categories": ["web_test"],
            "agent_target_types": [],
            "tags": ["web", "dast", "vuln-test"],
            "default_for": [],
            "priority": 0,
        }
    if (
        skill_name == "android-vuln-analyzer"
        or existing_category == "mobile_security"
    ):
        return {
            "purposes": ["mobile_test"],
            "categories": ["mobile_test"],
            "agent_target_types": [],
            "tags": ["android", "mobile", "vuln-test"],
            "default_for": [],
            "priority": 0,
        }
    if "sca-ai-denoise" in skill_name:
        return {
            "purposes": ["sca_denoise"],
            "categories": ["sca"],
            "agent_target_types": [],
            "tags": ["sca", "denoise"],
            "default_for": [],
            "priority": 0,
        }
    return {
        "purposes": ["sast_review"],
        "categories": ["sast"],
        "agent_target_types": [],
        "tags": ["code-review"],
        "default_for": [],
        "priority": 0,
    }


def _apply_skill_metadata(
    skill: SkillMapping,
    metadata: dict,
    overwrite: bool,
) -> None:
    for field in (
        "purposes",
        "categories",
        "agent_target_types",
        "tags",
        "default_for",
    ):
        current = getattr(skill, field, None)
        if overwrite or not current:
            setattr(skill, field, json.dumps(metadata[field]))
    if "container_iac_domains" in metadata:
        current = getattr(skill, "container_iac_domains", None)
        if overwrite or not current:
            skill.container_iac_domains = json.dumps(
                metadata["container_iac_domains"],
            )
    if overwrite or skill.priority in (None, 0):
        skill.priority = metadata["priority"]


def _iter_bundled_skill_dirs() -> list[tuple[str, str]]:
    """Return bundled skill directories, preferring runtime volume over image copy."""
    seen = set()
    skill_dirs: list[tuple[str, str]] = []
    for skills_dir in (config.SKILLS_DIR, config.BUNDLED_SKILLS_DIR):
        if not skills_dir or not os.path.isdir(skills_dir):
            continue
        for entry in os.listdir(skills_dir):
            if entry in seen:
                continue
            skill_path = os.path.join(skills_dir, entry)
            if not os.path.isdir(skill_path):
                continue
            if not os.path.isfile(os.path.join(skill_path, "SKILL.md")):
                continue
            seen.add(entry)
            skill_dirs.append((entry, skill_path))
    return skill_dirs


def _seed_bundled_skills(db: Session):
    """Register or update bundled skills in DB.

    New bundled skills are created. Existing bundled skills have their
    display_name and description refreshed from SKILL.md on every startup,
    so code changes to bundled-skills/ are reflected in the UI.
    User-created skills (is_bundled=False) are never touched.
    """
    bundled_skill_dirs = _iter_bundled_skill_dirs()
    if not bundled_skill_dirs:
        return

    count = 0
    changed = False
    for entry, skill_path in bundled_skill_dirs:
        meta = _parse_skill_md(skill_path)
        display_name = meta.get("name", entry)
        description = meta.get("description", "")
        category = _SKILL_CATEGORIES.get(entry, "code_review")
        metadata = _metadata_for_skill_name(
            entry,
            is_bundled=True,
            existing_category=category,
        )

        existing = db.query(SkillMapping).filter_by(skill_name=entry).first()
        if existing:
            # Refresh bundled skills metadata from disk on every startup
            if existing.is_bundled:
                existing.display_name = display_name or existing.display_name
                if description:
                    existing.description = description
                existing.skill_category = category
                existing.is_active = True
                _apply_skill_metadata(existing, metadata, overwrite=True)
                changed = True
            continue

        skill = SkillMapping(
            skill_name=entry,
            display_name=display_name,
            description=description,
            skill_category=category,
            is_bundled=True,
            is_active=True,
            created_by=None,
            purposes=json.dumps(metadata["purposes"]),
            categories=json.dumps(metadata["categories"]),
            agent_target_types=json.dumps(metadata["agent_target_types"]),
            container_iac_domains=(
                json.dumps(metadata["container_iac_domains"])
                if "container_iac_domains" in metadata
                else None
            ),
            tags=json.dumps(metadata["tags"]),
            default_for=json.dumps(metadata["default_for"]),
            priority=metadata["priority"],
        )
        db.add(skill)
        count += 1

    if count or changed:
        db.commit()
    if count:
        logger.info(f"Seeded {count} bundled skills into database")
