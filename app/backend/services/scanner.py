"""AI Security Scanner using Claude CLI (claude --print)."""

import asyncio
import json
import logging
import os
import subprocess
import time
from pathlib import Path

from backend.services.result_integrity import merge_scan_ratings
from backend.services.sast_finding_contract import (
    CANONICAL_OUTPUT_CONTRACT,
    missing_finding_contract_fields,
)

logger = logging.getLogger(__name__)

FINDING_SCHEMA_INCOMPLETE = "finding_schema_incomplete"

_FALLBACK_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".go",
    ".rs",
    ".kt",
    ".kts",
    ".swift",
    ".php",
    ".rb",
    ".cs",
    ".scala",
    ".sql",
    ".xml",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".properties",
    ".gradle",
    ".sh",
    ".bash",
    ".zsh",
    ".dockerfile",
}

async def run_ai_scan(
    workspace_dir: str,
    target_files: list[str] | None = None,
    skill_name: str | None = None,
    scan_mode: str = "full",
    base_branch: str | None = None,
    base_commit_sha: str | None = None,
    commit_sha: str | None = None,
    project_id: int | None = None,
    blast_radius_files: list[str] | None = None,
    rule_findings: list[dict] | None = None,
    rule_success: bool = True,
    task_id: int | None = None,
    audit_progress=None,
    audit_cancelled=None,
    audit_findings=None,
    audit_timeout_seconds=None,
    source_checks=None,
    fallback_rule_findings=None,
    architecture_profile=None,
    dependency_versions=None,
    entries_report=None,
) -> dict:
    """Audit source through the CLI with bounded follow-up and lifecycle protection.

    The autonomous driver owns execution and streams results to the task.
    """
    from backend.core.ai_runtime import ai_state
    from backend.core.config import get_setting
    from backend.services.result_parser import collect_sast_findings
    if not ai_state()["cli_ready"]:
        return {"error": "AI_NOT_CONFIGURED", "findings": [], "partial": True,
                "incomplete": True, "partial_reason": "AI_NOT_CONFIGURED"}
    timeout = float(get_setting("scan_timeout_seconds", "0")) or None
    if audit_timeout_seconds is not None:
        queue_budget = float(audit_timeout_seconds)
        timeout = queue_budget if timeout is None else min(timeout, queue_budget)
    retained = {}
    saved_identities = set()
    from backend.services.scan_artifacts import archive_scan_outputs
    archive_scan_outputs(workspace_dir)
    _reset_findings_file(workspace_dir)  # Never recover artifacts from an earlier task.

    def retain(findings):
        batch = []
        for finding in findings:
            if missing_finding_contract_fields(finding):
                continue
            key = _dedup_key(finding)
            if key not in retained:
                batch.append(finding)
        if batch and audit_findings:
            audit_findings(batch)
        for finding in batch:
            key = _dedup_key(finding)
            retained[key] = finding
            saved_identities.add(key[:2] + key[3:])

    def recover():
        findings, _ = collect_sast_findings(workspace_dir, "")
        retain(findings)

    from backend.services.autonomous_audit import (
        build_semgrep_fallback_findings,
        run_autonomous_audit,
    )
    stage_state = {"phase": None, "completed": 0, "total": 0}

    def on_stage_progress(info):
        if isinstance(info, dict):
            stage_state.update(info)
            if audit_progress:
                elapsed = time.monotonic() - started
                audit_progress({
                    "execution_flow": "autonomous_cli",
                    "phase": stage_state.get("phase") or ("results_saved" if retained else "cli_running"),
                    "stage_completed": stage_state.get("completed", 0),
                    "stage_total": stage_state.get("total", 0),
                    "elapsed_seconds": int(elapsed),
                    "findings_saved": len(saved_identities),
                })

    started = time.monotonic()
    deadline = started + timeout - min(2.0, timeout / 10) if timeout is not None else None
    job = asyncio.create_task(run_autonomous_audit(
        workspace_dir, target_files, skill_name, scan_mode, base_branch,
        base_commit_sha, commit_sha, project_id, blast_radius_files,
        rule_findings=rule_findings, rule_success=rule_success, on_findings=retain,
        on_progress=on_stage_progress, deadline=deadline, source_checks=source_checks,
        fallback_rule_findings=fallback_rule_findings,
        architecture_profile=architecture_profile,
        dependency_versions=dependency_versions,
        entries_report=entries_report))
    reason = None
    last_activity = -10.0
    try:
        while not job.done():
            elapsed = time.monotonic() - started
            if audit_progress and elapsed - last_activity >= 10:
                audit_progress({
                    "execution_flow": "autonomous_cli",
                    "phase": stage_state.get("phase") or ("results_saved" if retained else "cli_running"),
                    "stage_completed": stage_state.get("completed", 0),
                    "stage_total": stage_state.get("total", 0),
                    "elapsed_seconds": int(elapsed),
                    "findings_saved": len(saved_identities),
                })
                last_activity = elapsed
            if audit_cancelled and audit_cancelled():
                reason = "cancelled"
                break
            remaining = timeout - (time.monotonic() - started) if timeout is not None else None
            if remaining is not None and remaining <= 0:
                reason = "scan_deadline"
                break
            await asyncio.wait({job}, timeout=1.0 if remaining is None else min(1.0, remaining))
            recover()
        if reason:
            job.cancel()
            await asyncio.gather(job, return_exceptions=True)
            recover()
            fallback_used = False
            fallback_reviews = []
            if reason != "cancelled" and fallback_rule_findings:
                fb_findings, fb_reviews = build_semgrep_fallback_findings(
                    workspace_dir, list(retained.values()), fallback_rule_findings, reason=reason,
                    target_files=target_files if scan_mode in ("file", "pr", "diff") else None,
                )
                if fb_findings:
                    fallback_used = True
                    retain(fb_findings)
                    fallback_reviews = fb_reviews
            warning = (
                "扫描达到时限，已保留当前发现并启用 Semgrep 静态规则兜底。"
                if fallback_used else "扫描未完整结束，已保留当前发现。"
            )
            result = {"findings": list(retained.values()), "partial": True,
                      "incomplete": True, "partial_reason": reason,
                      "fallback_used": fallback_used,
                      "warning": warning,
                      "cancelled": reason == "cancelled"}
            if fallback_reviews:
                result["scan_meta"] = {
                    "audit_completion": {
                        "reason": reason,
                        "finding_reviews": fallback_reviews,
                        "semgrep_fallback_count": len(fallback_reviews),
                    }
                }
        else:
            result = job.result()
            final_findings = result.get("findings") or []
            if final_findings:
                # Normal completion already ran merge_overlapping_findings() + independent_review();
                # keep the authoritative merged list instead of resurrecting pre-merged streamed duplicates.
                result["findings"] = list(final_findings)
            elif retained:
                result["findings"] = list(retained.values())
        result["findings"] = merge_scan_ratings(result["findings"])
        result["summary"] = _summarize_findings(result["findings"])
        result.setdefault("scan_meta", {})["execution_flow"] = "autonomous_cli"
        return _finalize_finding_contract(result)
    finally:
        if not job.done():
            job.cancel()
        await asyncio.gather(job, return_exceptions=True)
        recover()


async def _run_one_round(
    prompt: str,
    workspace_dir: str,
    max_turns: str,
    timeout: float | None,
    *, session_id: str | None = None, resume: bool = False, evidence_only: bool = False,
) -> dict:
    """Run one Claude CLI scan round and return captured process data."""
    cmd = [
        "claude", "--print",
        "--output-format", "text",
        "--max-turns", max_turns,
        "--allowedTools", "Skill,Read,Grep,Glob,Bash",
        "--dangerously-skip-permissions",
    ]

    if evidence_only:
        from backend.services.sast_evidence import REVIEW_SCHEMA
        cmd = ["claude", "--print", "--output-format", "json", "--max-turns", max_turns,
               "--json-schema", json.dumps(REVIEW_SCHEMA, ensure_ascii=False),
               "--tools", "", "--strict-mcp-config", "--disable-slash-commands"]

    if session_id:
        cmd.extend(["--resume" if resume else "--session-id", session_id])
        cmd.extend(["--tools", "Skill,Read,Grep,Glob,Bash"])
    if not evidence_only and workspace_dir and os.path.isdir(workspace_dir):
        cmd.extend(["--add-dir", workspace_dir])

    from backend.core.config import (
        get_claude_env,
        get_claude_model_args,
        get_claude_runtime_summary,
    )
    cmd.extend(get_claude_model_args())

    env = get_claude_env()
    payload = prompt.encode('utf-8')
    logger.info("Claude CLI runtime: %s", get_claude_runtime_summary())

    # Native async process ownership makes deadline/cancellation stop the CLI.
    process = await asyncio.create_subprocess_exec(
        *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        env=env, cwd=workspace_dir, start_new_session=(os.name != "nt"))
    communication = asyncio.create_task(process.communicate(payload))
    try:
        raw_stdout, raw_stderr = await asyncio.wait_for(asyncio.shield(communication), timeout)
    except BaseException as exc:
        if process.returncode is None:
            try:
                if os.name != "nt":
                    import signal
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
            except ProcessLookupError:
                pass
        await asyncio.gather(communication, return_exceptions=True)
        if isinstance(exc, asyncio.TimeoutError):
            raise subprocess.TimeoutExpired(cmd, timeout) from exc
        raise
    stdout = raw_stdout.decode("utf-8", errors="replace").strip()
    stderr = raw_stderr.decode("utf-8", errors="replace").strip()

    return {
        "stdout": stdout,
        "stderr": stderr,
        "returncode": process.returncode,
        "hit_max_turns": (
            "max turns" in stdout.lower()
            or "max turns" in stderr.lower()
        ),
    }


def _reset_findings_file(workspace_dir: str) -> None:
    """Clear durable SAST output files before a scan round."""
    workspace_root = Path(workspace_dir).resolve()
    output_dir = workspace_root / "output"

    if output_dir.is_symlink():
        raise ValueError("Refusing to reset findings through symlinked output")
    if output_dir.exists() and not output_dir.is_dir():
        raise ValueError(
            "Refusing to reset findings: output is not a directory"
        )

    output_parent = output_dir.parent.resolve()
    _ensure_path_within(output_parent, workspace_root, "output parent")
    output_dir.mkdir(exist_ok=True)
    resolved_output = output_dir.resolve()
    _ensure_path_within(resolved_output, workspace_root, "output directory")

    jsonl_path = output_dir / "findings.jsonl"
    json_path = output_dir / "findings.json"
    for target in (jsonl_path, json_path):
        if target.is_symlink():
            raise ValueError(
                f"Refusing to reset symlinked findings file: {target.name}"
            )
        resolved_target = target.resolve(strict=False)
        _ensure_path_within(resolved_target, workspace_root, target.name)
        _ensure_path_within(resolved_target, resolved_output, target.name)

    with _open_no_follow_truncate(jsonl_path, "w", encoding="utf-8"):
        pass
    with _open_no_follow_truncate(json_path, "w", encoding="utf-8") as fh:
        fh.write("[]")


def _write_platform_findings_files(
    workspace_dir: str,
    findings: list[dict],
) -> None:
    """Persist platform-parsed fallback findings to durable SAST output files."""
    workspace_root = Path(workspace_dir).resolve()
    output_dir = workspace_root / "output"

    if output_dir.is_symlink():
        raise ValueError("Refusing to write findings through symlinked output")
    if output_dir.exists() and not output_dir.is_dir():
        raise ValueError(
            "Refusing to write findings: output is not a directory"
        )

    output_parent = output_dir.parent.resolve()
    _ensure_path_within(output_parent, workspace_root, "output parent")
    output_dir.mkdir(exist_ok=True)
    resolved_output = output_dir.resolve()
    _ensure_path_within(resolved_output, workspace_root, "output directory")

    jsonl_path = output_dir / "findings.jsonl"
    json_path = output_dir / "findings.json"
    for target in (jsonl_path, json_path):
        if target.is_symlink():
            raise ValueError(
                f"Refusing to write symlinked findings file: {target.name}"
            )
        resolved_target = target.resolve(strict=False)
        _ensure_path_within(resolved_target, workspace_root, target.name)
        _ensure_path_within(resolved_target, resolved_output, target.name)

    with _open_no_follow_truncate(jsonl_path, "w", encoding="utf-8") as fh:
        for finding in findings:
            if isinstance(finding, dict):
                fh.write(json.dumps(finding, ensure_ascii=False) + "\n")
    with _open_no_follow_truncate(json_path, "w", encoding="utf-8") as fh:
        json.dump(
            [finding for finding in findings if isinstance(finding, dict)],
            fh,
            ensure_ascii=False,
            indent=2,
        )


def _ensure_path_within(path: Path, root: Path, label: str) -> None:
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise ValueError(
            f"Refusing to reset findings outside {label}"
        ) from exc


def _open_no_follow_truncate(path: Path, mode: str, encoding: str):
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    return os.fdopen(fd, mode, encoding=encoding)


def _finalize_finding_contract(result: dict) -> dict:
    """Mark raw SAST results partial when findings violate the contract."""
    violations = []
    for index, finding in enumerate(result.get("findings") or []):
        missing_fields = missing_finding_contract_fields(finding)
        if not missing_fields:
            continue
        title = finding.get("title") if isinstance(finding, dict) else None
        violations.append({
            "finding_index": index,
            "title": str(title or "Untitled finding")[:200],
            "missing_fields": list(missing_fields),
        })

    if not violations:
        return result

    bounded_violations = violations[:20]
    result["finding_schema_violations"] = bounded_violations
    result["finding_schema_incomplete_count"] = len(violations)
    result["partial"] = True
    result["incomplete"] = True
    if not (
        result.get("partial_reason")
        or result.get("error")
        or result.get("fallback_used")
    ):
        result["partial_reason"] = FINDING_SCHEMA_INCOMPLETE

    schema_warning = (
        f"{len(violations)} 条 AI 发现的报告字段缺失或格式不完整："
        + "、".join(sorted({field for v in violations for field in v["missing_fields"]}))
    )
    result["schema_warning"] = schema_warning
    if not result.get("warning"):
        result["warning"] = schema_warning

    round_diagnostics = result.get("round_diagnostics") or []
    if round_diagnostics:
        round_diagnostics[-1]["finding_schema_incomplete_count"] = len(
            violations
        )
        round_diagnostics[-1]["finding_schema_violations"] = (
            bounded_violations
        )
    return result


def _dedup_key(finding: dict) -> tuple:
    """Build a stable, hashable key for cross-round finding deduplication."""
    from backend.services.result_parser import normalize_finding
    finding = normalize_finding(finding)
    return (
        finding.get("source", "ai"),
        finding.get("title"),
        finding.get("severity"),
        finding.get("file_path") or finding.get("file") or str(finding.get("location") or "").rsplit(":", 1)[0],
        _first_present(
            finding,
            (
                "line_number",
                "line",
                "line_start",
                "start_line",
                "startLine",
                "location",
            ),
        ),
        _normalized_cwes(finding),
    )


def _first_present(finding: dict, keys: tuple[str, ...]):
    for key in keys:
        value = finding.get(key)
        if value is not None and value != "":
            return value
    return None


def _normalized_cwes(finding: dict) -> tuple[str, ...]:
    values = []
    for key in ("cwe_id", "cwe_ids", "cwe"):
        value = finding.get(key)
        if value is None or value == "":
            continue
        if isinstance(value, (list, tuple, set)):
            values.extend(
                str(item).strip()
                for item in value
                if item is not None and str(item).strip()
            )
        else:
            values.append(str(value).strip())
    return tuple(sorted(value for value in values if value))


def _summarize_findings(findings: list[dict]) -> dict:
    summary = {
        "total": len(findings),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    for finding in findings:
        key = str(finding.get("severity") or "unknown").lower()
        if key in summary:
            summary[key] += 1
    return summary


def _resolve_fallback_path(workspace_root: Path, rel_path: str) -> Path | None:
    try:
        path = (workspace_root / rel_path).resolve()
        path.relative_to(workspace_root)
    except (OSError, ValueError):
        return None
    if path.is_file() and _is_fallback_source_file(path):
        return path
    return None


def _is_fallback_source_file(path: Path) -> bool:
    name = path.name
    if name == ".env":
        return False
    if name.startswith(".") and name != ".env.example":
        return False
    if name == ".env.example":
        return True
    if name in {"Dockerfile", "Makefile", "Jenkinsfile"}:
        return True
    suffix = path.suffix.lower()
    return suffix in _FALLBACK_EXTENSIONS


def _build_prompt(
    project_name: str,
    workspace_dir: str,
    target_files: list[str] | None,
    scan_mode: str,
    base_branch: str | None,
    base_commit_sha: str | None = None,
    commit_sha: str | None = None,
    skill_name: str | None = None,
    project_id: int | None = None,
    blast_radius_files: list[str] | None = None,
    architecture_profile: dict | None = None,
    dependency_versions: dict | None = None,
) -> tuple[str, dict]:
    """Build the security audit prompt.

    When a skill is specified, the prompt provides scan context (workspace, diff command)
    and delegates to the skill for audit logic. When no skill is available, falls back
    to a generic OWASP checklist.
    """
    # --- Part 1: Scan context (workspace + what to scan) ---
    if scan_mode == "file" and target_files:
        files_str = ", ".join(target_files)
        context = (
            f"审计 {project_name} 项目中以下文件的代码安全: {files_str}\n"
            f"工作目录: {workspace_dir}\n\n"
        )
    elif scan_mode == "pr" and base_branch:
        context = (
            f"审计 {project_name} 项目相对于 {base_branch} 分支的代码变更安全。\n"
            f"工作目录: {workspace_dir}\n\n"
            f"请先用 `git diff {base_branch}...HEAD` 查看变更，然后仅审计变更部分的代码。\n"
            f"注意：只关注变更引入的新安全问题，不要报告已有代码中的问题。\n\n"
        )
    elif scan_mode == "diff" and base_commit_sha:
        head_ref = commit_sha or "HEAD"
        context = (
            f"审计 {project_name} 项目从 commit {base_commit_sha[:8]} 到 "
            f"{head_ref[:8] if commit_sha else 'HEAD'} 的代码变更安全。\n"
            f"工作目录: {workspace_dir}\n\n"
            f"请先用 `git diff {base_commit_sha} {head_ref}` 查看变更，然后仅审计变更部分的代码。\n"
            f"注意：只关注变更引入的新安全问题，不要报告已有代码中的问题。\n\n"
        )
    elif scan_mode == "diff" and base_branch:
        context = (
            f"审计 {project_name} 项目相对于 {base_branch} 分支的代码变更安全。\n"
            f"工作目录: {workspace_dir}\n\n"
            f"请先用 `git diff {base_branch}...HEAD` 查看变更，然后仅审计变更部分的代码。\n"
            f"注意：只关注变更引入的新安全问题，不要报告已有代码中的问题。\n\n"
        )
    elif scan_mode == "diff":
        context = (
            f"审计 {project_name} 项目最近一次 commit 引入的代码变更安全。\n"
            f"工作目录: {workspace_dir}\n\n"
            f"请先用 `git diff HEAD~1 HEAD` 查看变更，然后仅审计变更部分的代码。\n"
            f"注意：只关注最近一次 commit 引入的新安全问题，不要报告已有代码中的问题。\n\n"
        )
    else:
        context = (
            f"审计 {project_name} 项目的代码安全。\n"
            f"工作目录: {workspace_dir}\n\n"
        )

    final_json_fallback_instruction = (
        "重要：./output/findings.jsonl 是权威、持久的漏洞记录；"
        "最终消息中的 findings JSON 仅作为兜底回传。"
        "不要在最终 JSON 之后再输出汇总表格或其他内容。"
    )

    # Graph-guided scope expansion: append blast-radius files to context
    if scan_mode in ("pr", "diff") and blast_radius_files:
        files_list = "\n".join(f"  - {f}" for f in blast_radius_files[:30])
        context += (
            f"**重要：代码图谱分析显示以下文件受变更影响（blast radius），也需要审计：**\n"
            f"{files_list}\n\n"
            f"除了 git diff 中直接变更的代码，你还需要阅读并审计上述影响面文件中可能因变更而引入的安全问题。\n\n"
        )

    # --- Part 2: Audit instructions ---
    prompt = context + (
        "请对该项目执行深度安全审计。要求：\n\n"
        "**审计方法**：\n"
        "1. 首先用 Glob 和 Read 工具浏览项目结构，了解技术栈和架构\n"
        "2. 重点审计所有入口点（API endpoints、路由、事件处理器）\n"
        "3. 追踪用户输入的完整数据流（从入口到数据库/命令/模板/文件操作）\n"
        "4. 检查认证/授权机制是否完整且正确实施\n"
        "5. 检查敏感数据处理（密钥、token、密码、PII）\n\n"
        "**重点检查项**：\n"
        "- 注入漏洞：SQL注入、命令注入、模板注入、LDAP注入、XSS\n"
        "- 认证授权：越权访问、JWT/Session安全、RBAC绕过、IDOR\n"
        "- 敏感信息：硬编码密钥、日志泄露、错误信息泄露、配置泄露\n"
        "- 输入验证：路径遍历、SSRF、文件上传、反序列化\n"
        "- 业务逻辑：竞态条件、重放攻击、审批绕过、权限提升\n"
        "- 密码学：弱加密、不安全随机数、证书验证绕过\n"
        "- 依赖安全：已知CVE、不安全的依赖配置\n\n"
        "**严重性定义**：\n"
        "- CRITICAL: 可直接远程利用（RCE、SQL注入、未认证接口）\n"
        "- HIGH: 需要低权限即可利用（越权、SSRF、敏感信息泄露）\n"
        "- MEDIUM: 需要特定条件（XSS、CSRF、不安全配置）\n"
        "- LOW: 安全最佳实践偏差（弱密码策略、缺少安全头）\n\n"
        f"{CANONICAL_OUTPUT_CONTRACT}\n"
        "注意：只报告经过代码验证的真实漏洞，不要猜测或报告理论上的问题。\n"
        "不要在 title 中标注漏洞的修复状态（如\"已修复\"），修复状态由系统自动判断。\n\n"
        f"{final_json_fallback_instruction}"
    )

    from backend.services.skill_content import scan_skill_text, compute_content_hash
    selected = skill_name if isinstance(skill_name, list) else (
        [{"name": skill_name, "reason": "任务指定"}] if skill_name else []
    )
    loaded = []
    for item in selected:
        instructions = scan_skill_text(item["name"])
        if instructions:
            prompt += (f"\n\n项目静态审计参考（{item['name']}）\n{instructions}\n"
                       "仅用于当前范围内的源码检查。遵循本次任务的证据要求及输出格式。")
            loaded.append({**item, "hash": compute_content_hash(instructions)})
    scan_meta = {"graph_context_used": False, "loaded_skills": loaded}
    skill_name = loaded[0]["name"] if loaded else None
    if loaded:
        scan_meta["loaded_skill"] = loaded[0]

    # P3: Inject three-layer prior knowledge context
    if project_id and workspace_dir:
        try:
            from backend.services.graph_builder import GraphBuilder
            gb = GraphBuilder(project_id)
            if gb.graph_db.exists():
                changed = target_files if scan_mode in ("pr", "diff") else None
                audit_ctx = gb.get_audit_context(scan_mode, changed)
                summary = audit_ctx.get("summary_text", "")
                if summary:
                    prompt += (
                        f"\n\n## Prior Knowledge Context (code graph + business + history)\n"
                        f"{summary}"
                    )
                    scan_meta["graph_context_used"] = True
                    scan_meta["graph_layers"] = {
                        k: bool(v) for k, v in audit_ctx.items()
                        if k != "summary_text"
                    }
        except Exception as e:
            logger.warning(f"Failed to inject graph context: {e}")

    # P3: Inject PV history from skill
    if project_id:
        try:
            from backend.services.skill_content import skill_dir_for_name
            from backend.services.skill_false_positive_memory import (
                load_false_positive_memory_context,
            )

            skill_dir = skill_dir_for_name(skill_name or "")
            if skill_dir:
                prior_file = os.path.join(
                    skill_dir,
                    "known-issues",
                    "prior-findings.md",
                )
                if os.path.isfile(prior_file):
                    with open(prior_file, encoding="utf-8") as f:
                        pv_md = f.read()
                    prompt += f"\n\n## Historical Vulnerabilities\n{pv_md}"
                fp_memory_context = load_false_positive_memory_context(skill_dir)
                if fp_memory_context:
                    prompt += f"\n\n{fp_memory_context}"
                    scan_meta["false_positive_memory_used"] = True
        except Exception as e:
            logger.warning(f"Failed to inject PV history: {e}")

    # P3: Anti-laziness coverage requirement
    if project_id and workspace_dir:
        try:
            from backend.services.graph_builder import GraphBuilder
            from backend.services.skill_evolver import ScanCoverageTracker
            gb = GraphBuilder(project_id)
            if gb.graph_db.exists():
                tracker = ScanCoverageTracker(gb)
                coverage = tracker.compute_expected_scope(scan_mode, target_files)
                if coverage.get("regions"):
                    if scan_mode == "full":
                        root = Path(workspace_dir).resolve()
                        graph_checks = []
                        for region in coverage["regions"]:
                            for file in sorted(coverage.get("community_files", {}).get(region, ())):
                                member = _resolve_fallback_path(root, file)
                                if member is not None:
                                    graph_checks.append({"id": f"region-{len(graph_checks)+1}",
                                        "kind": "region", "basis": str(region)[:256],
                                        "file": member.relative_to(root).as_posix(), "line": None})
                                    break
                        scan_meta["graph_checks"] = graph_checks
                    regions_list = "\n".join(f"  - {r}" for r in coverage["regions"])
                    prompt += (
                        f"\n\n## Coverage Requirements (mandatory)\n"
                        "You MUST audit ALL regions listed below. For each "
                        "region, you must report:\n"
                        f"1. Audited, found N issues — [list issues]\n"
                        f"2. Audited, no issues found — [cite specific code evidence why safe]\n\n"
                        f"Do NOT use blanket dismissals like \"no risk here\". "
                        f"If you believe it's safe, provide code-level evidence.\n\n"
                        f"Regions:\n{regions_list}"
                    )
        except Exception as e:
            logger.warning(f"Failed to inject coverage requirements: {e}")

    from backend.services.sast_arch_profile import format_architecture_profile_for_prompt
    from backend.services.sast_sca_fusion import format_dependency_versions_for_sast

    arch_text = format_architecture_profile_for_prompt(architecture_profile)
    if arch_text:
        prompt += "\n\n" + arch_text
        scan_meta["architecture_profile_used"] = True

    dep_text = format_dependency_versions_for_sast(dependency_versions)
    if dep_text:
        prompt += "\n\n" + dep_text
        scan_meta["dependency_versions_used"] = True

    from backend.services.scan_context import INCREMENTAL_OUTPUT_RULES

    prompt += "\n\n" + INCREMENTAL_OUTPUT_RULES
    return prompt, scan_meta


# ---------------------------------------------------------------------------
# Smart workspace preparation for large projects
# ---------------------------------------------------------------------------

# Ignore patterns for .claudeignore (reduces Claude CLI indexing & turn waste)
_CLAUDEIGNORE_CONTENT = """\
# Auto-generated by security scan service — reduce noise for large projects
# OS junk
__MACOSX/
.DS_Store

# Build artifacts & dependencies
build/
target/
dist/
out/
bin/
.gradle/
node_modules/
.mvn/
vendor/

# IDE & tooling
.idea/
.vscode/
.settings/
.eclipse/

# VCS
.git/
.svn/

# Cache
__pycache__/
.cache/
.tox/
.pytest_cache/
.mypy_cache/

# Test directories (low security value for audit)
**/src/test/
**/src/androidTest/
**/test/
**/tests/
**/testdata/
**/test-data/

# Documentation & assets
docs/
doc/
*.md
*.txt
*.png
*.jpg
*.gif
*.svg
*.ico
*.woff
*.woff2
*.ttf
*.eot

# Generated code
generated/
auto-generated/
"""

# Junk directories to physically remove (waste disk + confuse tools)
_JUNK_DIRS = {"__MACOSX", ".DS_Store"}


def _prepare_workspace_for_scan(workspace_dir: str) -> int:
    """Prepare workspace for scanning: clean junk, write .claudeignore.

    Returns total file count after cleanup.
    """
    import shutil

    # 1. Remove known junk directories (physically — they're never useful)
    for root, dirs, _ in os.walk(workspace_dir, topdown=True):
        for junk in list(dirs):
            if junk in _JUNK_DIRS:
                junk_path = os.path.join(root, junk)
                shutil.rmtree(junk_path, ignore_errors=True)
                dirs.remove(junk)
                logger.info(f"Removed junk directory: {junk_path}")

    # 2. Count remaining files
    file_count = sum(len(files) for _, _, files in os.walk(workspace_dir))

    # 3. Write .claudeignore for large projects (>500 files)
    if file_count > 500:
        ignore_path = os.path.join(workspace_dir, ".claudeignore")
        try:
            with open(ignore_path, "w") as f:
                f.write(_CLAUDEIGNORE_CONTENT)
            logger.info(f"Wrote .claudeignore for large project ({file_count} files)")
        except Exception as e:
            logger.warning(f"Failed to write .claudeignore: {e}")

    return file_count
