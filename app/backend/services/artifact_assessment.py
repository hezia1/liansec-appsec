"""AI-powered artifact risk assessment for internal repository admission.

Two-stage pipeline:
  Stage 1: SCA Denoise — reuse existing denoise_sca_batch() for VPR P0-P3 classification
  Stage 2: Admission Verdict — take denoise results + deployment context → APPROVE/BLOCK/CONDITIONAL
"""

import json
import logging
import subprocess

from backend.core.config import config
from backend.services.sca_denoise import denoise_sca_batch, BATCH_SIZE

logger = logging.getLogger(__name__)


async def assess_report(findings: list[dict], context: dict | None = None) -> dict:
    """Two-stage assessment: SCA denoise → admission verdict.

    Stage 1: Call denoise_sca_batch() to classify each CVE as P0/P1/P2/P3
    Stage 2: Feed denoise results + deployment context into admission verdict prompt

    Returns:
        {
            "verdict": "APPROVE" | "BLOCK" | "CONDITIONAL",
            "summary": "...",
            "risk_level": "high" | "medium" | "low",
            "block_reasons": [...],
            "conditions": [...],
            "findings_assessed": [{..., "ai_priority": "P0", "ai_reason": "..."}, ...],
        }
    """
    context = context or {}

    if not findings:
        return {
            "verdict": "APPROVE",
            "summary": "No vulnerabilities found.",
            "risk_level": "low",
            "findings_assessed": [],
        }

    # ── Stage 1: SCA Denoise (reuse existing VPR-based denoise) ──
    logger.info(f"Stage 1: SCA denoise for {len(findings)} findings")
    denoised_findings = _run_denoise(findings, context)

    # ── Stage 2: Admission Verdict (with deployment context) ──
    logger.info("Stage 2: Admission verdict")
    verdict_result = _run_admission_verdict(denoised_findings, context)

    return verdict_result


def _run_denoise(findings: list[dict], context: dict) -> list[dict]:
    """Stage 1: Run SCA denoise in batches. Returns findings with ai_priority/ai_reason set."""
    # Build project context for denoise prompt
    artifact_meta = context.get("artifact_metadata", {})
    project_context = {
        "project_name": artifact_meta.get("component_name", context.get("filename", "unknown")),
        "language": _detect_language(findings),
    }

    # Prepare vuln summaries for denoise (same format as scan-based denoise)
    vuln_summaries = []
    for i, f in enumerate(findings):
        vuln_summaries.append({
            "index": i,
            "cve_id": f.get("cve_id", ""),
            "severity": f.get("severity", "MEDIUM"),
            "package": f.get("package_name", ""),
            "version": f.get("package_version", ""),
            "fix_version": f.get("fix_version", ""),
            "description": (f.get("description", "") or "")[:200],
        })

    # Batch denoise (reuse existing sca_denoise.py logic)
    all_results = []
    for batch_start in range(0, len(vuln_summaries), BATCH_SIZE):
        batch = vuln_summaries[batch_start:batch_start + BATCH_SIZE]
        try:
            batch_results = denoise_sca_batch(batch, project_context)
            all_results.extend(batch_results)
        except Exception as e:
            logger.warning(f"Denoise batch {batch_start} failed: {e}")
            # Fallback: assign P2 to all in this batch
            for item in batch:
                all_results.append({"index": item["index"], "priority": "P2", "reason": "denoise failed"})

    # Apply results to findings
    priority_map = {}
    reason_map = {}
    for r in all_results:
        if isinstance(r, dict):
            idx = r.get("index", -1)
            priority_map[idx] = r.get("priority", "P2")
            reason_map[idx] = r.get("reason", "")

    for i, f in enumerate(findings):
        f["ai_priority"] = priority_map.get(i, "P2")
        f["ai_reason"] = reason_map.get(i, "")

    p_counts = {}
    for f in findings:
        p = f.get("ai_priority", "P2")
        p_counts[p] = p_counts.get(p, 0) + 1
    logger.info(f"Stage 1 denoise complete: {p_counts}")

    return findings


def _run_admission_verdict(findings: list[dict], context: dict) -> dict:
    """Stage 2: Use denoise results + deployment context to decide admission verdict."""

    # Build summary of denoise results
    p0_findings = [f for f in findings if f.get("ai_priority") == "P0"]
    p1_findings = [f for f in findings if f.get("ai_priority") == "P1"]
    p2_findings = [f for f in findings if f.get("ai_priority") == "P2"]
    p3_findings = [f for f in findings if f.get("ai_priority") == "P3"]

    denoise_summary = []
    # Always include all P0 and P1 with full detail
    for f in p0_findings + p1_findings:
        denoise_summary.append({
            "cve_id": f.get("cve_id", ""),
            "severity": f.get("severity", ""),
            "ai_priority": f.get("ai_priority", ""),
            "ai_reason": f.get("ai_reason", ""),
            "package": f.get("package_name", ""),
            "fix_version": f.get("fix_version", ""),
            "description": (f.get("description", "") or "")[:150],
        })
    # Summarize P2/P3 counts only
    p2_p3_note = f"另有 {len(p2_findings)} 个 P2（需跟踪）和 {len(p3_findings)} 个 P3（噪音）漏洞，已由 SCA 降噪模块确认为低风险。"

    # Build artifact info
    artifact_info = ""
    artifact_meta = context.get("artifact_metadata", {})
    if artifact_meta:
        artifact_info = (
            f"制品信息:\n"
            f"- 组件: {artifact_meta.get('component_name', 'unknown')}\n"
            f"- 类型: {artifact_meta.get('package_type', 'unknown')}\n"
            f"- SHA256: {artifact_meta.get('sha256', '')}\n"
        )

    # Build deployment context
    deployment_info = ""
    deploy_ctx = context.get("deployment_context")
    if deploy_ctx:
        deployment_info = "部署环境:\n"
        if deploy_ctx.get("network"):
            deployment_info += f"- 网络: {deploy_ctx['network']}\n"
        if deploy_ctx.get("access"):
            deployment_info += f"- 访问方式: {deploy_ctx['access']}\n"
        if deploy_ctx.get("exposed_ports"):
            deployment_info += f"- 暴露端口: {deploy_ctx['exposed_ports']}\n"
        if deploy_ctx.get("environment"):
            deployment_info += f"- 环境: {deploy_ctx['environment']}\n"
        if deploy_ctx.get("notes"):
            deployment_info += f"- 备注: {deploy_ctx['notes']}\n"

    prompt = f"""你是安全评审专家，负责制品入库准入评估。

SCA 降噪模块已对 {len(findings)} 个漏洞完成了 VPR 优先级分类：
- P0（必须修复才能入库）: {len(p0_findings)} 个
- P1（入库后7天内修复）: {len(p1_findings)} 个
- P2（跟踪）: {len(p2_findings)} 个
- P3（噪音）: {len(p3_findings)} 个

{artifact_info}
{deployment_info}

=== P0 + P1 漏洞详情（由 SCA 降噪模块预分类） ===

{json.dumps(denoise_summary, indent=2, ensure_ascii=False) if denoise_summary else "无 P0/P1 漏洞。"}

{p2_p3_note}

=== 你的任务 ===

结合**部署场景**，对 SCA 降噪模块的分类结果进行二次审核，给出最终入库准入决策：

1. 审核每个 P0/P1 漏洞，考虑部署场景后判断是否需要调整优先级：
   - 内网+VPN 环境下，远程漏洞是否真的可达？
   - 仅暴露 web 端口时，非 HTTP 协议漏洞的攻击面是否存在？
   - OS 级漏洞在容器内、内网中，实际提权/横向移动可行性如何？
   - DoS 漏洞在内网中影响范围是否受限？

2. 给出最终 verdict：
   - **BLOCK**: 仍存在 P0 级漏洞（考虑部署场景后仍可利用）→ 不准入库
   - **CONDITIONAL**: 存在 P1 级漏洞（考虑部署场景后仍有风险）→ 条件准入，7天内修复
   - **APPROVE**: 所有 P0/P1 在当前部署场景下降级为 P2/P3 → 准入

=== 输出 JSON ===

{{
    "verdict": "APPROVE|BLOCK|CONDITIONAL",
    "summary": "2-3句风险评估总结",
    "risk_level": "high|medium|low",
    "block_reasons": ["仅BLOCK时填写"],
    "conditions": ["仅CONDITIONAL时填写，如：7天内升级node-tar至7.5.8+"],
    "adjusted_priorities": [
        {{"cve_id": "CVE-...", "original_priority": "P0", "final_priority": "P2", "reason": "内网不可达..."}}
    ]
}}

仅输出 JSON，不要 markdown。"""

    try:
        from backend.core.config import get_claude_env, get_claude_model_args

        cmd = ["claude", "--print", *get_claude_model_args(), "-p", prompt]
        env = get_claude_env()

        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=120, env=env,
        )

        response_text = result.stdout.strip()
        assessment = _extract_json(response_text)
        if not assessment:
            # Fallback: rule-based verdict
            return _rule_based_verdict(findings, p0_findings, p1_findings, context)

        # Apply any adjusted priorities back to findings
        adjusted = assessment.get("adjusted_priorities", [])
        adj_map = {a["cve_id"]: a for a in adjusted if isinstance(a, dict)}
        for f in findings:
            cve = f.get("cve_id", "")
            if cve in adj_map:
                f["ai_priority"] = adj_map[cve].get("final_priority", f["ai_priority"])
                f["ai_reason"] = adj_map[cve].get("reason", f.get("ai_reason", ""))

        return {
            "verdict": assessment.get("verdict", "CONDITIONAL"),
            "summary": assessment.get("summary", ""),
            "risk_level": assessment.get("risk_level", "medium"),
            "block_reasons": assessment.get("block_reasons", []),
            "conditions": assessment.get("conditions", []),
            "findings_assessed": findings,
        }

    except subprocess.TimeoutExpired:
        logger.error("Admission verdict timed out")
        return _rule_based_verdict(findings, p0_findings, p1_findings, context)
    except Exception as e:
        logger.error(f"Admission verdict failed: {e}")
        return _rule_based_verdict(findings, p0_findings, p1_findings, context)


def _rule_based_verdict(findings, p0_findings, p1_findings, context) -> dict:
    """Fallback: rule-based verdict when AI fails."""
    if p0_findings:
        verdict = "BLOCK"
        risk_level = "high"
        summary = f"存在 {len(p0_findings)} 个 P0 级漏洞，建议修复后重新评估。"
    elif p1_findings:
        verdict = "CONDITIONAL"
        risk_level = "medium"
        summary = f"存在 {len(p1_findings)} 个 P1 级漏洞，建议条件准入，7天内修复。"
    else:
        verdict = "APPROVE"
        risk_level = "low"
        summary = "仅存在 P2/P3 级漏洞，可安全入库。"

    return {
        "verdict": verdict,
        "summary": summary,
        "risk_level": risk_level,
        "block_reasons": [f"P0: {f.get('cve_id')}" for f in p0_findings] if p0_findings else [],
        "conditions": [f"7天内修复: {f.get('cve_id')}" for f in p1_findings] if p1_findings else [],
        "findings_assessed": findings,
    }


def _detect_language(findings: list[dict]) -> str:
    """Detect primary language from package names."""
    packages = " ".join(f.get("package_name", "") for f in findings).lower()
    if "npm" in packages or "node" in packages:
        return "javascript/node.js"
    if "pip" in packages or "python" in packages:
        return "python"
    if "maven" in packages or "java" in packages:
        return "java"
    if "debian" in packages or "bookworm" in packages:
        return "docker/debian"
    return "unknown"


def _extract_json(text: str) -> dict | None:
    """Extract JSON from Claude response text."""
    text = text.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        lines = [l for l in lines if not l.strip().startswith("```")]
        text = "\n".join(lines)

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                pass
    return None
