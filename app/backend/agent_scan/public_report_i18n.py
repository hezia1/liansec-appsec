"""Chinese presentation helpers for public Agent Scan reports.

This module is intentionally scoped to public shared reports. Internal Agent
Scan APIs keep the original scanner output for auditability.
"""

from __future__ import annotations

from typing import Any


STATUS_LABELS = {
    "pending": "等待中",
    "running": "运行中",
    "completed": "已完成",
    "failed": "失败",
    "cancelled": "已取消",
    "open": "未处理",
    "closed": "已关闭",
    "fixed": "已修复",
    "accepted": "已接受",
}

SCAN_MODE_LABELS = {
    "rules_only": "仅规则",
    "ai_only": "仅 AI",
    "rules_and_ai": "规则 + AI",
}

TARGET_TYPE_LABELS = {
    "skill": "Skill",
    "mcp": "MCP",
    "plugin": "Plugin",
    "ai_agent": "AI Agent Static",
}

SOURCE_LABELS = {
    "ai": "AI 分析",
    "rule": "规则检测",
    "skill_detector": "Skill 检测器",
    "mcp_detector": "MCP 检测器",
    "plugin_detector": "Plugin 检测器",
    "sandbox": "沙箱验证",
    "ai_mcp_pentest": "AI MCP 动态验证",
    "ai_agent_detector": "AI Agent Static Detector",
}

SEVERITY_LABELS = {
    "CRITICAL": "严重",
    "HIGH": "高危",
    "MEDIUM": "中危",
    "LOW": "低危",
    "INFO": "信息",
}

CATEGORY_LABELS = {
    "prompt_injection": "提示词注入",
    "Credential Harvesting": "凭据窃取",
    "AI Semantic Analysis": "AI 语义分析",
    "Shell Execution": "Shell 执行",
    "Sensitive Command": "敏感命令",
    "Hardcoded Credentials": "硬编码凭据",
    "Private Key Detection": "私钥检测",
    "Environment Secret Access": "环境变量密钥访问",
    "Data Exfiltration": "数据外传",
    "Network Command": "网络命令",
    "Supply Chain": "供应链风险",
    "Code Obfuscation": "代码混淆",
    "Persistence": "持久化",
    "Runtime Evidence": "运行时证据",
}

SUMMARY_LABELS = {
    "total": "发现项总数",
    "retest_total": "复测证据总数",
    "fixed": "已修复",
    "fp_filtered": "已过滤误报",
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "信息",
    "sandbox_events": "沙箱事件",
    "sandbox_risk_score": "沙箱风险分",
    "sandbox_new_findings": "沙箱新增发现",
}


def label(mapping: dict[str, str], value: Any, default: str = "") -> str:
    if value is None:
        return default
    text = str(value)
    return mapping.get(text, default or text)


def public_finding_labels(finding: dict[str, Any]) -> dict[str, str]:
    return {
        "source_label": label(SOURCE_LABELS, finding.get("source")),
        "category_label": label(CATEGORY_LABELS, finding.get("category")),
        "severity_label": label(SEVERITY_LABELS, finding.get("severity")),
        "status_label": label(STATUS_LABELS, finding.get("status")),
    }


def public_summary_labels(summary: dict[str, Any] | None) -> dict[str, str]:
    if not isinstance(summary, dict):
        return {}
    return {
        key: SUMMARY_LABELS.get(key, key)
        for key, value in summary.items()
        if isinstance(value, (int, float))
    }
