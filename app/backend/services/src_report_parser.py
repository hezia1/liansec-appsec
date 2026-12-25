"""AI-powered vulnerability extraction from SRC penetration test reports."""

import json
import logging
import subprocess
from backend.core.config import get_setting, get_claude_env

logger = logging.getLogger(__name__)


def run_ai_parse(raw_text: str, timeout: int = 300) -> list[dict]:
    """
    Call Claude CLI to extract structured vulnerability findings from report text.

    Args:
        raw_text: Full plain text of the penetration test report.
        timeout: Claude max-turns timeout in seconds.

    Returns:
        List of finding dicts, each with keys:
            title, severity, vuln_type, target_url, affected_endpoint,
            description, suggested_steps, request_example
    """
    prompt = _build_parse_prompt(raw_text)
    max_turns = get_setting("claude_src_report_max_turns", "50")
    output_format = get_setting("claude_output_format", "json")

    cmd = [
        "claude", "--print",
        "--output-format", output_format,
        "--max-turns", max_turns,
        "--allowedTools", "Skill,Read,Grep,Glob,Bash",
        "--dangerously-skip-permissions",
        "-p", prompt,
    ]

    env = get_claude_env()

    logger.info("Starting SRC report AI parse, text length=%d, timeout=%s", len(raw_text), timeout)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        stdout = result.stdout or ""
        stderr = result.stderr or ""

        if result.returncode != 0:
            logger.error("Claude CLI failed (rc=%d): stderr=%s", result.returncode, stderr[:500])
            return []

        findings = _parse_ai_output(stdout)
        logger.info("AI parse completed: %d findings extracted", len(findings))
        return findings

    except subprocess.TimeoutExpired:
        logger.error("Claude CLI timed out after %ds", timeout)
        return []
    except Exception as e:
        logger.error("AI parse failed: %s", str(e))
        return []


def _build_parse_prompt(raw_text: str) -> str:
    """Build Chinese-language extraction prompt for Claude."""
    # Truncate very long reports to stay within Claude context limits
    max_chars = int(get_setting("src_report_max_chars", "50000"))
    if len(raw_text) > max_chars:
        logger.warning("Truncating report from %d to %d chars", len(raw_text), max_chars)
        raw_text = raw_text[:max_chars]

    return f"""你是一名专业的应用安全工程师。下面是某份渗透测试报告的全部文本内容。

请仔细阅读这份渗透测试报告，从中提取报告中明确描述的所有漏洞/安全问题。

## 要求
1. 仅提取报告中明确列出的漏洞，不要自己猜测或编造报告中未提及的漏洞
2. 每个漏洞必须包含以下字段（如果报告中未提及某字段，设为空字符串""）：
   - title: 漏洞标题
   - severity: 严重级别 (CRITICAL/HIGH/MEDIUM/LOW)
   - vuln_type: 漏洞类型，请使用中文表述 (如 SQL注入、跨站脚本攻击、服务端请求伪造、未授权访问、信息泄露、文件上传等)
   - target_url: 目标 URL
   - affected_endpoint: 受影响的接口/端点
   - description: 漏洞详细描述
   - suggested_steps: 修复建议/加固措施
   - request_example: 请求示例或 PoC
3. 报告中同一漏洞可能在不同章节（如概述、复现、分析）中以不同措辞多次出现——请只提取一次，选择信息最完整的版本
4. 【重要】当多个接口/URL/路径属于**同一漏洞类型且根因相同**（例如未授权访问、越权、敏感信息泄露、路径遍历、IDOR 等）时，必须**合并为一个漏洞**，不要按接口或路径拆分成多条。合并后：
   - affected_endpoint 用「, 」分隔列出全部受影响接口/路径
   - description 中说明该漏洞影响的所有接口范围
   - severity 取其中最高的等级
5. 不同根因的漏洞（例如 SQL注入 与 跨站脚本、未授权访问 与 命令注入）即使出现在同一报告中，也必须分别列为独立漏洞，不得合并
6. 输出前自检：确认没有将同一漏洞解析出多个结果，每个漏洞只应出现一条；也不要将不同根因的漏洞错误合并
7. 以 JSON 格式输出，仅输出一个 JSON 数组，不要包含其他内容
8. 每条输出的结构应为: {{"title": "", "severity": "", "vuln_type": "", "target_url": "", "affected_endpoint": "", "description": "", "suggested_steps": "", "request_example": ""}}
9. 所有文本字段（title、vuln_type、description、suggested_steps 等）内部禁止使用 ASCII 双引号字符 "，如需引用文字请使用中文引号「」或不用引号，避免与 JSON 字符串界定符冲突导致解析失败

## 报告原文
{raw_text}"""


def _parse_ai_output(stdout: str) -> list[dict]:
    """Parse Claude's JSON output into finding dicts.

    Uses multi-strategy extraction: markdown code fences, direct JSON,
    and bracket-matching fallback.
    """
    raw_findings = []  # type: list[dict]

    # Strategy 0: unwrap Claude structured output envelope
    # Claude --print wraps output in {"type":"result","result":"..."}
    try:
        envelope = json.loads(stdout)
        if isinstance(envelope, dict) and "result" in envelope:
            stdout = envelope["result"]
    except (json.JSONDecodeError, ValueError):
        pass

    # Strategy 1: extract from ```json ... ``` blocks
    import re
    json_blocks = re.findall(r"```(?:json)?\s*([\s\S]*?)\s*```", stdout)
    for block in json_blocks:
        try:
            data = json.loads(_extract_json_payload(block))
            if isinstance(data, list):
                raw_findings.extend(data)
            elif isinstance(data, dict):
                raw_findings.extend(data.get("findings", data.get("vulnerabilities", [])))
        except json.JSONDecodeError:
            continue

    # Strategy 2: find JSON array via bracket matching
    if not raw_findings:
        try:
            data = json.loads(_extract_json_payload(stdout))
            if isinstance(data, list):
                raw_findings = data
            elif isinstance(data, dict):
                raw_findings = data.get("findings", data.get("vulnerabilities", []))
        except json.JSONDecodeError:
            pass

    # Strategy 3: try parsing the entire output as JSON
    if not raw_findings:
        try:
            data = json.loads(stdout)
            if isinstance(data, list):
                raw_findings = data
            elif isinstance(data, dict):
                raw_findings = data.get("findings", data.get("vulnerabilities", []))
        except json.JSONDecodeError:
            pass

    if not raw_findings:
        logger.warning("All JSON parse strategies failed. Raw output (first 500): %s", stdout[:500])

    # Map to SRC finding schema
    findings = []
    for f in raw_findings:
        if not isinstance(f, dict):
            continue
        findings.append({
            "title": f.get("title", f.get("vulnerability", "")),
            "severity": _normalize_severity(f.get("severity", "MEDIUM")),
            "vuln_type": f.get("vuln_type", f.get("category", f.get("type", ""))),
            "target_url": f.get("target_url", f.get("url", f.get("target", ""))),
            "affected_endpoint": f.get("affected_endpoint", f.get("endpoint", f.get("location", ""))),
            "description": f.get("description", f.get("details", f.get("message", ""))),
            "suggested_steps": f.get("suggested_steps", f.get("recommendation", f.get("fix", ""))),
            "request_example": f.get("request_example", f.get("poc", f.get("evidence", ""))),
        })

    return findings


def _extract_json_payload(text: str) -> str:
    stripped = text.strip()
    for opener, closer in (("[", "]"), ("{", "}")):
        start = stripped.find(opener)
        if start < 0:
            continue
        depth = 0
        in_string = False
        escape = False
        for i in range(start, len(stripped)):
            ch = stripped[i]
            if escape:
                escape = False
                continue
            if ch == "\\":
                escape = True
                continue
            if ch == '"':
                in_string = not in_string
                continue
            if in_string:
                continue
            if ch == opener:
                depth += 1
            elif ch == closer:
                depth -= 1
                if depth == 0:
                    return stripped[start : i + 1]
    return stripped


def _normalize_severity(severity: str) -> str:
    """Normalize severity to standard values."""
    sev = severity.upper().strip()
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        return sev
    # Fuzzy match
    if sev in ("CRIT", "C", "CRITICAL"):
        return "CRITICAL"
    if sev in ("H", "HIGH"):
        return "HIGH"
    if sev in ("M", "MEDIUM", "MED"):
        return "MEDIUM"
    if sev in ("L", "LOW"):
        return "LOW"
    return "MEDIUM"
