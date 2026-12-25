"""AI test case generation for SRC report vulnerability findings."""

import json
import logging
import subprocess
from backend.core.config import get_setting, get_claude_env

logger = logging.getLogger(__name__)


def generate_testcases(
    findings: list[dict],
    auth_info: dict | None = None,
    timeout: int = 300,
) -> list[dict]:
    """
    For each confirmed finding, generate a precise verification test case.

    Args:
        findings: List of finding dicts (from run_ai_parse output).
        auth_info: Optional authentication info dict (type, config).
        timeout: Claude max-turns timeout in seconds.

    Returns:
        List of dicts: {finding_index, test_case: {target, method, steps[],
                         expected_result, tools_hint}}
    """
    if not findings:
        return []

    prompt = _build_testcase_prompt(findings, auth_info)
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

    logger.info(
        "Starting SRC test case generation for %d findings, timeout=%s",
        len(findings), timeout,
    )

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
            logger.error(
                "Claude CLI failed (rc=%d): stderr=%s",
                result.returncode, stderr[:500],
            )
            return _fallback_testcases(findings)

        testcases = _parse_ai_output(stdout, len(findings))
        logger.info("Test case generation: %d cases generated (expected %d)", len(testcases), len(findings))
        if len(testcases) < len(findings):
            logger.warning("Test case shortfall: got %d, expected %d. stdout[:800]=%s",
                           len(testcases), len(findings), stdout[:800])
        return testcases

    except subprocess.TimeoutExpired:
        logger.error("Claude CLI timed out after %ds", timeout)
        return _fallback_testcases(findings)
    except Exception as e:
        logger.error("Test case generation failed: %s", str(e))
        return _fallback_testcases(findings)


def _build_testcase_prompt(findings: list[dict], auth_info: dict | None) -> str:
    """Build prompt for test case generation."""
    findings_json = json.dumps(findings, ensure_ascii=False, indent=2)
    auth_context = ""
    if auth_info:
        auth_context = (
            f"\n认证信息:\n```json\n{json.dumps(auth_info, ensure_ascii=False, indent=2)}\n```\n"
            "如果复现漏洞需要上述认证，请在测试步骤中包含登录/认证过程。"
        )

    return (
        "请使用 /src-report-analyzer 分析以下漏洞列表中的每个漏洞，然后为每个漏洞生成复现测试用例。\n\n"
        "## 任务步骤\n"
        "1. 先用 /src-report-analyzer 的框架分析每个漏洞（可验证性、凭证需求等）\n"
        "2. 再为可验证的漏洞生成精确的测试用例步骤\n\n"
        "## 重要规范\n"
        "- 若漏洞信息（title、description、target_url）中已明确给出目标 URL 地址或利用方法（如 PoC、payload、"
        "复现步骤、请求示例），必须原样纳入对应 test_case 的 target、steps、body 等字段中，不可忽略或改写，"
        "以确保验证直接命中报告所述漏洞\n\n"
        "## 输出格式\n"
        "输出一个 JSON 数组，每个元素包含:\n"
        "- finding_index: 漏洞在输入数组中的索引（从0开始）\n"
        "- test_case: 测试用例对象，包含:\n"
        "  - target, method, headers, body, steps, expected_result, tools_hint\n"
        "  - verifiable: 布尔值\n"
        "- 以及 Skill 中定义的分析字段：verifiability_reason, needs_credential, "
        "credential_status, credential_hint\n\n"
        "仅输出 JSON 数组，不要包含其他内容。不要跳过任何漏洞。\n"
        f"{auth_context}\n"
        f"## 漏洞列表\n```json\n{findings_json}\n```"
    )


def _normalize_testcases(raw_cases: list) -> list[dict]:
    """Normalize raw parsed JSON items into standardized test case dicts."""
    testcases = []
    for i, case in enumerate(raw_cases):
        if not isinstance(case, dict):
            continue
        finding_idx = case.get("finding_index", i)
        tc = case.get("test_case", case)
        if isinstance(tc, str):
            continue
        testcases.append({
            "finding_index": finding_idx,
            "test_case": {
                "target": tc.get("target", case.get("target", "")),
                "method": tc.get("method", case.get("method", "GET")),
                "headers": tc.get("headers", case.get("headers", {})),
                "body": tc.get("body", case.get("body", "")),
                "steps": tc.get("steps", case.get("steps", [])),
                "expected_result": tc.get("expected_result", case.get("expected_result", "")),
                "tools_hint": tc.get("tools_hint", case.get("tools_hint", "")),
                "verifiable": tc.get("verifiable", case.get("verifiable", True)),
            },
        })
    return testcases


def _parse_ai_output(stdout: str, expected_count: int) -> list[dict]:
    """Parse Claude's JSON output into test case dicts.

    Uses bracket-matching for robust JSON extraction — handles AI adding
    extra text before/after the JSON array, markdown fences, and various
    Claude CLI output envelope formats.
    """
    import re

    # Step 1: Unwrap Claude CLI structured output envelope (--output-format json).
    # The "result" field may be a JSON string or an already-parsed list/dict.
    inner_text = stdout
    try:
        outer = json.loads(stdout)
        if isinstance(outer, dict) and "result" in outer:
            result_val = outer["result"]
            if isinstance(result_val, str):
                inner_text = result_val
            else:
                # Already parsed (list/dict) — normalize directly
                if isinstance(result_val, list):
                    return _normalize_testcases(result_val)
                inner_text = json.dumps(result_val, ensure_ascii=False)
    except (json.JSONDecodeError, ValueError):
        pass

    raw_cases = []

    # Strategy 1: Bracket-matching — find the first '[' and its matching ']'.
    # String-aware: skips brackets inside JSON string values so that raw_text
    # fields containing unbalanced bracket characters don't break the match.
    start_pos = inner_text.find("[")
    if start_pos >= 0:
        depth = 0
        end_pos = -1
        in_string = False
        escape_next = False
        for i in range(start_pos, len(inner_text)):
            c = inner_text[i]
            if escape_next:
                escape_next = False
                continue
            if in_string:
                if c == '\\':
                    escape_next = True
                elif c == '"':
                    in_string = False
            else:
                if c == '"':
                    in_string = True
                elif c == '[':
                    depth += 1
                elif c == ']':
                    depth -= 1
                    if depth == 0:
                        end_pos = i + 1
                        break
        if end_pos > start_pos:
            try:
                data = json.loads(inner_text[start_pos:end_pos])
                if isinstance(data, list):
                    raw_cases = data
                    logger.debug(
                        "Bracket-matching extracted JSON array [%d:%d] (%d chars)",
                        start_pos, end_pos, end_pos - start_pos,
                    )
            except json.JSONDecodeError:
                pass

    # Strategy 2: Extract from ```json ... ``` blocks (fences intact).
    if not raw_cases:
        json_blocks = re.findall(r"```(?:json)?\s*(\[[\s\S]*?\])\s*```", inner_text)
        for block in json_blocks:
            try:
                data = json.loads(block)
                if isinstance(data, list):
                    raw_cases = data
                    logger.debug("Extracted JSON from markdown fence block")
                    break
            except json.JSONDecodeError:
                continue

    # Strategy 3: Direct JSON parse of the entire text (already stripped by
    # bracket-matching failure, or AI returned clean JSON with no wrapper).
    if not raw_cases:
        cleaned = inner_text.strip()
        try:
            data = json.loads(cleaned)
            if isinstance(data, list):
                raw_cases = data
            elif isinstance(data, dict):
                for key in ("testcases", "cases", "results", "findings"):
                    if key in data and isinstance(data[key], list):
                        raw_cases = data[key]
                        break
        except (json.JSONDecodeError, ValueError):
            pass

    # Strategy 4: Fall back to parse_findings (handles non-standard formats).
    if not raw_cases:
        from backend.services.result_parser import parse_findings
        result = parse_findings(inner_text)
        raw_cases = result.get("findings", [])
        if raw_cases:
            logger.debug("parse_findings recovered %d items", len(raw_cases))

    return _normalize_testcases(raw_cases)


def _fallback_testcases(findings: list[dict]) -> list[dict]:
    """Generate minimal placeholder test cases when AI fails."""
    testcases = []
    for i, f in enumerate(findings):
        target = f.get("target_url", "") or f.get("affected_endpoint", "") or ""
        testcases.append({
            "finding_index": i,
            "test_case": {
                "target": target,
                "method": "GET",
                "headers": {},
                "body": "",
                "steps": ["AI 生成失败 — 请手动补充验证步骤"],
                "expected_result": "",
                "tools_hint": "curl / Burp Suite",
                "verifiable": True,
            },
        })
    return testcases