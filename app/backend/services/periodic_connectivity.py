"""Connectivity testing for periodic SRC verification task skill.md configurations.

Tests the fetch API (can we pull reports?) and audit API (can we submit results?)
as defined in the user-uploaded skill.md file.
"""

import json
import logging
import subprocess
from pathlib import Path

from backend.core.config import get_setting, get_claude_env

PERIODIC_TASKS_BASE = Path("app-data/periodic_tasks")

logger = logging.getLogger(__name__)


def run_connectivity_test(skill_md_content: str, task_id: int | None = None) -> dict:
    """Run connectivity test for fetch + audit APIs defined in skill.md.

    If fetch API is reachable, the AI generates a reusable Python fetch script.
    The script is saved to the task directory and validated via a smoke test.
    Only if the script passes validation is fetch_ok returned as true.

    Args:
        skill_md_content: Raw skill.md text content.
        task_id: Optional task ID for context.

    Returns:
        dict with keys: fetch_ok, fetch_detail, audit_ok, audit_detail,
                        overall_ok, script_generated, script_validated
    """
    max_turns = get_setting("claude_src_report_max_turns", "50")
    output_format = get_setting("claude_output_format", "json")

    prompt = _build_connectivity_test_prompt(skill_md_content)
    cmd = [
        "claude", "--print",
        "--output-format", output_format,
        "--max-turns", max_turns,
        "--allowedTools", "Bash,Read,WebFetch,WebSearch",
        "--dangerously-skip-permissions",
        "-p", prompt,
    ]
    env = get_claude_env()

    logger.info("Starting connectivity test for periodic task %s", task_id or "new")

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
            env=env,
        )
        stdout = result.stdout or ""

        if result.returncode != 0:
            logger.error("Connectivity test failed: rc=%d stderr=%s", result.returncode, result.stderr[:500])
            return {
                "fetch_ok": False, "fetch_detail": "AI 执行失败，无法完成连通性测试",
                "audit_ok": False, "audit_detail": "AI 执行失败，无法完成连通性测试",
                "overall_ok": False, "script_generated": False, "script_validated": False,
            }

        parsed = _parse_test_output(stdout)
        logger.info("Connectivity test result: fetch=%s audit=%s script=%s",
                     parsed.get("fetch_ok"), parsed.get("audit_ok"),
                     bool(parsed.get("fetch_script")))

        # TODO: re-enable when script mode is activated via UI switch.
        # For now, skip script generation — connectivity test just checks API reachability.
        SCRIPT_MODE_ENABLED = False
        script_generated = False
        script_validated = False
        fetch_script = parsed.get("fetch_script", "")
        effective_id = task_id or "preview"
        use_temp = task_id is None

        if SCRIPT_MODE_ENABLED and fetch_script:
            script_generated = _save_fetch_script(effective_id, fetch_script, use_temp=use_temp)
            if script_generated:
                script_validated = _validate_fetch_script(effective_id, use_temp=use_temp)
                if not script_validated:
                    logger.warning("Fetch script smoke test failed for %s", effective_id)
                    parsed["fetch_ok"] = False
                    parsed["fetch_detail"] = "取数脚本已生成但执行验证失败，请检查 skill.md 配置"
                # On success, keep the preview script for task creation to promote.
                # On failure, cleanup.
                if use_temp and not script_validated:
                    _cleanup_preview_script()
        elif SCRIPT_MODE_ENABLED and parsed.get("fetch_ok"):
            parsed["fetch_ok"] = False
            parsed["fetch_detail"] = "AI 未能生成取数脚本，请重试连通性测试"

        parsed["script_generated"] = script_generated
        parsed["script_validated"] = script_validated
        parsed["overall_ok"] = bool(
            parsed["fetch_ok"] and parsed["audit_ok"]
            and (script_validated if SCRIPT_MODE_ENABLED else True)
        )
        return parsed

    except subprocess.TimeoutExpired:
        logger.error("Connectivity test timed out")
        return {
            "fetch_ok": False, "fetch_detail": "连通性测试超时（超过 5 分钟）",
            "audit_ok": False, "audit_detail": "连通性测试超时（超过 5 分钟）",
            "overall_ok": False, "script_generated": False, "script_validated": False,
        }
    except Exception as e:
        logger.error("Connectivity test error: %s", e)
        return {
            "fetch_ok": False, "fetch_detail": f"测试执行异常: {str(e)}",
            "audit_ok": False, "audit_detail": f"测试执行异常: {str(e)}",
            "overall_ok": False, "script_generated": False, "script_validated": False,
        }


def _build_connectivity_test_prompt(skill_md: str) -> str:
    return f"""你是一名资深安全工程师。请根据以下 skill.md 配置，对取数接口和审计接口进行连通性测试。

## 要求

1. 分别测试以下两个接口的连通性：
   - **取数接口（Fetch API）**: 尝试调用拉取报告列表的接口，验证能否成功获取响应
   - **审计接口（Audit API）**: 尝试发送一个无害的测试请求（如 HEAD 或带有测试标记的请求），验证接口是否可达

2. 输出 JSON，格式如下：
```json
{{
  "fetch_ok": true/false,
  "fetch_detail": "取数接口测试结果描述（成功时的响应状态码、返回数量等；失败时具体的错误信息）",
  "audit_ok": true/false,
  "audit_detail": "审计接口测试结果描述",
  "overall_ok": true/false
}}
```

3. 注意事项：
   - 取数接口测试时，尽量只拉取 1-2 条数据或使用 limit/分页参数限制数量，不要全量拉取
   - 审计接口测试时，使用测试标记（如 label="connectivity_test"）或 HEAD/OPTIONS 请求，避免产生脏数据
   - 如果接口需要认证（Bearer Token、API Key 等），你需要根据 skill.md 中的配置构造正确的认证头
   - 响应解析只需验证数据结构是否和 skill.md 描述的路径匹配即可

4. 仅输出 JSON，不要输出其他内容

## skill.md 配置
{skill_md}"""


def _parse_test_output(stdout: str) -> dict:
    """Parse AI connectivity test output into structured result.

    Handles both raw JSON and claude CLI structured output (--output-format json)
    where the AI response is nested inside a ``result`` field, possibly wrapped
    in markdown code fences.
    """
    inner_text = stdout

    # Try parsing as claude CLI structured JSON output first
    try:
        outer = json.loads(stdout)
        if isinstance(outer, dict) and "result" in outer:
            inner_text = str(outer["result"])
    except (json.JSONDecodeError, ValueError):
        pass

    # Strip markdown code fences from the inner text
    import re
    inner_text = re.sub(r'^```(?:json)?\s*\n?', '', inner_text.strip())
    inner_text = re.sub(r'\n?```\s*$', '', inner_text)
    inner_text = inner_text.strip()

    # Try parsing the cleaned inner text as JSON
    try:
        data = json.loads(inner_text)
        if isinstance(data, dict) and "fetch_ok" in data:
            return _build_test_result(data)
    except (json.JSONDecodeError, ValueError):
        pass

    # Fallback: regex extract JSON object containing fetch_ok
    m = re.search(r'\{[^{}]*"fetch_ok"[^{}]*\}', inner_text, re.DOTALL)
    if m:
        try:
            data = json.loads(m.group())
            if "fetch_ok" in data:
                return _build_test_result(data)
        except (json.JSONDecodeError, ValueError):
            pass

    return {
        "fetch_ok": False,
        "fetch_detail": f"无法解析 AI 输出: {stdout[:200]}",
        "audit_ok": False,
        "audit_detail": f"无法解析 AI 输出: {stdout[:200]}",
        "overall_ok": False,
    }


def _build_test_result(data: dict) -> dict:
    return {
        "fetch_ok": bool(data.get("fetch_ok")),
        "fetch_detail": str(data.get("fetch_detail", "")),
        "audit_ok": bool(data.get("audit_ok")),
        "audit_detail": str(data.get("audit_detail", "")),
        "overall_ok": bool(data.get("overall_ok")),
        "fetch_script": str(data.get("fetch_script", "")),
    }


def _save_fetch_script(task_key: str, script_content: str, use_temp: bool = False) -> bool:
    """Save AI-generated fetch script.

    With use_temp=True: saves to a temp location for preview validation.
    With use_temp=False: saves to the persistent task directory.

    Returns True if the script was saved successfully.
    """
    if use_temp:
        task_dir = PERIODIC_TASKS_BASE / "_preview"
        task_dir.mkdir(parents=True, exist_ok=True)
    else:
        task_dir = PERIODIC_TASKS_BASE / str(task_key)
        task_dir.mkdir(parents=True, exist_ok=True)
    script_path = task_dir / "fetch_script.py"
    try:
        script_path.write_text(script_content, encoding="utf-8")
        script_path.chmod(0o755)
        logger.info("Fetch script saved: %s (%d bytes, temp=%s)", script_path, len(script_content), use_temp)
        return True
    except Exception as e:
        logger.error("Failed to save fetch script for %s: %s", task_key, e)
        return False


def _cleanup_preview_script():
    """Remove preview artifacts (on validation failure or after promotion)."""
    preview_dir = PERIODIC_TASKS_BASE / "_preview"
    script_path = preview_dir / "fetch_script.py"
    try:
        if script_path.exists():
            script_path.unlink()
            logger.info("Cleaned up preview script: %s", script_path)
    except Exception as e:
        logger.warning("Failed to clean preview script: %s", e)


def promote_fetch_script(task_id: int) -> bool:
    """Copy the validated preview script to the task directory.

    Called after task creation to reuse the preview-generated script
    instead of re-running AI generation.
    Returns True if the script was promoted successfully, False if no preview exists.
    """
    preview = PERIODIC_TASKS_BASE / "_preview" / "fetch_script.py"
    if not preview.exists():
        return False
    dest = PERIODIC_TASKS_BASE / str(task_id) / "fetch_script.py"
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(preview.read_text(encoding="utf-8"))
        dest.chmod(0o755)
        preview.unlink()
        logger.info("Promoted preview script: %s → %s", preview, dest)
        return True
    except Exception as e:
        logger.error("Failed to promote fetch script for task %s: %s", task_id, e)
        return False


def _validate_fetch_script(task_key: str, use_temp: bool = False) -> bool:
    """Run a smoke test on the generated fetch script.

    Executes the script with --last-fetched-at never to verify it runs.
    Returns True if the script executes successfully and outputs valid JSON.
    """
    base = PERIODIC_TASKS_BASE / ("_preview" if use_temp else str(task_key))
    script_path = base / "fetch_script.py"
    if not script_path.exists():
        logger.warning("Fetch script not found for validation: %s", script_path)
        return False

    import tempfile
    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            result = subprocess.run(
                ["python3", str(script_path),
                 "--exec-dir", tmpdir,
                 "--last-fetched-at", "never"],
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode != 0:
                logger.error("Fetch script smoke test failed (rc=%d): stderr=%s",
                             result.returncode, result.stderr[:500])
                return False
            # Verify output is valid JSON array
            try:
                json.loads(result.stdout.strip() or "[]")
                logger.info("Fetch script smoke test passed for task %s", task_key)
                return True
            except json.JSONDecodeError:
                logger.error("Fetch script output is not valid JSON: %s", result.stdout[:500])
                return False
        except subprocess.TimeoutExpired:
            logger.error("Fetch script smoke test timed out for task %s", task_key)
            return False
        except Exception as e:
            logger.error("Fetch script smoke test error for task %s: %s", task_key, e)
            return False
