"""Vulnerability retest service.

Loads known vulnerabilities, builds a focused retest prompt, runs the configured
SAST CLI runtime, and normalizes verdicts.
"""

import asyncio
from dataclasses import dataclass
import json
import logging
import os
import re
import subprocess

from sqlalchemy.orm import Session

from backend.core.config import get_setting
from backend.db.models import ProjectVulnerability, ScanFinding

logger = logging.getLogger(__name__)

# Max vulns per SAST CLI call (context budget)
BATCH_SIZE = 15


@dataclass(frozen=True)
class RetestVerdict:
    vuln_id: int
    lifecycle_status: str
    original_verdict: str
    explanation: str = ""
    current_code: str = ""
    reason: str | None = None


@dataclass(frozen=True)
class RetestVerdictNormalization:
    verdicts: tuple[RetestVerdict, ...]
    rejected_verdict_ids: tuple[int, ...]
    duplicate_verdict_ids: tuple[int, ...]
    missing_verdict_count: int


def _bounded_scan_timeout_seconds() -> int:
    try:
        value = int(get_setting("scan_timeout_seconds", "1800")) or 1800
    except (TypeError, ValueError):
        value = 1800
    return max(60, min(value, 7200))


def normalize_retest_verdicts(
    raw_verdicts: object,
    expected_ids: tuple[int, ...],
) -> RetestVerdictNormalization:
    """Normalize model output against the frozen expected vulnerability IDs."""
    expected_set = set(expected_ids)
    accepted: dict[int, RetestVerdict] = {}
    rejected_ids: list[int] = []
    duplicate_ids: list[int] = []
    if isinstance(raw_verdicts, list):
        rows = raw_verdicts
    else:
        rows = []

    for row in rows:
        if not isinstance(row, dict):
            continue
        vuln_id = row.get("vuln_id")
        if (
            not isinstance(vuln_id, int)
            or isinstance(vuln_id, bool)
            or vuln_id <= 0
        ):
            continue
        if vuln_id not in expected_set:
            if vuln_id not in rejected_ids:
                rejected_ids.append(vuln_id)
            continue
        original_verdict = str(row.get("verdict") or "").upper()
        explanation = str(row.get("explanation") or "")
        current_code = str(row.get("current_code") or "")
        lifecycle_status = _verdict_to_lifecycle(original_verdict)
        verdict = RetestVerdict(
            vuln_id=vuln_id,
            lifecycle_status=lifecycle_status,
            original_verdict=original_verdict,
            explanation=explanation,
            current_code=current_code,
        )
        if vuln_id in accepted:
            if vuln_id not in duplicate_ids:
                duplicate_ids.append(vuln_id)
            accepted[vuln_id] = RetestVerdict(
                vuln_id=vuln_id,
                lifecycle_status="needs_review",
                original_verdict=original_verdict,
                explanation=explanation,
                current_code=current_code,
                reason="duplicate_model_verdict",
            )
        else:
            accepted[vuln_id] = verdict

    normalized: list[RetestVerdict] = []
    missing_count = 0
    for vuln_id in expected_ids:
        verdict = accepted.get(vuln_id)
        if verdict is None:
            missing_count += 1
            verdict = RetestVerdict(
                vuln_id=vuln_id,
                lifecycle_status="needs_review",
                original_verdict="MISSING",
                reason="model_verdict_missing",
            )
        normalized.append(verdict)

    return RetestVerdictNormalization(
        verdicts=tuple(normalized),
        rejected_verdict_ids=tuple(rejected_ids),
        duplicate_verdict_ids=tuple(duplicate_ids),
        missing_verdict_count=missing_count,
    )


def _verdict_to_lifecycle(verdict: str) -> str:
    if verdict == "FIXED":
        return "fixed"
    if verdict in {"STILL_PRESENT", "STILL_OPEN"}:
        return "still_open"
    return "needs_review"


def load_retest_vulns(
    db: Session,
    project_id: int,
    branch: str,
    vuln_ids: list[int] | str,
    pr_id: str | None = None,
    require_sast_scope: bool = False,
) -> list[dict]:
    """Load vulnerability details for retesting.

    Args:
        vuln_ids: list of ProjectVulnerability IDs, or "all_open"

    Returns:
        List of vuln detail dicts.
    """
    if vuln_ids == "all_open":
        vulns = (
            db.query(ProjectVulnerability)
            .filter_by(project_id=project_id, branch=branch, status="open")
            .all()
        )
    else:
        query = db.query(ProjectVulnerability).filter(
            ProjectVulnerability.id.in_(vuln_ids),
            ProjectVulnerability.project_id == project_id,
        )
        if require_sast_scope:
            query = query.filter(
                ProjectVulnerability.branch == branch,
                ProjectVulnerability.status == "open",
                ProjectVulnerability.is_fp.is_(False),
                ProjectVulnerability.source_class == "sast",
            )
        vulns_by_id = {v.id: v for v in query.all()}
        vulns = [vulns_by_id[vuln_id] for vuln_id in vuln_ids if vuln_id in vulns_by_id]

    results = []
    for v in vulns:
        detail = {
            "vuln_id": v.id,
            "title": v.title,
            "severity": v.severity,
            "file_path": v.file_path,
            "cwe_id": v.cwe_id,
            "fingerprint": v.fingerprint,
            "description": "",
            "vulnerable_code": "",
            "line_number": None,
        }
        # Load finding detail if available
        if v.latest_finding_id:
            finding = db.query(ScanFinding).filter_by(id=v.latest_finding_id).first()
            if finding:
                detail["description"] = finding.description or ""
                detail["vulnerable_code"] = finding.vulnerable_code or ""
                detail["line_number"] = finding.line_number
        results.append(detail)

    return results


async def run_retest_scan(
    workspace_dir: str,
    vulnerabilities: list[dict],
) -> dict:
    """Run AI retest scan using the configured SAST CLI runtime.

    Returns: {verdicts: [{vuln_id, verdict, explanation, current_code}], error: str|None}
    """
    if not vulnerabilities:
        return {"verdicts": [], "error": None}

    all_verdicts = []
    errors = []

    # Batch if too many
    batches = [
        vulnerabilities[i : i + BATCH_SIZE]
        for i in range(0, len(vulnerabilities), BATCH_SIZE)
    ]

    scan_timeout = _bounded_scan_timeout_seconds()

    for batch_idx, batch in enumerate(batches):
        logger.info(
            f"Retest batch {batch_idx + 1}/{len(batches)}: {len(batch)} vulns"
        )
        prompt = _build_retest_prompt(workspace_dir, batch)

        try:
            max_turns = str(get_setting("retest_max_turns", "30") or "30")
            cmd = [
                "claude",
                "--print",
                "--output-format",
                "text",
                "--max-turns",
                max_turns,
                "--allowedTools",
                "Skill,Read,Grep,Glob,Bash",
                "--dangerously-skip-permissions",
                "-p",
                prompt,
            ]
            if workspace_dir and os.path.isdir(workspace_dir):
                cmd.extend(["--add-dir", workspace_dir])

            from backend.core.config import (
                get_claude_env,
                get_claude_model_args,
                get_claude_runtime_summary,
            )

            cmd.extend(get_claude_model_args())
            env = get_claude_env()
            logger.info("SAST retest CLI runtime: %s", get_claude_runtime_summary())

            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None,
                lambda: subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=scan_timeout,
                    env=env,
                    cwd=workspace_dir,
                ),
            )
            if result.returncode != 0:
                message = (result.stderr or result.stdout or "").strip()
                errors.append(
                    f"Batch {batch_idx + 1}: retest CLI failed: {message[-2000:]}"
                )
                continue

            parsed = _parse_retest_verdicts((result.stdout or "").strip())
            if parsed is None:
                errors.append(f"Batch {batch_idx + 1}: failed to parse JSON output")
                continue
            all_verdicts.extend(parsed)

        except subprocess.TimeoutExpired:
            errors.append(f"Batch {batch_idx + 1}: timed out")
        except Exception as e:
            errors.append(f"Batch {batch_idx + 1}: {e}")

    return {
        "verdicts": all_verdicts,
        "error": "; ".join(errors) if errors else None,
    }


def _build_retest_prompt(workspace_dir: str, vulnerabilities: list[dict]) -> str:
    """Build the retest prompt listing all vulns to verify."""
    vuln_sections = []
    for v in vulnerabilities:
        section = f"""### 漏洞 #{v['vuln_id']}
- 标题: {v['title']}
- 严重性: {v['severity']}
- 文件: {v['file_path']}"""
        if v.get("line_number"):
            section += f"\n- 行号: {v['line_number']}"
        if v.get("cwe_id"):
            section += f"\n- CWE: {v['cwe_id']}"
        if v.get("description"):
            section += f"\n- 描述: {v['description'][:500]}"
        if v.get("vulnerable_code"):
            section += f"\n- 漏洞代码:\n```\n{v['vulnerable_code'][:800]}\n```"
        vuln_sections.append(section)

    vulns_text = "\n\n".join(vuln_sections)

    return f"""你是安全漏洞复测专家。请验证以下已知漏洞在当前代码中是否已修复。

工作目录: {workspace_dir}

## 复测任务

对于每个漏洞，请：
1. 使用 Read 工具读取漏洞所在的文件（file_path），重点查看漏洞报告中指示的行号附近的代码
2. 对比当前代码与漏洞描述中记录的 vulnerable_code
3. 判断漏洞是否已修复

## 待复测漏洞列表

{vulns_text}

## 判定标准

- **FIXED**: 漏洞代码已被修改，修复方式正确（如添加了参数化查询、输入验证、权限检查等）
- **STILL_PRESENT**: 漏洞代码仍然存在，或虽有修改但修复不完整
- **UNABLE_TO_VERIFY**: 文件已被删除、重命名、或代码结构变化太大无法判断

## 输出格式

请以 JSON 数组输出所有复测结果，放在 ```json ... ``` 代码块中：

```json
[
  {{
    "vuln_id": 1,
    "verdict": "FIXED",
    "explanation": "SQL查询已改为使用参数化查询，消除了SQL注入风险",
    "current_code": "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))"
  }}
]
```

重要：
- 只判断漏洞是否修复，不要寻找新的漏洞
- 每个漏洞必须有一个判定结果
- 你的最后一条消息必须是完整的 JSON 结果（放在 ```json ... ``` 代码块中），不要在 JSON 之后输出其他内容"""


def _parse_retest_verdicts(text: str) -> list[dict] | None:
    """Parse retest verdicts from Claude output."""
    # Reuse the json block extraction pattern
    json_blocks = re.findall(r"```json\s*\n(.*?)\n\s*```", text, re.DOTALL)

    for block in reversed(json_blocks):
        try:
            data = json.loads(block)
            if isinstance(data, list) and all("vuln_id" in item for item in data):
                return data
        except json.JSONDecodeError:
            continue

    # Fallback: try whole text as JSON
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return data
    except (json.JSONDecodeError, ValueError):
        pass

    return None
