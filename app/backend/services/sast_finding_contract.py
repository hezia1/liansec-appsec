"""Canonical SAST finding output contract shared by skills and runtimes."""

import json


CANONICAL_FINDING_EXAMPLE = {
    "title": "string",
    "severity": "critical|high|medium|low|info",
    "location": "file:line",
    "line_start": 1,
    "line_end": 1,
    "description": "what is vulnerable and why",
    "data_flow": (
        "request.getParameter('id') → String concat → mapper.query(${id})"
    ),
    "reachability": "how an attacker reaches the vulnerable path",
    "recommendation": "specific fix",
    "fix_strategy": "implementation-aware remediation plan",
    "fix_code_example": {
        "language": "target language or pseudocode",
        "before": "optional vulnerable pattern excerpt",
        "after": "minimal safe code sketch",
        "notes": "business compatibility, migration, tests, or rollout notes",
    },
    "cwe_ids": ["CWE-862"],
    "vulnerable_code": "relevant vulnerable code",
}

REQUIRED_FINDING_TOP_LEVEL_FIELDS = tuple(CANONICAL_FINDING_EXAMPLE)

CANONICAL_FINDING_EXAMPLE_JSON = json.dumps(
    CANONICAL_FINDING_EXAMPLE,
    ensure_ascii=False,
    indent=2,
)

CANONICAL_OUTPUT_CONTRACT = f"""\

## 输出格式

面向用户的报告正文使用简体中文（标题、描述、数据流说明、可达性、修复建议和代码示例 notes）。JSON 键名、枚举、代码、路径及技术标识保持原样。下方英文占位值仅解释字段含义，不代表输出语言。

必须输出 JSON 对象，`findings` 数组中的每个 finding 必须把关键字段放在 finding 一级字段。
禁止把 `line_start`、`cwe_ids`、`fix_code_example` 等字段放入 `evidence`、
`metadata` 等二级对象中。

```json
{{
  "findings": [
{CANONICAL_FINDING_EXAMPLE_JSON.replace(chr(10), chr(10) + "    ")}
  ]
}}
```

> 每个 finding 的 location 填一个主要修复位置（file + line）。同一根因、
> 同一修复方式影响多个入口或环境时，在 description/data_flow 列出已验证的
> 其他位置，不仅因位置不同而重复创建 finding。不同根因、授权边界或独立
> 修复点仍分别报告；不能仅凭相同漏洞类型就合并。
"""


def canonicalize_finding(finding: dict) -> dict:
    """Losslessly accept a textual fix example; never invent missing evidence."""
    if not isinstance(finding, dict):
        return finding
    example = finding.get("fix_code_example")
    if not isinstance(example, str) or not example.strip():
        return finding
    # Examples can mix Java, XML and prose. `text` avoids guessing a language;
    # keep the exact content (including fences) for display and audit evidence.
    return {**finding, "fix_code_example": {"language": "text", "after": example}}


def _is_empty_contract_value(value) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, tuple, dict, set)):
        return not value
    return False


def missing_finding_contract_fields(finding: dict) -> tuple[str, ...]:
    """Return canonical fields missing from one raw SAST finding."""
    if not isinstance(finding, dict):
        return REQUIRED_FINDING_TOP_LEVEL_FIELDS

    missing: list[str] = []
    for field in REQUIRED_FINDING_TOP_LEVEL_FIELDS:
        value = finding.get(field)
        if field == "cwe_ids":
            if not isinstance(value, list) or not value:
                missing.append(field)
            continue
        if field == "fix_code_example":
            if not isinstance(value, dict) or not value:
                missing.append(field)
                continue
            for nested_field in ("language", "after"):
                if _is_empty_contract_value(value.get(nested_field)):
                    missing.append(f"{field}.{nested_field}")
            continue
        if _is_empty_contract_value(value):
            missing.append(field)
    return tuple(missing)
