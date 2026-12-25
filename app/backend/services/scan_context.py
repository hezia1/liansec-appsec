"""Shared scan prompt helpers for durable AI output and continuation rounds."""

import json
import os
from typing import Any

from backend.services.sast_finding_contract import (
    CANONICAL_FINDING_EXAMPLE_JSON,
)


INCREMENTAL_OUTPUT_RULES = (
    "\n### Incremental Output Rules (MUST follow)\n\n"
    "1. Before scanning: `mkdir -p ./output && : > "
    "./output/findings.jsonl && echo '[]' > ./output/findings.json`\n"
    "2. After confirming each vulnerability, IMMEDIATELY append one compact "
    "JSON object to `./output/findings.jsonl`.\n"
    "3. JSONL changes only persistence timing. Every line MUST preserve every "
    "field required by the active Skill and MUST contain the complete canonical "
    "object below. Never use a reduced transport schema:\n"
    "   ```json\n"
    f"{CANONICAL_FINDING_EXAMPLE_JSON}\n"
    "   ```\n"
    "4. Serialize the complete object as one JSON line with "
    "`json.dumps(finding, ensure_ascii=False)` or an equivalent safe JSON "
    "encoder. Do not hand-build JSON strings.\n"
    "5. After each file/module analyzed, update `./output/progress.json` with "
    "`scanned_files` and the current phase.\n"
    "6. Still emit final findings JSON in the final message as a fallback, but "
    "files under `./output` are the durable record and MUST use the same "
    "complete schema.\n"
    "7. Do not end with planning text such as 'now I will write findings' or "
    "'下面我来写 findings'. If file writing fails, immediately output the "
    "complete JSON findings array in the same final response.\n"
)

AGENT_INCREMENTAL_OUTPUT_RULES = (
    "\n"
    "### Agent Incremental Output Rules (MUST follow)\n"
    "\n"
    "1. Use Write only under ./output/: findings.jsonl, findings.json, and "
    "progress.json.\n"
    "2. Keep ./output/findings.jsonl as newline-delimited JSON. If appending "
    "with Write,\n"
    "   read the existing file first, then write old content plus one compact "
    "JSON object\n"
    "   and a trailing newline.\n"
    "3. After each file/module analyzed, update ./output/progress.json with "
    "scanned_files\n"
    "   and current phase.\n"
    "4. Final message JSON is only a fallback; ./output/findings.jsonl is "
    "authoritative.\n"
)


def load_progress_json_if_present(workspace_dir: str) -> dict[str, Any]:
    path = os.path.join(workspace_dir, "output", "progress.json")
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def build_continuation_context(
    round_num: int,
    findings: list[dict],
    workspace_dir: str,
) -> str:
    lines = [
        f"## Continuation - Round {round_num}",
        f"Previous rounds found {len(findings)} vulnerabilities.",
    ]
    if findings:
        lines.append("### Previously Found:")
        for finding in findings[:50]:
            sev = finding.get("severity", "?")
            title = finding.get("title", "?")
            file_path = finding.get("file_path") or finding.get("file") or "?"
            lines.append(f"- [{sev}] {title} @ {file_path}")

    progress = load_progress_json_if_present(workspace_dir)
    scanned_files = progress.get("scanned_files")
    if isinstance(scanned_files, list) and scanned_files:
        lines.append("### Already Scanned Files:")
        for file_path in scanned_files[:100]:
            lines.append(f"- {file_path}")

    lines.extend(
        [
            "",
            "Continue scanning files/areas NOT covered in previous rounds.",
            "Do NOT re-report findings already listed above.",
        ]
    )
    return "\n".join(lines)
