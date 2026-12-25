"""Checkov Container/IaC security plugin."""

import json
import shutil
import subprocess
from typing import Optional

from backend.tools.base import ToolPlugin


def _timeout(config: dict | None) -> int:
    from backend.core.config import get_setting

    cfg = config or {}
    value = cfg.get("timeout") or get_setting("container_iac_tool_timeout_seconds", "300")
    try:
        timeout = int(value)
    except (TypeError, ValueError):
        timeout = 300
    return timeout if timeout > 0 else 300


class CheckovPlugin(ToolPlugin):
    @property
    def name(self) -> str:
        return "checkov"

    @property
    def tool_type(self) -> str:
        return "container_iac"

    def is_available(self) -> bool:
        return shutil.which("checkov") is not None

    def get_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["checkov", "--version"],
                capture_output=True,
                text=True,
                timeout=_timeout({}),
            )
            return result.stdout.strip().splitlines()[0] if result.stdout.strip() else None
        except Exception:
            return None

    async def scan(self, workspace_dir: str, config: dict | None = None) -> list[dict]:
        cmd = ["checkov", "-d", workspace_dir, "-o", "json", "--quiet"]
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_timeout(config),
        )
        if result.returncode not in (0, 1):
            message = result.stderr.strip() or result.stdout.strip() or "checkov failed"
            raise RuntimeError(message)
        return self.parse_output(result.stdout)

    def parse_output(self, raw_output: str) -> list[dict]:
        try:
            data = json.loads(raw_output or "{}")
        except (json.JSONDecodeError, TypeError):
            return []

        findings: list[dict] = []
        for item in self._failed_checks(data):
            if not isinstance(item, dict):
                continue
            rule_id = item.get("check_id")
            findings.append(
                {
                    "source": "checkov",
                    "title": item.get("check_name") or rule_id or "Checkov policy finding",
                    "severity": self._severity(item.get("severity")),
                    "file_path": str(item.get("file_path") or "").lstrip("/"),
                    "line_number": self._line_number(item.get("file_line_range")),
                    "description": item.get("check_name") or "",
                    "recommendation": item.get("guideline") or "",
                    "cwe_id": None,
                    "cve_id": None,
                    "package_name": None,
                    "raw_json": json.dumps(
                        {
                            "rule_id": rule_id,
                            "resource": item.get("resource"),
                            "raw": item,
                        },
                        ensure_ascii=False,
                    ),
                }
            )
        return findings

    def _failed_checks(self, data) -> list[dict]:
        sections = data if isinstance(data, list) else [data]
        failed: list[dict] = []
        for section in sections:
            if not isinstance(section, dict):
                continue
            results = section.get("results") or {}
            if not isinstance(results, dict):
                continue
            checks = results.get("failed_checks") or []
            if isinstance(checks, list):
                failed.extend(checks)
        return failed

    @staticmethod
    def _severity(value: str | None) -> str:
        return str(value or "MEDIUM").upper()

    @staticmethod
    def _line_number(line_range) -> int | None:
        if isinstance(line_range, list) and line_range:
            return line_range[0]
        return None
