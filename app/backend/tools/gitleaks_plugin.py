"""Gitleaks secret detection plugin."""

import json
import logging
import os
import shutil
import subprocess
import tempfile
from typing import Optional

from backend.tools.base import ToolPlugin

logger = logging.getLogger(__name__)


class GitleaksPlugin(ToolPlugin):

    @property
    def name(self) -> str:
        return "gitleaks"

    @property
    def tool_type(self) -> str:
        return "secret"

    def is_available(self) -> bool:
        return shutil.which("gitleaks") is not None

    def get_version(self) -> Optional[str]:
        try:
            result = subprocess.run(["gitleaks", "version"], capture_output=True, text=True, timeout=10)
            return result.stdout.strip()
        except Exception:
            return None

    async def scan(self, workspace_dir: str, config: dict | None = None) -> list[dict]:
        """Run gitleaks scan and return standardized findings."""
        from backend.core.config import get_setting
        config = config or {}
        default_timeout = int(get_setting("gitleaks_scan_timeout", "300"))
        timeout = config.get("timeout", default_timeout)
        config_path = config.get("config_path") or os.getenv("GITLEAKS_CONFIG_PATH")

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            report_path = tmp.name

        try:
            cmd = ["gitleaks", "detect", "--source", workspace_dir, "--report-format", "json", "--report-path", report_path]
            if config_path and os.path.isfile(config_path):
                cmd.extend(["--config", config_path])

            # gitleaks returns exit code 1 when findings are found
            subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

            with open(report_path, "r") as f:
                return self.parse_output(f.read())
        except subprocess.TimeoutExpired:
            logger.error(f"Gitleaks timed out after {timeout}s")
            return []
        except Exception as e:
            logger.error(f"Gitleaks scan failed: {e}")
            return []
        finally:
            try:
                os.unlink(report_path)
            except OSError:
                pass

    def parse_output(self, raw_output: str) -> list[dict]:
        """Parse gitleaks JSON output into standardized findings."""
        findings = []
        try:
            data = json.loads(raw_output)
        except (json.JSONDecodeError, TypeError):
            return findings

        if not isinstance(data, list):
            return findings

        for r in data:
            findings.append({
                "source": "gitleaks",
                "title": r.get("Description", r.get("RuleID", "Secret detected")),
                "severity": "HIGH",
                "file_path": r.get("File", ""),
                "line_number": r.get("StartLine"),
                "description": f"Secret detected: {r.get('Description', '')}",
                "recommendation": "Remove the secret and rotate credentials",
                "cwe_id": "CWE-798",
                "cve_id": None,
                "package_name": None,
                "raw_json": json.dumps(r),
            })

        return findings
