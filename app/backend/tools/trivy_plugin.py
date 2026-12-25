"""Trivy Container/IaC security plugin."""

import json
import re
import shutil
import subprocess
from typing import Optional

from backend.core.config import get_setting
from backend.services.trivy_db_service import (
    TrivyDbDiagnosticError,
    get_trivy_db_status,
    trivy_cache_dir,
    trivy_scan_env,
)
from backend.tools.base import ToolPlugin


def _timeout(config: dict | None) -> int:
    cfg = config or {}
    value = cfg.get("timeout") or get_setting(
        "container_iac_tool_timeout_seconds",
        "300",
    )
    try:
        timeout = int(value)
    except (TypeError, ValueError):
        timeout = 300
    return timeout if timeout > 0 else 300


def _allow_scan_time_db_update(config: dict | None) -> bool:
    cfg = config or {}
    if "allow_db_update" in cfg:
        value = cfg.get("allow_db_update")
    else:
        value = get_setting("trivy_scan_allow_db_update", "false")
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _bounded_message(stdout: str | None, stderr: str | None) -> str:
    message = (
        (stderr or "").strip()
        or (stdout or "").strip()
        or "trivy failed"
    )
    return message[:1000]


def _trivy_skip_update_flags(mode: str, allow_db_update: bool) -> list[str]:
    if allow_db_update:
        return []
    if mode == "config":
        return ["--skip-check-update"]
    if mode in {"fs", "image", "sbom"}:
        return ["--skip-db-update", "--skip-java-db-update"]
    return []


def _has_word(value: str, word: str) -> bool:
    return re.search(rf"\b{re.escape(word)}\b", value) is not None


def _trivy_db_update_context(lower_message: str) -> bool:
    has_db_word = _has_word(lower_message, "db")
    has_update_context = any(
        marker in lower_message
        for marker in ("download", "update", "skip", "schema", "metadata")
    )
    if any(
        marker in lower_message
        for marker in (
            "vulnerability db",
            "vulnerability database",
            "java db",
            "trivy db",
            "trivy database",
            "check bundle",
            "checks bundle",
        )
    ):
        return True
    if "database" in lower_message and has_update_context:
        return True
    if has_db_word and has_update_context:
        return True
    if "cache" in lower_message and any(
        marker in lower_message
        for marker in (
            "trivy",
            "vulnerability",
            "database",
            "download",
            "update",
        )
    ):
        return True
    return False


def _trivy_db_diagnostic_code(message: str, status: dict | None) -> str | None:
    lower_message = str(message or "").lower()
    db_error = _trivy_db_update_context(lower_message)
    if (
        "skip" in lower_message
        and "download" in lower_message
        and db_error
    ):
        return "TRIVY_DB_MISSING"
    if db_error and any(
        marker in lower_message
        for marker in (
            "not found",
            "no such file",
            "missing",
            "cannot open",
            "failed to open",
        )
    ):
        return "TRIVY_DB_MISSING"
    if "cache" in lower_message and any(
        marker in lower_message
        for marker in ("not found", "no such file", "missing")
    ):
        return "TRIVY_DB_MISSING"
    if db_error and "download" in lower_message and any(
        marker in lower_message
        for marker in (
            "unable",
            "failed",
            "failure",
            "error",
            "denied",
            "timeout",
            "timed out",
        )
    ):
        return "TRIVY_DB_UNAVAILABLE"
    if db_error and any(
        marker in lower_message
        for marker in (
            "old",
            "stale",
            "schema",
            "needs to be updated",
            "update",
            "unavailable",
        )
    ):
        return "TRIVY_DB_UNAVAILABLE"

    if isinstance(status, dict):
        if status.get("db_present") is False:
            return "TRIVY_DB_MISSING" if db_error else None
        if status.get("stale") is True and db_error:
            return "TRIVY_DB_UNAVAILABLE"
    return None


class TrivyPlugin(ToolPlugin):
    @property
    def name(self) -> str:
        return "trivy"

    @property
    def tool_type(self) -> str:
        return "container_iac"

    def is_available(self) -> bool:
        return shutil.which("trivy") is not None

    def get_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["trivy", "--version"],
                capture_output=True,
                text=True,
                timeout=_timeout({}),
            )
            if result.stdout.strip():
                return result.stdout.strip().splitlines()[0]
            return None
        except Exception:
            return None

    async def scan(
        self,
        workspace_dir: str,
        config: dict | None = None,
    ) -> list[dict]:
        cfg = config or {}
        mode = str(cfg.get("mode") or "config")
        if mode not in {"config", "fs", "image", "sbom"}:
            mode = "config"
        allow_db_update = _allow_scan_time_db_update(cfg)
        cache_dir = trivy_cache_dir()
        cmd = [
            "trivy",
            mode,
            "--format",
            "json",
            "--quiet",
            "--cache-dir",
            cache_dir,
        ]
        cmd.extend(_trivy_skip_update_flags(mode, allow_db_update))
        cmd.append(workspace_dir)

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_timeout(cfg),
            env=trivy_scan_env(
                cache_dir=cache_dir,
                allow_db_update=allow_db_update,
            ),
        )
        if result.returncode not in (0, 1):
            message = _bounded_message(result.stdout, result.stderr)
            status = get_trivy_db_status()
            diagnostic_code = _trivy_db_diagnostic_code(message, status)
            if diagnostic_code:
                raise TrivyDbDiagnosticError(
                    message,
                    diagnostic_code,
                    status,
                )
            raise RuntimeError(message)
        return self.parse_output(result.stdout)

    def parse_output(self, raw_output: str) -> list[dict]:
        try:
            data = json.loads(raw_output or "{}")
        except (json.JSONDecodeError, TypeError):
            return []
        if not isinstance(data, dict):
            return []

        findings: list[dict] = []
        for result in data.get("Results") or []:
            if not isinstance(result, dict):
                continue
            target = result.get("Target") or ""
            findings.extend(self._parse_misconfigurations(result, target))
            findings.extend(self._parse_vulnerabilities(result, target))
        return findings

    def _parse_misconfigurations(self, result: dict, target: str) -> list[dict]:
        findings: list[dict] = []
        for item in result.get("Misconfigurations") or []:
            if not isinstance(item, dict):
                continue
            meta = item.get("CauseMetadata") or {}
            rule_id = item.get("ID")
            findings.append(
                {
                    "source": "trivy",
                    "title": item.get("Title") or rule_id or "Trivy misconfiguration",
                    "severity": self._severity(item.get("Severity")),
                    "file_path": target,
                    "line_number": meta.get("StartLine") if isinstance(meta, dict) else None,
                    "description": item.get("Message") or item.get("Description") or "",
                    "recommendation": item.get("Resolution") or "",
                    "cwe_id": None,
                    "cve_id": item.get("VulnerabilityID"),
                    "package_name": item.get("PkgName"),
                    "package_version": item.get("InstalledVersion"),
                    "raw_json": json.dumps(
                        {"rule_id": rule_id, "raw": item},
                        ensure_ascii=False,
                    ),
                }
            )
        return findings

    def _parse_vulnerabilities(self, result: dict, target: str) -> list[dict]:
        findings: list[dict] = []
        for item in result.get("Vulnerabilities") or []:
            if not isinstance(item, dict):
                continue
            vuln_id = item.get("VulnerabilityID")
            package_name = item.get("PkgName")
            title = f"{vuln_id} in {package_name}" if vuln_id and package_name else vuln_id
            findings.append(
                {
                    "source": "trivy",
                    "title": title or "Trivy vulnerability",
                    "severity": self._severity(item.get("Severity")),
                    "file_path": target,
                    "line_number": None,
                    "description": item.get("Description") or "",
                    "recommendation": item.get("FixedVersion") or "",
                    "cwe_id": None,
                    "cve_id": vuln_id,
                    "package_name": package_name,
                    "package_version": item.get("InstalledVersion"),
                    "raw_json": json.dumps(
                        {"rule_id": vuln_id, "raw": item},
                        ensure_ascii=False,
                    ),
                }
            )
        return findings

    @staticmethod
    def _severity(value: str | None) -> str:
        return str(value or "UNKNOWN").upper()
