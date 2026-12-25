"""Semgrep SAST plugin."""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from time import monotonic
from pathlib import Path
from typing import Optional

from backend.core.redact import redact_command_args, redact_text
from backend.tools.base import ToolPlugin

logger = logging.getLogger(__name__)
_EMPTY_DOCKER_ARG = re.compile(rb"(?i)([ \t]*ARG[ \t]+[A-Za-z_][A-Za-z_0-9]*=)([ \t]*)")


def _parse_coverage(errors, workspace_dir):
    """Summarize source parsing diagnostics without exposing source excerpts."""
    root = Path(workspace_dir).resolve()
    count = 0
    locations = []
    for issue in errors if isinstance(errors, list) else []:
        if not isinstance(issue, dict):
            continue
        kind = issue.get("type")
        if isinstance(kind, list):
            kind = kind[0] if kind else ""
        if str(kind).lower() not in {"partialparsing", "parseerror", "syntax error", "lexicalerror"}:
            continue
        count += 1
        spans = issue.get("spans")
        for span in (spans if isinstance(spans, list) and spans else [issue]):
            if len(locations) == 20 or not isinstance(span, dict):
                break
            filename = span.get("file") or span.get("path") or issue.get("path")
            if not isinstance(filename, str) or not filename:
                continue
            try:
                relative = (root / filename).resolve().relative_to(root).as_posix()
            except (ValueError, OSError, RuntimeError):
                continue
            start, end = span.get("start"), span.get("end")
            first = start.get("line") if isinstance(start, dict) else None
            last = end.get("line") if isinstance(end, dict) else None
            locations.append({"file": relative, "line": first if type(first) is int else None,
                              "end_line": last if type(last) is int else None})
    return count, locations


def _recover_dockerfile_parsing(cmd, results, errors, workspace_dir, deadline):
    """Retry the known empty ARG parsing case in a temporary source copy."""
    if not isinstance(errors, list):
        return results, errors, []
    root = Path(workspace_dir).resolve()
    recovered = []
    for issue in list(errors):
        if len(recovered) == 3 or monotonic() >= deadline:
            break
        _, locations = _parse_coverage([issue], workspace_dir)
        if not locations:
            continue
        location = locations[0]
        path = root / location["file"]
        line = location["line"]
        if "dockerfile" not in path.name.lower() or not line or line < 1:
            continue
        try:
            if path.stat().st_size > 256 * 1024:
                continue
            with path.open("rb") as stream:
                source = stream.read(256 * 1024 + 1)
            if len(source) > 256 * 1024:
                continue
            lines = source.replace(b"\r\n", b"\n").split(b"\n")
            if line > len(lines) or not _EMPTY_DOCKER_ARG.fullmatch(lines[line - 1]):
                continue
            lines[line - 1] = _EMPTY_DOCKER_ARG.sub(rb'\1""\2', lines[line - 1], count=1)
            with tempfile.TemporaryDirectory(prefix="liansec-semgrep-dockerfile-") as folder:
                copy = Path(folder) / location["file"]
                copy.parent.mkdir(parents=True, exist_ok=True)
                copy.write_bytes(b"\n".join(lines))
                retry = subprocess.run([*cmd[:-1], location["file"]], cwd=folder, capture_output=True,
                                       text=True, timeout=max(0.01, deadline - monotonic()))
            retry_report = SemgrepPlugin._decode_report(retry.stdout)
            findings = retry_report.get("results")
            if retry.returncode or retry_report.get("errors") or not isinstance(findings, list):
                continue
            if not all(isinstance(item, dict) and item.get("path") == location["file"] for item in findings):
                continue
            results = [item for item in results if item.get("path") not in {location["file"], str(path)}] + findings
            errors.remove(issue)
            recovered.append(location["file"])
        except (OSError, ValueError, subprocess.TimeoutExpired):
            continue
    return results, errors, recovered


class SemgrepPlugin(ToolPlugin):

    def __init__(self):
        self.last_diagnostic: dict | None = None

    @property
    def name(self) -> str:
        return "semgrep"

    @property
    def tool_type(self) -> str:
        return "sast"

    def is_available(self) -> bool:
        return shutil.which("semgrep") is not None

    def get_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["semgrep", "--version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return result.stdout.strip()
        except Exception:
            return None

    # Fallback chain for rules directory
    BUNDLED_RULES_PATH = "/app/semgrep-rules"

    # Map project language to semgrep-rules sub-directories.
    # "generic" is always included alongside the language-specific dir.
    LANG_DIR_MAP = {
        "python": "python",
        "java": "java",
        "kotlin": "kotlin",
        "javascript": "javascript",
        "typescript": "javascript",  # TS rules live under javascript/
        "go": "go",
        "rust": "rust",
        "c": "c",
        "c++": "c",
        "solidity": "solidity",
        "terraform": "terraform",
        "dockerfile": "dockerfile",
        "swift": "swift",
        "csharp": "csharp",
        "php": "php",
        "html": "html",
    }

    def _resolve_rules_config(self, config: dict) -> list[str]:
        """Select installed language directories + generic, without network fallback."""
        from backend.services.source_languages import normalize_language
        rules_dir = config.get("rules_dir") or os.getenv("SEMGREP_RULES_DIR")
        if not rules_dir or not os.path.isdir(rules_dir):
            rules_dir = self.BUNDLED_RULES_PATH
        languages = config.get("languages") or [config.get("language")]
        languages = list(dict.fromkeys(normalize_language(lang) for lang in languages if lang))
        configs, missing = [], []
        for language in languages:
            directory = self.LANG_DIR_MAP.get(language)
            path = os.path.join(rules_dir, directory) if directory else None
            if path and os.path.isdir(path):
                if path not in configs:
                    configs.append(path)
            else:
                missing.append(language)
        generic = os.path.join(rules_dir, "generic")
        if os.path.isdir(generic):
            configs.append(generic)
        limited = [lang for lang in languages if lang in ("csharp", "php") and lang not in missing]
        self.rule_selection = {"requested_languages": languages,
                               "limited_language_rules": limited,
                               "missing_language_rules": missing,
                               "language_unknown": not languages,
                               "coverage_limited": bool(missing or limited) or not languages}
        return configs

    def _build_diagnostic(
        self,
        cmd: list[str],
        rules_configs: list[str],
        timeout: int,
        **extra,
    ) -> dict:
        payload = {
            **getattr(self, "rule_selection", {}),
            "command": redact_command_args(cmd),
            "config_paths": rules_configs,
            "timeout": timeout,
            "returncode": None,
            "raw_findings": 0,
            "parsed_findings": 0,
            "stderr_tail": "",
        }
        payload.update(extra)
        return payload

    async def scan(
        self,
        workspace_dir: str,
        config: dict | None = None,
    ) -> list[dict]:
        """Run semgrep scan and return standardized findings."""
        from backend.core.config import get_setting
        config = config or {}
        default_timeout = int(get_setting("semgrep_scan_timeout", "300"))
        timeout = config.get("timeout", default_timeout)

        rules_configs = self._resolve_rules_config(config)

        # The installed core has crashed with SIGSEGV under its automatic
        # 14-thread setting on this deployment. Keep the local scan single-job.
        cmd = ["semgrep", "--jobs", "1", "--json", "--quiet"]
        from backend.services.scan_artifacts import OUTPUT_NAMES
        for name in OUTPUT_NAMES:
            cmd.extend(['--exclude', 'output/' + name])
        for rc in rules_configs:
            cmd.extend(["--config", os.path.abspath(rc)])
        cmd.append(workspace_dir)

        if not rules_configs:
            self.last_diagnostic = self._build_diagnostic(cmd, [], timeout, failed=True,
                error="No installed local Semgrep rules; network fallback disabled")
            return []

        try:
            deadline = monotonic() + timeout
            self.last_diagnostic = self._build_diagnostic(
                cmd,
                rules_configs,
                timeout,
                status="started",
            )
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            report = self._decode_report(result.stdout)
            results = report.get("results")
            valid_report = isinstance(results, list) and all(isinstance(item, dict) for item in results)
            output_errors = report.get("errors")
            recovered = []
            if valid_report and result.returncode == 0:
                results, output_errors, recovered = _recover_dockerfile_parsing(
                    cmd, results, output_errors, workspace_dir, deadline,
                )
            findings = self._parse_results(results) if valid_report else []
            parsing_warnings, parsing_locations = _parse_coverage(output_errors, workspace_dir)
            error = None
            if not valid_report:
                error = "Semgrep did not return a valid JSON results report"
            elif result.returncode not in (0, 1) or (result.returncode == 1 and not results):
                error = f"Semgrep exited with code {result.returncode}"
            self.last_diagnostic = self._build_diagnostic(
                cmd,
                rules_configs,
                timeout,
                returncode=result.returncode,
                parsing_warning_count=parsing_warnings,
                parsing_locations=parsing_locations,
                recovered_dockerfiles=recovered,
                coverage_limited=bool(parsing_warnings) or self.rule_selection["coverage_limited"],
                output_errors=[redact_text(str(e))[:2000] for e in output_errors[:20]]
                if isinstance(output_errors, list) else [],
                failed=error is not None,
                raw_findings=len(results) if valid_report else 0,
                parsed_findings=len(findings),
                stderr_tail=redact_text((result.stderr or "")[-4000:]),
                **({"error": error} if error else {}),
            )
            return findings
        except subprocess.TimeoutExpired:
            logger.error(f"Semgrep timed out after {timeout}s")
            self.last_diagnostic = {
                **self._build_diagnostic(cmd, rules_configs, timeout),
                "timed_out": True,
            }
            return []
        except Exception as e:
            logger.error(f"Semgrep scan failed: {e}")
            self.last_diagnostic = {
                **self._build_diagnostic(cmd, rules_configs, timeout),
                "failed": True,
                "error": redact_text(str(e)),
            }
            return []

    @staticmethod
    def _decode_report(raw_output: str) -> dict:
        try:
            data = json.loads(raw_output)
        except (json.JSONDecodeError, TypeError):
            return {}
        return data if isinstance(data, dict) else {}

    def parse_output(self, raw_output: str) -> list[dict]:
        """Parse semgrep JSON output into standardized findings."""
        results = self._decode_report(raw_output).get("results")
        return self._parse_results(results) if isinstance(results, list) else []

    def _parse_results(self, results: list) -> list[dict]:
        findings = []
        for r in results:
            if not isinstance(r, dict):
                continue
            severity = self._map_severity(
                r.get("extra", {}).get("severity", ""),
            )
            cwe = self._extract_cwe(r)
            findings.append({
                "source": "semgrep",
                "title": r.get("check_id", ""),
                "severity": severity,
                "file_path": r.get("path", ""),
                "line_number": r.get("start", {}).get("line"),
                "description": r.get("extra", {}).get("message", ""),
                "recommendation": "",
                "cwe_id": cwe,
                "cve_id": None,
                "package_name": None,
                "raw_json": json.dumps(r),
            })

        return findings

    @staticmethod
    def _map_severity(sev: str) -> str:
        mapping = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
        return mapping.get(sev.upper(), sev.upper() or "MEDIUM")

    @staticmethod
    def _extract_cwe(result: dict) -> str | None:
        import re
        metadata = result.get("extra", {}).get("metadata", {})
        cwe = metadata.get("cwe", [])
        if isinstance(cwe, list) and cwe:
            raw = cwe[0] if isinstance(cwe[0], str) else str(cwe[0])
        elif isinstance(cwe, str):
            raw = cwe
        else:
            return None
        # Semgrep yields full strings like "CWE-78: Improper Neutralization".
        # Keep only the CWE-NNN identifier for ScanFinding.cwe_id (String(20)).
        m = re.search(r"CWE-\d+", raw)
        return m.group(0) if m else raw[:20]
