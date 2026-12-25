"""Grype vulnerability scanner plugin."""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Optional

from backend.tools.process_settings import (
    _bounded_int,
    _setting_int,
    _subprocess_diagnostic,
)
from backend.core.redact import redact_command_args, redact_text
from backend.services.vuln_id_extraction import extract_grype_ids
from backend.tools.base import ToolPlugin

logger = logging.getLogger(__name__)


def _cleanup_stale_grype_download_dirs(db_dir: str | None = None) -> int:
    """Remove stale Grype DB download temp directories from the cache root."""
    db_dir = db_dir or os.getenv("GRYPE_DB_CACHE_DIR")
    if not db_dir:
        return 0

    db_dir = os.path.abspath(db_dir)
    if not os.path.isdir(db_dir):
        return 0

    retention_days = _setting_int(
        "grype_db_download_retention_days",
        "1",
        minimum=1,
        maximum=365,
    )
    cutoff = time.time() - (retention_days * 24 * 60 * 60)
    removed = 0
    for name in os.listdir(db_dir):
        if not re.fullmatch(r"grype-db-download\d+", name):
            continue
        path = os.path.join(db_dir, name)
        if not os.path.isdir(path):
            continue
        try:
            if os.path.getmtime(path) <= cutoff:
                shutil.rmtree(path)
                removed += 1
        except OSError as exc:
            logger.warning("Failed to remove stale Grype DB temp dir %s: %s", path, exc)
    if removed:
        logger.info("Removed %d stale Grype DB download temp dirs from %s", removed, db_dir)
    return removed


class GrypePlugin(ToolPlugin):

    def __init__(self):
        self.last_diagnostic: dict = {}

    @property
    def name(self) -> str:
        return "grype"

    @property
    def tool_type(self) -> str:
        return "sca"

    def is_available(self) -> bool:
        return shutil.which("grype") is not None

    def get_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["grype", "version"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            return result.stdout.strip().split("\n")[0]
        except Exception:
            return None

    def _get_db_env(self, *, allow_auto_update: bool = False) -> dict:
        """Return Grype env with the shared DB cache and controlled updates."""
        env = dict(os.environ)
        db_dir = os.getenv("GRYPE_DB_CACHE_DIR")
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
            env["GRYPE_DB_CACHE_DIR"] = db_dir
        if not allow_auto_update:
            env["GRYPE_DB_AUTO_UPDATE"] = "false"
        return env

    def update_db(self, timeout: int | None = None) -> tuple[bool, str]:
        """Update the grype vulnerability database.

        Returns (success, message).
        """
        timeout = timeout or _setting_int("grype_scan_timeout", "600")
        env: dict | None = None
        try:
            env = self._get_db_env(allow_auto_update=True)
            result = subprocess.run(
                ["grype", "db", "update"],
                capture_output=True, text=True, timeout=timeout, env=env,
            )
            output = (result.stdout + result.stderr).strip()
            if result.returncode == 0:
                logger.info(f"Grype DB updated: {output[:200]}")
                self._cleanup_old_db_downloads()
                return True, output[:500]
            else:
                logger.error(f"Grype DB update failed: {output[:500]}")
                return False, output[:500]
        except subprocess.TimeoutExpired:
            return False, f"Timeout after {timeout}s"
        except Exception as e:
            return False, str(e)
        finally:
            _cleanup_stale_grype_download_dirs(
                env.get("GRYPE_DB_CACHE_DIR") if env else None
            )

    def _cleanup_old_db_downloads(self):
        """Remove old grype-db-download* cache files, keeping only the latest."""
        db_dir = os.getenv("GRYPE_DB_CACHE_DIR")
        if not db_dir or not os.path.isdir(db_dir):
            return
        try:
            downloads = sorted(
                [f for f in os.listdir(db_dir) if f.startswith("grype-db-download")],
                key=lambda f: os.path.getmtime(os.path.join(db_dir, f)),
                reverse=True,
            )
            if len(downloads) <= 1:
                return
            total = 0
            for old in downloads[1:]:
                path = os.path.join(db_dir, old)
                if os.path.isdir(path):
                    for dirpath, _, filenames in os.walk(path):
                        for fname in filenames:
                            try:
                                total += os.path.getsize(os.path.join(dirpath, fname))
                            except OSError:
                                pass
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    try:
                        total += os.path.getsize(path)
                    except OSError:
                        pass
                    os.remove(path)
                logger.info("Removed old grype db cache: %s", old)
            logger.info("Cleaned %d old grype db downloads (~%d MB)", len(downloads) - 1, total // 1048576)
        except Exception as e:
            logger.warning("Failed to clean old grype db downloads: %s", e)

    def get_db_status(self) -> dict:
        """Get grype DB status (age, location) with structured fields."""
        try:
            env = self._get_db_env()
            result = subprocess.run(
                ["grype", "db", "status"],
                capture_output=True,
                text=True,
                timeout=30,
                env=env,
            )
            raw = result.stdout.strip()
            status = {"available": True, "status": raw}

            # Parse structured fields from grype db status output
            from datetime import datetime, timezone
            for line in raw.splitlines():
                if ":" in line:
                    key, val = line.split(":", 1)
                    key = key.strip().lower()
                    val = val.strip()
                    if key == "built":
                        status["built"] = val
                        try:
                            built_dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
                            age = datetime.now(timezone.utc) - built_dt
                            status["age_days"] = age.days
                        except (ValueError, TypeError):
                            pass
                    elif key == "schema":
                        status["schema"] = val
                    elif key == "path":
                        status["path"] = val

            # Network requirements for production environments
            status["network_requirements"] = {
                "urls": [
                    "https://toolbox-data.anchore.io",
                    "https://grype.anchore.io",
                ],
                "protocol": "HTTPS (port 443)",
                "note": "Grype downloads vulnerability DB from Anchore. "
                        "If behind a proxy, set HTTPS_PROXY env var. "
                        "For air-gapped environments, manually download DB "
                        "and set GRYPE_DB_CACHE_DIR.",
            }
            return status
        except Exception as e:
            return {"available": False, "error": str(e)}

    async def scan(self, workspace_dir: str, config: dict | None = None) -> list[dict]:
        """Run grype vulnerability scan."""
        config = config or {}
        self.last_diagnostic = {}
        default_timeout = _setting_int("grype_scan_timeout", "600")
        timeout = _bounded_int(
            config.get("timeout", default_timeout),
            str(default_timeout),
        )
        sbom_path = config.get("sbom_path")
        cmd: list[str] = []

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as tmp:
            report_path = tmp.name

        try:
            if sbom_path:
                cmd = ["grype", f"sbom:{sbom_path}", "-o", f"json={report_path}"]
            else:
                cmd = ["grype", f"dir:{workspace_dir}", "-o", f"json={report_path}"]

            env = self._get_db_env()
            logger.debug(f"Grype cmd: {cmd} timeout={timeout}s")
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
            self.last_diagnostic = _subprocess_diagnostic(
                cmd,
                timeout,
                proc,
            )

            if proc.returncode != 0:
                logger.error(f"Grype exited {proc.returncode}: {proc.stderr[:500]}")
            if proc.stderr:
                for line in proc.stderr.strip().splitlines():
                    logger.debug(f"Grype stderr: {line}")

            if not os.path.isfile(report_path) or os.path.getsize(report_path) == 0:
                logger.warning(f"Grype report empty or missing: {report_path}")
                self._write_grype_debug(config, cmd, proc, report_path, 0, timeout)
                return []

            with open(report_path, "r") as f:
                raw = f.read()
            findings = self.parse_output(raw)
            self._write_grype_debug(
                config,
                cmd,
                proc,
                report_path,
                len(findings),
                timeout,
                raw_size=len(raw),
            )
            return findings
        except subprocess.TimeoutExpired as e:
            logger.error(f"Grype timed out after {timeout}s")
            self.last_diagnostic = _subprocess_diagnostic(
                cmd,
                timeout,
                stdout=e.stdout,
                stderr=e.stderr,
                timed_out=True,
            )
            self._write_grype_debug(config, cmd, None, report_path, 0, timeout, timed_out=True)
            return []
        except Exception as e:
            logger.error(f"Grype scan failed: {e}")
            self.last_diagnostic = {
                "command": redact_command_args(cmd),
                "timeout": timeout,
                "return_code": None,
                "stdout_length": 0,
                "stderr_length": 0,
                "stderr_tail": redact_text(str(e)),
                "timed_out": False,
                "failed": True,
            }
            return []
        finally:
            try:
                os.unlink(report_path)
            except OSError:
                pass

    @staticmethod
    def _write_grype_debug(config, cmd, proc, report_path, findings_count, timeout,
                           raw_size=0, timed_out=False):
        """Write debug info to the SCA debug file."""
        project_name = (config or {}).get("project_name", "unknown")
        debug_path = os.path.join("/app/data", f"debug_sca_{project_name}.txt")
        lines = [
            f"cmd: {redact_text(' '.join(cmd))}",
            f"timeout: {timeout}s",
            f"timed_out: {timed_out}",
        ]
        if proc:
            lines.extend([
                f"returncode: {proc.returncode}",
                f"stderr_len: {len(proc.stderr)}",
            ])
            if proc.stderr:
                lines.append(f"stderr:\n{redact_text(proc.stderr[:2000])}")
        lines.extend([
            f"report_size: {raw_size} bytes",
            f"findings_parsed: {findings_count}",
        ])
        # Count by severity
        try:
            if os.path.isfile(report_path) and os.path.getsize(report_path) > 0:
                with open(report_path, "r") as f:
                    data = json.load(f)
                matches = data.get("matches", [])
                sev_counts: dict[str, int] = {}
                for m in matches:
                    sev = (m.get("vulnerability", {}).get("severity") or "UNKNOWN").upper()
                    sev_counts[sev] = sev_counts.get(sev, 0) + 1
                lines.append(f"by_severity: {json.dumps(sev_counts)}")
                # DB status
                db_info = data.get("descriptor", {}).get("db", {})
                if db_info:
                    lines.append(f"grype_db: built={db_info.get('built','?')} schema={db_info.get('schemaVersion','?')}")
        except Exception:
            pass
        try:
            with open(debug_path, "a") as f:
                import datetime
                f.write(f"\n{'='*60}\n[GRYPE_SCAN] {datetime.datetime.utcnow().isoformat()}\n{'='*60}\n")
                f.write("\n".join(lines))
                f.write("\n")
        except Exception:
            pass

    def parse_output(self, raw_output: str) -> list[dict]:
        """Parse grype JSON output into standardized findings."""
        findings = []
        try:
            data = json.loads(raw_output)
        except (json.JSONDecodeError, TypeError):
            return findings

        for match in data.get("matches", []):
            vuln = match.get("vulnerability", {})
            artifact = match.get("artifact", {})
            fix_versions = vuln.get("fix", {}).get("versions", [])
            fix_str = f" (fix: {', '.join(fix_versions)})" if fix_versions else ""

            # PR-AB: grype's primary id is often the ecosystem advisory
            # (``GHSA-*``/``OSV-*``/``RUSTSEC-*``) rather than a CVE. Split
            # the identifiers so the UI can show the human-recognizable CVE
            # on the main list while preserving the advisory as a secondary.
            # PR-AB-fix: pass the full `match` dict because grype places
            # `relatedVulnerabilities` at the match level, not nested inside
            # the vulnerability sub-dict.
            cve_id, advisory_id = extract_grype_ids(match)

            findings.append({
                "source": "grype",
                "title": f"{vuln.get('id', '')} in {artifact.get('name', '')}",
                "severity": (vuln.get("severity") or "UNKNOWN").upper(),
                "file_path": "",
                "line_number": None,
                "description": vuln.get("description", ""),
                "recommendation": f"Update {artifact.get('name', '')} to fix {vuln.get('id', '')}{fix_str}",
                "cwe_id": None,
                "cve_id": cve_id or "",
                "advisory_id": advisory_id,
                "package_name": artifact.get("name", ""),
                "package_version": artifact.get("version", ""),
                "raw_json": json.dumps(match),
            })

        return findings
