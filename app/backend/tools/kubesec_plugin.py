"""kubesec Kubernetes workload security plugin."""

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from backend.tools.base import ToolPlugin

_KUBERNETES_KINDS = (
    "apiVersion:",
    '"apiVersion"',
    "'apiVersion'",
)
_MANIFEST_SUFFIXES = {".yaml", ".yml", ".json"}
_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
}
def _timeout(config: dict | None) -> int:
    from backend.core.config import get_setting

    cfg = config or {}
    value = cfg.get("timeout") or get_setting("container_iac_tool_timeout_seconds", "300")
    try:
        timeout = int(value)
    except (TypeError, ValueError):
        timeout = 300
    return timeout if timeout > 0 else 300


def _max_manifests() -> int:
    from backend.core.config import get_setting

    try:
        value = int(get_setting("container_iac_kubesec_max_manifests", "500"))
    except (TypeError, ValueError):
        value = 500
    return value if value > 0 else 500


class KubesecPlugin(ToolPlugin):
    @property
    def name(self) -> str:
        return "kubesec"

    @property
    def tool_type(self) -> str:
        return "container_iac"

    def is_available(self) -> bool:
        return shutil.which("kubesec") is not None

    def get_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["kubesec", "version"],
                capture_output=True,
                text=True,
                timeout=_timeout({}),
            )
            output = result.stdout.strip() or result.stderr.strip()
            return output.splitlines()[0] if output else None
        except Exception:
            return None

    async def scan(self, workspace_dir: str, config: dict | None = None) -> list[dict]:
        findings: list[dict] = []
        timeout = _timeout(config)
        target_root = Path(workspace_dir).resolve()
        relative_root = target_root if target_root.is_dir() else target_root.parent
        for manifest_path in self._iter_manifest_targets(workspace_dir):
            cmd = ["kubesec", "scan", manifest_path]
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            parsed_findings = self.parse_output(result.stdout)
            if parsed_findings:
                try:
                    relative_path = Path(manifest_path).resolve().relative_to(
                        relative_root
                    ).as_posix()
                except (OSError, ValueError):
                    relative_path = Path(manifest_path).name
                for finding in parsed_findings:
                    finding["file_path"] = relative_path
                findings.extend(parsed_findings)
                continue
            if result.returncode not in (0, 1):
                message = result.stderr.strip() or result.stdout.strip() or "kubesec failed"
                raise RuntimeError(message)
        return findings

    def _iter_manifest_targets(self, target: str) -> list[str]:
        path = Path(target)
        if path.is_file() and not path.is_symlink():
            return [str(path)]
        if not path.is_dir():
            return []

        root = path.resolve()
        manifests: list[str] = []
        max_manifests = _max_manifests()
        for current, dirnames, filenames in os.walk(root):
            current_path = Path(current)
            if current_path.is_symlink():
                dirnames[:] = []
                continue

            dirnames[:] = sorted(
                dirname for dirname in dirnames
                if dirname not in _SKIP_DIRS
                and not (current_path / dirname).is_symlink()
            )

            for filename in sorted(filenames):
                candidate = current_path / filename
                if len(manifests) >= max_manifests:
                    return manifests
                if not self._is_manifest_candidate(candidate, root):
                    continue
                manifests.append(str(candidate))
        return sorted(manifests)

    def _is_manifest_candidate(self, path: Path, root: Path) -> bool:
        if path.suffix.lower() not in _MANIFEST_SUFFIXES or path.is_symlink():
            return False
        try:
            resolved = path.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            return False
        try:
            sample = path.read_text(errors="ignore")[:4096]
        except OSError:
            return False
        return any(token in sample for token in _KUBERNETES_KINDS)

    def parse_output(self, raw_output: str) -> list[dict]:
        try:
            data = json.loads(raw_output or "[]")
        except (json.JSONDecodeError, TypeError):
            return []

        items = data if isinstance(data, list) else [data]
        findings: list[dict] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            scoring = item.get("scoring") or {}
            if not isinstance(scoring, dict):
                continue
            for advice in scoring.get("critical") or []:
                finding = self._finding_from_advice(item, advice, "CRITICAL")
                if finding:
                    findings.append(finding)
        return findings

    def _finding_from_advice(
        self,
        item: dict,
        advice: dict,
        default_severity: str,
    ) -> dict | None:
        if not isinstance(advice, dict):
            return None
        rule_id = advice.get("id") or "kubesec"
        severity = default_severity if self._score(item) < 0 else "HIGH"
        return {
            "source": "kubesec",
            "title": f"Kubernetes workload risk: {rule_id}",
            "severity": severity,
            "file_path": item.get("fileName") or "",
            "line_number": None,
            "description": advice.get("reason") or "",
            "recommendation": "Harden the Kubernetes workload security context.",
            "cwe_id": None,
            "cve_id": None,
            "package_name": None,
            "raw_json": json.dumps(
                {
                    "rule_id": rule_id,
                    "resource": item.get("object"),
                    "raw": advice,
                },
                ensure_ascii=False,
            ),
        }

    @staticmethod
    def _score(item: dict) -> int:
        try:
            return int(item.get("score", 0))
        except (TypeError, ValueError):
            return 0
