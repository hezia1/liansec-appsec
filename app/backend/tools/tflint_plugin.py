"""TFLint Terraform security and quality plugin."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from backend.tools.base import ToolPlugin


_SKIPPED_DIRS = {".git", ".terraform", "node_modules", "venv", ".venv"}
_RISKY_KEYWORDS = {
    "admin",
    "credential",
    "egress",
    "iam",
    "ingress",
    "password",
    "privilege",
    "public",
    "secret",
    "security",
    "wildcard",
}


def _timeout(config: dict | None) -> int:
    from backend.core.config import get_setting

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


class TFLintPlugin(ToolPlugin):
    @property
    def name(self) -> str:
        return "tflint"

    @property
    def tool_type(self) -> str:
        return "container_iac"

    def is_available(self) -> bool:
        return shutil.which("tflint") is not None

    def get_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["tflint", "--version"],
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
        return self.scan_sync(workspace_dir, config)

    def scan_sync(
        self,
        workspace_dir: str,
        config: dict | None = None,
    ) -> list[dict]:
        cfg = config or {}
        findings: list[dict] = []
        target_paths = cfg.get("target_paths")
        workspace = Path(workspace_dir).resolve()
        for root in self._terraform_roots(workspace_dir, target_paths):
            chdir = self._root_prefix(str(workspace), str(root)) or "."
            result = subprocess.run(
                [
                    "tflint",
                    "--format",
                    "json",
                    "--no-color",
                    "--chdir",
                    chdir,
                ],
                cwd=str(workspace),
                capture_output=True,
                text=True,
                timeout=_timeout(cfg),
            )
            if result.returncode not in (0, 2):
                message = (
                    result.stderr.strip()
                    or result.stdout.strip()
                    or "tflint failed"
                )
                raise RuntimeError(message)
            parsed = self.parse_output(result.stdout)
            findings.extend(
                self._prefix_findings(parsed, str(workspace), str(root))
            )
        return findings

    def parse_output(self, raw_output: str) -> list[dict]:
        try:
            data = json.loads(raw_output or "{}")
        except (json.JSONDecodeError, TypeError):
            return []
        if not isinstance(data, dict):
            return []

        findings: list[dict] = []
        for issue in data.get("issues") or []:
            if not isinstance(issue, dict):
                continue
            rule = issue.get("rule") or {}
            if not isinstance(rule, dict):
                rule = {}
            rule_id = rule.get("name") or issue.get("rule_name")
            message = issue.get("message") or ""
            issue_range = issue.get("range") or {}
            if not isinstance(issue_range, dict):
                issue_range = {}
            start = issue_range.get("start") or {}
            if not isinstance(start, dict):
                start = {}
            file_path = str(issue_range.get("filename") or "").lstrip("/")
            line_number = start.get("line")
            resource = self._resource(file_path, line_number)

            findings.append(
                {
                    "source": "tflint",
                    "title": rule_id or "TFLint finding",
                    "severity": self._severity(rule_id, message),
                    "file_path": file_path,
                    "line_number": line_number,
                    "description": message,
                    "recommendation": issue.get("link") or "",
                    "cwe_id": None,
                    "cve_id": None,
                    "package_name": None,
                    "raw_json": json.dumps(
                        {
                            "rule_id": rule_id,
                            "resource": resource,
                            "raw": issue,
                        },
                        ensure_ascii=False,
                    ),
                }
            )
        return findings

    def _prefix_findings(
        self,
        findings: list[dict],
        workspace_dir: str,
        terraform_root: str,
    ) -> list[dict]:
        prefix = self._root_prefix(workspace_dir, terraform_root)
        if not prefix:
            return findings

        prefixed = []
        for finding in findings:
            item = dict(finding)
            item["file_path"] = self._normalize_finding_path(
                workspace_dir,
                terraform_root,
                prefix,
                item.get("file_path"),
            )
            item["raw_json"] = self._prefix_raw_resource(
                item.get("raw_json"),
                prefix,
                file_path=item["file_path"],
            )
            prefixed.append(item)
        return prefixed

    def _terraform_roots(
        self,
        workspace_dir: str,
        target_paths: list[str] | None,
    ) -> list[Path]:
        workspace = Path(workspace_dir).resolve()
        roots: set[Path] = set()
        targets = self._target_list(target_paths)

        if targets:
            for target_path in targets:
                root = self._target_root(workspace, target_path)
                if root is not None:
                    roots.add(root)
            return sorted(roots, key=lambda path: path.as_posix())

        for current, dirs, files in os.walk(workspace):
            dirs[:] = [
                name
                for name in dirs
                if name not in _SKIPPED_DIRS
                and not (Path(current) / name).is_symlink()
            ]
            if any(
                self._is_valid_tf_file(workspace, Path(current) / name)
                for name in files
            ):
                roots.add(Path(current).resolve())

        return sorted(roots, key=lambda path: path.as_posix())

    def _target_root(self, workspace: Path, target_path: str) -> Path | None:
        clean_path = str(target_path or "").strip().strip("/")
        if not clean_path:
            return None
        candidate = workspace / clean_path
        if candidate.is_symlink():
            return None
        path = candidate.resolve()
        if not self._is_within_workspace(workspace, path):
            return None
        if self._is_valid_tf_file(workspace, candidate):
            return path.parent
        if path.is_dir():
            if any(
                self._is_valid_tf_file(workspace, child)
                for child in path.iterdir()
            ):
                return path
        return None

    @staticmethod
    def _target_list(target_paths: list[str] | str | None) -> list[str]:
        if target_paths is None:
            return []
        if isinstance(target_paths, str):
            return [target_paths]
        return list(target_paths)

    def _is_valid_tf_file(self, workspace: Path, path: Path) -> bool:
        if path.suffix != ".tf" or path.is_symlink():
            return False
        try:
            resolved = path.resolve()
        except OSError:
            return False
        return (
            self._is_within_workspace(workspace, resolved)
            and resolved.is_file()
        )

    @staticmethod
    def _is_within_workspace(workspace: Path, path: Path) -> bool:
        try:
            path.relative_to(workspace)
        except ValueError:
            return False
        return True

    @staticmethod
    def _severity(rule_id: str | None, message: str | None) -> str:
        haystack = f"{rule_id or ''} {message or ''}".lower()
        if any(keyword in haystack for keyword in _RISKY_KEYWORDS):
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _resource(file_path: str, line_number) -> str:
        if line_number:
            return f"{file_path}:{line_number}"
        return file_path

    @staticmethod
    def _root_prefix(workspace_dir: str, terraform_root: str) -> str:
        try:
            prefix = Path(terraform_root).resolve().relative_to(
                Path(workspace_dir).resolve()
            )
        except ValueError:
            return ""
        value = prefix.as_posix()
        return "" if value == "." else value

    @staticmethod
    def _join_rel(prefix: str, path) -> str:
        value = str(path or "").replace("\\", "/").lstrip("/")
        if not value:
            return prefix
        if value == prefix or value.startswith(f"{prefix}/"):
            return value
        return f"{prefix}/{value}"

    def _normalize_finding_path(
        self,
        workspace_dir: str,
        terraform_root: str,
        prefix: str,
        path,
    ) -> str:
        raw = str(path or "").replace("\\", "/").strip()
        if not raw:
            return prefix
        workspace = Path(workspace_dir).resolve()
        root = Path(terraform_root).resolve()
        candidates: list[Path] = []
        raw_path = Path(raw)
        if raw_path.is_absolute():
            candidates.append(raw_path)
        else:
            candidates.extend([root / raw, workspace / raw])
        for candidate in candidates:
            try:
                resolved = candidate.resolve(strict=False)
                if not resolved.exists():
                    continue
                return resolved.relative_to(workspace).as_posix()
            except ValueError:
                continue
        basename_candidate = root / Path(raw).name
        try:
            resolved = basename_candidate.resolve(strict=False)
            if resolved.exists():
                return resolved.relative_to(workspace).as_posix()
        except ValueError:
            pass
        return self._join_rel(prefix, raw)

    def _prefix_raw_resource(
        self,
        raw_json,
        prefix: str,
        *,
        file_path: str | None = None,
    ) -> str:
        try:
            raw = json.loads(raw_json or "{}")
        except (json.JSONDecodeError, TypeError):
            return raw_json or "{}"
        resource = raw.get("resource")
        if isinstance(resource, str) and resource:
            if ":" in resource and file_path:
                _, suffix = resource.rsplit(":", 1)
                if suffix.isdigit():
                    raw["resource"] = f"{file_path}:{suffix}"
                else:
                    raw["resource"] = self._join_rel(prefix, resource)
            elif file_path:
                raw["resource"] = file_path
            else:
                raw["resource"] = self._join_rel(prefix, resource)
        return json.dumps(raw, ensure_ascii=False)


TflintPlugin = TFLintPlugin
