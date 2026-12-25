"""Artifact extraction: download, unzip, parse targets into scannable workspace."""

import hashlib
import json
import logging
import os
import re
import shlex
import subprocess
import tarfile
import tempfile
import zipfile
from typing import Any
from urllib.parse import urlparse

import httpx
import yaml

from backend.core.config import get_setting
from backend.agent_scan.source_scope import (
    resolve_effective_workspace,
    validate_source_subdir_allowed_for_source_type,
)
from backend.services.credential_resolver import ensure_remote_host_safe

logger = logging.getLogger(__name__)

SCANNABLE_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".mjs",
    ".cjs",
    ".mts",
    ".cts",
    ".sh",
    ".bash",
    ".zsh",
    ".md",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".sol",
    ".php",
    ".rb",
    ".pl",
    ".go",
    ".rs",
    ".java",
}

SKIP_DIRS = {"node_modules", "__pycache__", ".git", ".venv", "venv", "dist", "build"}

MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB
COMMAND_ERROR_TAIL_BYTES = 4000


def _host_has_label(host: str, label: str) -> bool:
    return label in [part for part in host.lower().rstrip(".").split(".") if part]


def _host_from_configured_url(value: str) -> str:
    parsed = urlparse(str(value or "").strip())
    return (parsed.hostname or "").lower().rstrip(".")


class ArtifactExtractor:
    """Extract and prepare scan targets for analysis."""

    def extract(
        self,
        source_type: str,
        source_value: str,
        workspace_dir: str,
        credential_profile: dict | None = None,
        git_ref: str | None = None,
        source_subdir: str | None = None,
        credential_db: Any | None = None,
        credential_owner_user_id: int | None = None,
    ) -> dict[str, Any]:
        """Extract target to workspace. Returns metadata dict."""
        validate_source_subdir_allowed_for_source_type(
            source_type,
            source_subdir,
        )
        if source_type == "source_code":
            artifact = self.extract_source_code(source_value, workspace_dir)
            source_label = self._source_label(source_type, source_value, git_ref)
            return self.apply_source_scope(
                artifact,
                workspace_dir,
                source_subdir,
                source_label=source_label,
            )
        elif source_type == "url":
            return self.extract_url(
                source_value,
                workspace_dir,
                credential_profile,
                git_ref=git_ref,
                source_subdir=source_subdir,
                credential_db=credential_db,
                credential_owner_user_id=credential_owner_user_id,
            )
        elif source_type == "archive":
            return self.extract_archive(
                source_value,
                workspace_dir,
                source_subdir=source_subdir,
            )
        elif source_type == "mcp_address":
            artifact = self.extract_mcp_address(source_value, workspace_dir)
            source_label = self._source_label(source_type, source_value, git_ref)
            return self.apply_source_scope(
                artifact,
                workspace_dir,
                source_subdir,
                source_label=source_label,
            )
        elif source_type == "mcp_config":
            artifact = self.extract_mcp_config(source_value, workspace_dir)
            source_label = self._source_label(source_type, source_value, git_ref)
            return self.apply_source_scope(
                artifact,
                workspace_dir,
                source_subdir,
                source_label=source_label,
            )
        else:
            raise ValueError(f"Unsupported source_type: {source_type}")

    def extract_source_code(self, code: str, workspace_dir: str) -> dict:
        """Write pasted source code to workspace."""
        manifest = self._parse_frontmatter(code)
        ext = self._guess_extension(code)
        # Skill files (YAML frontmatter with name/description) → save as SKILL.md
        # so Claude Code auto-loads them from ~/.claude/skills/
        if manifest.get("name") and ext == ".md":
            filename = "SKILL.md"
        else:
            filename = f"source{ext}"
        entry_file = os.path.join(workspace_dir, filename)
        with open(entry_file, "w") as f:
            f.write(code)
        return {
            "entry_file": entry_file,
            "file_count": 1,
            "manifest": manifest,
            "source_hash": hashlib.sha256(code.encode()).hexdigest(),
        }

    def extract_url(
        self,
        url: str,
        workspace_dir: str,
        credential_profile: dict | None = None,
        *,
        git_ref: str | None = None,
        source_subdir: str | None = None,
        credential_db: Any | None = None,
        credential_owner_user_id: int | None = None,
    ) -> dict:
        """Clone git repo or download file from URL."""
        clone_timeout = int(get_setting("agent_scan_clone_timeout", "120"))
        download_timeout = int(get_setting("agent_scan_download_timeout", "60"))

        settings_credential_profile = (
            self._settings_git_https_profile(url)
            if credential_profile is None
            else None
        )

        if self._is_git_url(url) or self._is_git_https_url(
            url, credential_profile or settings_credential_profile
        ):
            self._reject_url_userinfo(url)
            ensure_remote_host_safe(url)
            if credential_profile is None:
                credential_profile = settings_credential_profile
            self._ensure_profile_host_allowed(url, credential_profile, is_git=True)
            self._ensure_encrypted_credential_transport(url, credential_profile)
            with tempfile.TemporaryDirectory() as credential_dir:
                env = self._git_env_for_profile(
                    credential_profile,
                    credential_dir,
                    url=url,
                    credential_db=credential_db,
                    credential_owner_user_id=credential_owner_user_id,
                )
                kwargs: dict[str, Any] = {}
                if env is not None:
                    kwargs["env"] = env
                command = ["git", "clone", "--depth", "1"]
                if git_ref:
                    command.extend(["--branch", git_ref])
                command.extend([url, workspace_dir])
                self._run_checked_command(
                    command,
                    timeout=clone_timeout,
                    failure_label="git clone failed",
                    diagnostic_context=self._git_command_context(url, env, git_ref),
                    **kwargs,
                )
        else:
            dest = os.path.join(workspace_dir, "download")
            ensure_remote_host_safe(url)
            self._ensure_profile_host_allowed(url, credential_profile, is_git=False)
            self._ensure_encrypted_credential_transport(url, credential_profile)
            if credential_profile and credential_profile.get("kind") == "http_header":
                self._download_with_httpx(
                    url,
                    dest,
                    credential_profile,
                    download_timeout,
                )
            else:
                self._run_checked_command(
                    [
                        "curl",
                        "-fsSL",
                        "--max-time",
                        str(download_timeout),
                        "-o",
                        dest,
                        url,
                    ],
                    timeout=download_timeout,
                    failure_label="URL download failed",
                )
            if self._is_archive(dest):
                from backend.agent_scan.archive_inspector import (
                    extract_archive_safely,
                )

                extract_archive_safely(dest, workspace_dir)
                artifact = self._scan_workspace(workspace_dir)
                return self.apply_source_scope(
                    artifact,
                    workspace_dir,
                    source_subdir,
                    source_label=self._source_label("url", url, git_ref),
                )
            artifact = self._scan_workspace(workspace_dir)
            if not artifact.get("file_count"):
                raise RuntimeError(
                    "Downloaded URL produced no scannable files. "
                    "If this is a Git repository, configure a Git credential "
                    "profile or GitLab/GitHub base URL so Agent Scan can clone "
                    "it instead of "
                    "downloading an HTML page."
                )
            return self.apply_source_scope(
                artifact,
                workspace_dir,
                source_subdir,
                source_label=self._source_label("url", url, git_ref),
            )
        artifact = self._scan_workspace(workspace_dir)
        return self.apply_source_scope(
            artifact,
            workspace_dir,
            source_subdir,
            source_label=self._source_label("url", url, git_ref),
        )

    def extract_archive(
        self,
        archive_path: str,
        workspace_dir: str,
        *,
        source_subdir: str | None = None,
    ) -> dict:
        """Extract zip/tar archive to workspace."""
        from backend.agent_scan.archive_inspector import extract_archive_safely

        extract_archive_safely(archive_path, workspace_dir)
        artifact = self._scan_workspace(workspace_dir)
        return self.apply_source_scope(
            artifact,
            workspace_dir,
            source_subdir,
            source_label=self._source_label("archive", archive_path),
        )

    def extract_mcp_address(self, address: str, workspace_dir: str) -> dict:
        """Parse MCP address (npx command, URL, etc.)."""
        manifest = {"mcp_address": address}
        meta_file = os.path.join(workspace_dir, "mcp_config.json")
        with open(meta_file, "w") as f:
            json.dump(manifest, f)
        return {
            "entry_file": meta_file,
            "file_count": 1,
            "manifest": manifest,
            "source_hash": hashlib.sha256(address.encode()).hexdigest(),
        }

    def extract_mcp_config(self, config_json: str, workspace_dir: str) -> dict:
        """Write an MCP config template marker to the scan workspace."""
        meta_file = os.path.join(workspace_dir, "mcp_config_template.json")
        with open(meta_file, "w") as f:
            f.write(config_json)
        return {
            "entry_file": meta_file,
            "file_count": 1,
            "manifest": {"mcp_config": True},
            "source_hash": hashlib.sha256(config_json.encode()).hexdigest(),
        }

    def is_scannable(self, file_path: str) -> bool:
        """Check if a file should be scanned."""
        parts = file_path.replace("\\", "/").split("/")
        if any(d in SKIP_DIRS for d in parts):
            return False
        _, ext = os.path.splitext(file_path)
        return ext.lower() in SCANNABLE_EXTENSIONS

    def collect_files(self, workspace_dir: str) -> list[str]:
        """Collect all scannable files from workspace."""
        files = []
        for root, dirs, filenames in os.walk(workspace_dir):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fn in filenames:
                full_path = os.path.join(root, fn)
                rel_path = os.path.relpath(full_path, workspace_dir)
                if self.is_scannable(rel_path):
                    files.append(full_path)
        return files

    def _scan_workspace(self, workspace_dir: str) -> dict:
        files = self.collect_files(workspace_dir)
        manifest = self._find_manifest(workspace_dir)
        content_hash = self._compute_dir_hash(files)
        return {
            "entry_file": files[0] if files else None,
            "file_count": len(files),
            "manifest": manifest,
            "source_hash": content_hash,
        }

    def _source_label(
        self,
        source_type: str,
        source_value: str,
        git_ref: str | None = None,
    ) -> str:
        from backend.agent_scan.source_labels import (
            build_effective_source_label,
        )

        return build_effective_source_label(
            source_type=source_type,
            source_value=source_value,
            git_ref=git_ref,
            source_subdir=None,
        )

    def apply_source_scope(
        self,
        artifact: dict[str, Any],
        source_root: str,
        source_subdir: str | None,
        *,
        source_label: str,
    ) -> dict[str, Any]:
        scope = resolve_effective_workspace(
            source_root,
            source_subdir,
            source_label=source_label,
        )
        if scope.effective_root == scope.source_root:
            scoped = dict(artifact)
        else:
            scoped = self._scan_workspace(scope.effective_root)
            scoped["original_source_hash"] = artifact.get("source_hash")
            scoped["original_file_count"] = artifact.get("file_count")
        scoped["source_root"] = scope.source_root
        scoped["effective_workspace_dir"] = scope.effective_root
        scoped["source_subdir"] = scope.source_subdir
        scoped["effective_source_label"] = scope.effective_source_label
        return scoped

    def _find_manifest(self, workspace_dir: str) -> dict:
        """Find and parse manifest file (package.json, SKILL.md, manifest.json)."""
        for name in ["package.json", "manifest.json", "SKILL.md", "pyproject.toml"]:
            path = os.path.join(workspace_dir, name)
            if os.path.isfile(path):
                try:
                    with open(path, encoding="utf-8") as f:
                        content = f.read()
                except (OSError, UnicodeDecodeError):
                    continue
                if name.endswith(".json"):
                    try:
                        return json.loads(content)
                    except json.JSONDecodeError:
                        pass
                elif name == "SKILL.md":
                    return self._parse_frontmatter(content)
        return {}

    def _parse_frontmatter(self, content: str) -> dict:
        """Parse YAML frontmatter from markdown."""
        match = re.match(r"^---\s*\n(.*?)\n---", content, re.DOTALL)
        if match:
            try:
                return yaml.safe_load(match.group(1)) or {}
            except yaml.YAMLError:
                pass
        return {}

    def _guess_extension(self, code: str) -> str:
        if code.startswith("---"):
            return ".md"
        if re.match(r"^#![^\r\n]*\b(?:sh|bash|zsh)\b", code):
            return ".sh"
        if "def " in code or "import " in code:
            return ".py"
        if "function " in code or "const " in code or "=>" in code:
            return ".js"
        return ".txt"

    def _is_archive(self, path: str) -> bool:
        return zipfile.is_zipfile(path) or tarfile.is_tarfile(path)

    def _is_git_url(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme in {"git", "ssh"}:
            return True
        if self._host_from_ssh_url(url):
            return True
        if parsed.scheme in {"http", "https"}:
            host = (parsed.hostname or "").lower()
            return (
                url.endswith(".git")
                or _host_has_label(host, "github")
                or _host_has_label(host, "gitlab")
                or host in {"bitbucket.org"}
            )
        return False

    def _is_git_https_url(
        self,
        url: str,
        credential_profile: dict | None,
    ) -> bool:
        parsed = urlparse(url)
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and credential_profile is not None
            and credential_profile.get("kind") == "git_https"
        )

    def _host_from_http_url(self, url: str) -> str:
        from backend.services.credential_resolver import host_from_url

        return host_from_url(url)

    def _host_from_ssh_url(self, url: str) -> str:
        if "://" in url:
            if urlparse(url).scheme not in {"git", "ssh"}:
                return ""
            from backend.services.credential_resolver import host_from_url

            return host_from_url(url)
        match = re.match(r"^[^@\s]+@([^:\s]+):.+", url)
        return match.group(1).lower() if match else ""

    def _host_from_git_url(self, url: str) -> str:
        return self._host_from_ssh_url(url) or self._host_from_http_url(url)

    def _ensure_profile_host_allowed(
        self,
        url: str,
        credential_profile: dict | None,
        *,
        is_git: bool,
    ) -> None:
        if not credential_profile:
            return
        from backend.services.credential_resolver import (
            CredentialResolutionError,
            host_allowed,
        )

        host = self._host_from_git_url(url) if is_git else self._host_from_http_url(url)
        if not host_allowed(host, credential_profile.get("allowed_hosts") or []):
            raise CredentialResolutionError(
                f"Credential profile is not allowed for this host: {host}"
            )

    def _settings_git_https_profile(self, url: str) -> dict | None:
        parsed = urlparse(url)
        if (parsed.scheme or "").lower() != "https":
            return None
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return None

        github_base_host = _host_from_configured_url(
            get_setting("github_base_url", "https://api.github.com")
        )
        github_hosts = {"github.com"}
        if github_base_host and github_base_host != "api.github.com":
            github_hosts.add(github_base_host)

        if host in github_hosts:
            token = get_setting("github_token", "")
            if not token:
                return None
            username = (
                get_setting("github_username", "x-access-token") or "x-access-token"
            )
            return {
                "kind": "git_https",
                "secret_refs": {"GIT_TOKEN": "setting:github_token"},
                "config": {"username": username},
                "allowed_hosts": [host],
                "source": "settings",
            }

        gitlab_base_host = _host_from_configured_url(get_setting("gitlab_base_url", ""))
        gitlab_hosts = {"gitlab.com"}
        if gitlab_base_host:
            gitlab_hosts.add(gitlab_base_host)

        if host in gitlab_hosts:
            token = get_setting("gitlab_token", "")
            if not token:
                return None
            return {
                "kind": "git_https",
                "secret_refs": {"GIT_TOKEN": "setting:gitlab_token"},
                "config": {"username": os.getenv("GITLAB_USERNAME", "oauth2")},
                "allowed_hosts": [host],
                "source": "settings",
            }

        return None

    def _ensure_encrypted_credential_transport(
        self,
        url: str,
        credential_profile: dict | None,
    ) -> None:
        if not credential_profile:
            return
        if credential_profile.get("kind") not in {"git_https", "http_header"}:
            return

        from backend.services.credential_resolver import (
            CredentialResolutionError,
        )

        if urlparse(url).scheme != "https":
            raise CredentialResolutionError(
                "HTTPS is required for this credential profile"
            )

    def _reject_url_userinfo(self, url: str) -> None:
        parsed = urlparse(url)
        has_embedded_credentials = False
        if parsed.scheme in {"http", "https"}:
            has_embedded_credentials = bool(parsed.username or parsed.password)
        elif parsed.scheme == "ssh":
            has_embedded_credentials = bool(parsed.password)
        elif "://" not in url and "@" in url:
            user_part = url.split("@", 1)[0]
            has_embedded_credentials = ":" in user_part or user_part.lower() not in {
                "git"
            }

        if has_embedded_credentials:
            from backend.services.credential_resolver import (
                CredentialResolutionError,
            )

            raise CredentialResolutionError(
                "Git URL contains embedded credentials; use a credential profile instead"
            )

    def _profile_secret_bindings(self, credential_profile: dict) -> dict[str, str]:
        bindings = dict(credential_profile.get("secret_refs") or {})
        bindings.update(credential_profile.get("secret_bindings") or {})
        return bindings

    def _secret_ref(self, credential_profile: dict, name: str) -> str:
        from backend.services.credential_resolver import CredentialResolutionError

        secret_ref = self._profile_secret_bindings(credential_profile).get(name)
        if not secret_ref:
            raise CredentialResolutionError("Credential secret is unavailable")
        return secret_ref

    def _resolved_profile_config(self, credential_profile: dict) -> dict:
        from backend.services.credential_resolver import resolve_template

        return resolve_template(
            credential_profile.get("config") or {},
            self._profile_secret_bindings(credential_profile),
        )

    def _strip_bound_secret_env(
        self,
        env: dict[str, str],
        credential_profile: dict,
    ) -> None:
        for secret_ref in self._profile_secret_bindings(credential_profile).values():
            if isinstance(secret_ref, str) and secret_ref.startswith("env:"):
                env.pop(secret_ref.split(":", 1)[1], None)

    def _git_env_for_profile(
        self,
        credential_profile: dict | None,
        credential_dir: str,
        *,
        url: str,
        credential_db: Any | None = None,
        credential_owner_user_id: int | None = None,
    ) -> dict | None:
        if not credential_profile:
            return None
        if credential_profile.get("kind") not in {"git_https", "git_ssh"}:
            return None

        from backend.services.credential_resolver import resolve_secret_ref

        env = os.environ.copy()
        self._strip_bound_secret_env(env, credential_profile)
        env["GIT_TERMINAL_PROMPT"] = "0"

        if credential_profile.get("kind") == "git_https":
            token = resolve_secret_ref(
                self._secret_ref(credential_profile, "GIT_TOKEN"),
                db=credential_db,
                requester_user_id=credential_owner_user_id,
            )
            config = self._resolved_profile_config(credential_profile)
            username = config.get("username") or self._default_git_https_username(url)
            token_file = os.path.join(credential_dir, "git-token")
            username_file = os.path.join(credential_dir, "git-username")
            askpass = os.path.join(credential_dir, "git-askpass.sh")
            with open(token_file, "w") as f:
                f.write(token)
            with open(username_file, "w") as f:
                f.write(str(username))
            os.chmod(token_file, 0o600)
            os.chmod(username_file, 0o600)
            with open(askpass, "w") as f:
                f.write("#!/bin/sh\n")
                f.write('case "$1" in\n')
                f.write(f"  *Username*) cat {shlex.quote(username_file)} ;;\n")
                f.write(f"  *Password*) cat {shlex.quote(token_file)} ;;\n")
                f.write('  *) echo "" ;;\n')
                f.write("esac\n")
            os.chmod(askpass, 0o700)
            env["GIT_ASKPASS"] = askpass
            env["LIANSEC_GIT_USERNAME"] = str(username)
            env["LIANSEC_GIT_TOKEN_SOURCE"] = self._secret_ref(
                credential_profile,
                "GIT_TOKEN",
            )
            env["LIANSEC_GIT_TOKEN_SHA256"] = hashlib.sha256(
                token.encode()
            ).hexdigest()
            env["LIANSEC_GIT_TOKEN_LENGTH"] = str(len(token))
            env["LIANSEC_GIT_TOKEN_PREFIX"] = token[:6]
            env["LIANSEC_GIT_TOKEN_SUFFIX"] = token[-4:]
            env["LIANSEC_GIT_PROFILE_ID"] = str(credential_profile.get("id") or "")
            env["LIANSEC_GIT_PROFILE_NAME"] = str(credential_profile.get("name") or "")
            return env

        private_key = resolve_secret_ref(
            self._secret_ref(credential_profile, "SSH_PRIVATE_KEY"),
            db=credential_db,
            requester_user_id=credential_owner_user_id,
        )
        key_path = os.path.join(credential_dir, "id_agent_scan")
        with open(key_path, "w") as f:
            f.write(private_key)
        os.chmod(key_path, 0o600)
        env["GIT_SSH_COMMAND"] = (
            f"ssh -i {shlex.quote(key_path)} -o IdentitiesOnly=yes "
            "-o StrictHostKeyChecking=accept-new"
        )
        return env

    def _download_with_httpx(
        self,
        url: str,
        dest: str,
        credential_profile: dict,
        timeout: int,
    ) -> None:
        config = self._resolved_profile_config(credential_profile)
        headers = config.get("headers") or {}
        if not isinstance(headers, dict):
            from backend.services.credential_resolver import (
                CredentialResolutionError,
            )

            raise CredentialResolutionError("Credential headers are invalid")

        response = httpx.get(
            url,
            headers=headers,
            timeout=timeout,
            follow_redirects=False,
        )
        response.raise_for_status()
        with open(dest, "wb") as f:
            f.write(response.content)

    def _run_checked_command(
        self,
        command: list[str],
        *,
        timeout: int,
        failure_label: str,
        diagnostic_context: str | None = None,
        **kwargs: Any,
    ) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                command,
                capture_output=True,
                timeout=timeout,
                check=True,
                **kwargs,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{failure_label}: timed out after {timeout}s") from exc
        except subprocess.CalledProcessError as exc:
            stderr_tail = self._decode_command_output(exc.stderr)
            stdout_tail = self._decode_command_output(exc.stdout)
            detail = stderr_tail or stdout_tail or f"exit code {exc.returncode}"
            if diagnostic_context:
                detail = f"{diagnostic_context}: {detail}"
            raise RuntimeError(f"{failure_label}: {detail}") from exc

    def _default_git_https_username(self, url: str) -> str:
        host = (urlparse(url).hostname or "").lower()
        if host == "gitlab.com" or "gitlab" in host:
            return "oauth2"
        return "x-access-token"

    def _git_command_context(
        self,
        url: str,
        env: dict | None,
        git_ref: str | None = None,
    ) -> str:
        env = env or {}
        username = env.get("LIANSEC_GIT_USERNAME") or "default"
        profile_id = env.get("LIANSEC_GIT_PROFILE_ID") or ""
        profile_name = env.get("LIANSEC_GIT_PROFILE_NAME") or ""
        token_source = env.get("LIANSEC_GIT_TOKEN_SOURCE") or ""
        token_sha = env.get("LIANSEC_GIT_TOKEN_SHA256") or ""
        token_length = env.get("LIANSEC_GIT_TOKEN_LENGTH") or ""
        token_prefix = env.get("LIANSEC_GIT_TOKEN_PREFIX") or ""
        token_suffix = env.get("LIANSEC_GIT_TOKEN_SUFFIX") or ""
        branch_part = f" --branch {shlex.quote(git_ref)}" if git_ref else ""
        command = f"git clone --depth 1{branch_part} {shlex.quote(url)} <workspace>"
        return (
            f"command={command} url={url} username={username} "
            f"git_ref={git_ref or ''} "
            f"credential_profile_id={profile_id} "
            f"credential_profile_name={profile_name} "
            f"token_source={token_source} token_length={token_length} "
            f"token_sha256={token_sha} token_prefix={token_prefix} "
            f"token_suffix={token_suffix}"
        )

    def _decode_command_output(self, output: bytes | str | None) -> str:
        if not output:
            return ""
        if isinstance(output, bytes):
            output = output[-COMMAND_ERROR_TAIL_BYTES:].decode(
                "utf-8",
                errors="replace",
            )
        else:
            output = output[-COMMAND_ERROR_TAIL_BYTES:]
        return output.strip()

    def _compute_dir_hash(self, files: list[str]) -> str:
        h = hashlib.sha256()
        for f in sorted(files):
            try:
                with open(f, "rb") as fh:
                    h.update(fh.read())
            except OSError:
                pass
        return h.hexdigest()
