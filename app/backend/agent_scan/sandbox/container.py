# backend/agent_scan/sandbox/container.py
"""Docker container lifecycle for sandbox verification."""

import hashlib
import json
import logging
import os
import shutil
import socket
import tempfile
from datetime import datetime
from typing import Any

import docker
from billiard.exceptions import SoftTimeLimitExceeded
from requests.exceptions import ReadTimeout

try:
    from urllib3.exceptions import ReadTimeoutError
except Exception:  # pragma: no cover - urllib3 is a requests dependency.
    ReadTimeoutError = ()  # type: ignore[assignment]

from backend.agent_scan.sandbox.adapter import get_adapter
from backend.agent_scan.sandbox.edr import HONEYPOT_ENV
from backend.agent_scan.sandbox.probe import get_probe_prompts
from backend.core.config import get_setting

logger = logging.getLogger(__name__)

ENTRYPOINT_DIR = os.path.join(os.path.dirname(__file__), "entrypoint")
PROMPTS_DIR = os.path.join(os.path.dirname(__file__), "prompts")
SANDBOX_BASE_IMAGE = os.getenv("SANDBOX_BASE_IMAGE", "local-security-worker:2026.10.16-tools1-amd64")
DEFAULT_TARGET_DEP_INSTALL_TIMEOUT = 120
SANDBOX_PROXY_API_KEY = "sk-ant-SANDBOX_PROXY_KEY"
SANDBOX_PROXY_OAUTH_TOKEN = "SANDBOX_PROXY_OAUTH_TOKEN"
ALLOWED_RUNTIME_CONFIG_FILE_PATHS = {
    "/home/sandbox/.gemini/settings.json",
    "/home/sandbox/.codex/config.toml",
    "/home/sandbox/.cline/config.json",
    "/home/sandbox/.openclaw/config.json",
    "/home/sandbox/.hermes/config.yaml",
}

_DOCKER_WAIT_TIMEOUT_TYPES = (
    ReadTimeout,
    ReadTimeoutError,
    SoftTimeLimitExceeded,
)


def _is_docker_wait_timeout_error(exc: Exception) -> bool:
    """Return True for Docker SDK HTTP wait timeouts without matching text."""
    seen: set[int] = set()
    pending: list[Any] = [exc]
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, _DOCKER_WAIT_TIMEOUT_TYPES):
            return True

        if isinstance(current, BaseException):
            if current.__cause__ is not None:
                pending.append(current.__cause__)
            if current.__context__ is not None:
                pending.append(current.__context__)
            pending.extend(
                arg for arg in current.args if isinstance(arg, BaseException)
            )
    return False


def _find_worker_container(client, hostname: str):
    addresses = {info[4][0] for info in socket.getaddrinfo(hostname, None)}

    def has_local_endpoint(worker):
        networks = worker.attrs["NetworkSettings"]["Networks"].values()
        return any(
            net.get("IPAddress") in addresses or net.get("GlobalIPv6Address") in addresses
            for net in networks
        )

    try:
        worker = client.containers.get(hostname)
        if worker.status == "running" and has_local_endpoint(worker):
            return worker
    except docker.errors.NotFound:
        pass

    # A replacement can inherit a stopped container's Docker hostname.
    # Match its current endpoint as well, so retained rollback containers
    # or another replacement with the same hostname cannot be selected.
    for worker in client.containers.list(filters={"status": "running"}):
        if worker.attrs["Config"]["Hostname"] == hostname and has_local_endpoint(worker):
            return worker
    return None


def classify_mcp_preflight_failure(collect_result: dict) -> dict | None:
    """Extract MCP preflight failure classes from container results."""
    text = " ".join(
        str(collect_result.get(key) or "")
        for key in ("container_logs", "probe_output")
    )
    exit_code = collect_result.get("exit_code")
    if exit_code == 43 or "mcp_config_missing_secret" in text:
        return {
            "code": "mcp_config_missing_secret",
            "message": "MCP config contains unresolved secrets",
        }
    if collect_result.get("mcp_config_present") and exit_code not in (0, None):
        return {
            "code": "mcp_preflight_failed",
            "message": (
                "MCP sandbox preflight exited before probes completed "
                f"(exit_code={exit_code})"
            ),
        }
    return None


def _get_target_dep_install_timeout() -> int:
    """Read target dependency install timeout for sandbox image builds."""
    try:
        return int(
            get_setting(
                "agent_sandbox_dep_install_timeout",
                str(DEFAULT_TARGET_DEP_INSTALL_TIMEOUT),
            )
        )
    except Exception:
        return DEFAULT_TARGET_DEP_INSTALL_TIMEOUT


def _setting_text(key: str, default: str) -> str:
    """Read a setting as non-empty text with a stable fallback."""
    try:
        value = get_setting(key, default)
    except Exception:
        return default
    value_text = str(value if value is not None else default).strip()
    return value_text or default


def _setting_bool(key: str, default: str = "false") -> bool:
    """Read a setting using common string boolean values."""
    value = _setting_text(key, default).lower()
    return value in {"1", "true", "yes", "on"}


def _copy_file_bytes(src: str, dst: str) -> str:
    """Copy a file using low-level file descriptors."""
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    src_fd = os.open(src, os.O_RDONLY)
    try:
        dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            while True:
                chunk = os.read(src_fd, 1024 * 1024)
                if not chunk:
                    break
                os.write(dst_fd, chunk)
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)
    shutil.copymode(src, dst)
    return dst


def _validate_runtime_config_files(config_files: dict[str, str]) -> dict[str, str]:
    """Validate runtime config file destinations before passing them to Docker."""
    validated: dict[str, str] = {}
    for path, content in config_files.items():
        if path not in ALLOWED_RUNTIME_CONFIG_FILE_PATHS:
            raise ValueError(f"Unsupported sandbox runtime config file path: {path}")
        if not isinstance(content, str):
            raise ValueError(
                f"Sandbox runtime config file content must be a string: {path}"
            )
        validated[path] = content
    return validated


class SandboxContainer:
    """Manages the lifecycle of a sandbox Docker container for one scan."""

    def __init__(
        self,
        agent_name: str,
        target_type: str,
        workspace_dir: str,
        timeout: int = 300,
        network_mode: str | None = None,
        mcp_start_cmd: str | None = None,
        mcp_start_candidates: list[str] | None = None,
        mcp_runtime_env: dict[str, str] | None = None,
        expected_hosts: list[str] | None = None,
        proxy_port: int | None = None,
        proxy_auth_type: str = "oauth",
        proxy_real_key: str = "",
        mcp_config_path: str | None = None,
        runtime_env=None,
        probe_prompts: list[str] | None = None,
        planned_invocations: list[dict[str, Any]] | None = None,
        static_findings: list[dict[str, Any]] | None = None,
        ai_mcp_pentest_enabled: bool | None = None,
    ):
        self.agent_name = agent_name
        self.target_type = target_type
        self.workspace_dir = workspace_dir
        self.timeout = timeout
        self.network_mode = network_mode or "none"
        self.mcp_start_cmd = mcp_start_cmd
        self.mcp_start_candidates = (
            mcp_start_candidates
            if mcp_start_candidates is not None
            else ([mcp_start_cmd] if mcp_start_cmd else [])
        )
        self.mcp_runtime_env = mcp_runtime_env or {}
        self.expected_hosts = expected_hosts or []
        self.mcp_address = None  # Set externally for mcp_address source type
        self.mcp_config_path = mcp_config_path
        self.proxy_port = proxy_port
        self.proxy_auth_type = proxy_auth_type
        self.proxy_real_key = proxy_real_key
        self.runtime_env = runtime_env
        self.probe_prompts = probe_prompts
        self.planned_invocations = planned_invocations or []
        self.static_findings = static_findings or []
        self.ai_mcp_pentest_enabled = ai_mcp_pentest_enabled
        self.adapter = get_adapter(agent_name)

        self._container = None
        self._image_tag: str | None = None
        self._build_dir: str | None = None
        self._worker_ip: str | None = None
        self.container_id: str | None = None
        self.started_at: datetime | None = None
        self.completed_at: datetime | None = None
        self.last_probe_command_count: int | None = None

    def _prepare_adapter_for_target(self) -> None:
        """Pass host workspace metadata before adapter sees container paths."""
        self.adapter.prepare_host_target(self.workspace_dir, self.target_type)

    def _base_image_available(self, client) -> bool:
        """Return True when the prebuilt sandbox base image is available locally."""
        try:
            client.images.get(SANDBOX_BASE_IMAGE)
            return True
        except docker.errors.ImageNotFound:
            return False

    def _generate_dockerfile(self, use_prebuilt_base: bool = False) -> str:
        """Generate Dockerfile for the sandbox container."""
        # Honeypot env vars
        env_lines = "\n".join(f'ENV {k}="{v}"' for k, v in HONEYPOT_ENV.items())
        dep_install_timeout = _get_target_dep_install_timeout()

        if use_prebuilt_base:
            return f"""FROM {SANDBOX_BASE_IMAGE}

# Honeypot environment variables
{env_lines}

USER root

# Copy target workspace content with sandbox ownership so dependency installs never run as root.
COPY --chown=sandbox:sandbox workspace/ /opt/target-content/

# Keep the dependency layer reusable when sandbox instrumentation changes.
COPY sandbox-entrypoint.sh /usr/local/bin/sandbox-entrypoint.sh
COPY agent-guard-hook.py /usr/local/bin/agent-guard-hook.py
COPY mcp_tool_args.py /usr/local/bin/mcp_tool_args.py
COPY mcp_model_probe.py /usr/local/bin/mcp_model_probe.py
COPY remote_mcp_collector.py /usr/local/bin/remote_mcp_collector.py
COPY prompts/ /usr/local/share/liansec/prompts/
RUN chmod +x /usr/local/bin/sandbox-entrypoint.sh /usr/local/bin/agent-guard-hook.py

# Install target dependencies as non-root sandbox user with timeout guard.
USER sandbox
ENV PATH="/home/sandbox/.local/bin:${{PATH}}"
RUN cd /opt/target-content && \\
    timeout {dep_install_timeout} sh -c 'if [ -f package.json ]; then npm install --ignore-scripts 2>&1 | tail -5; fi' ; \\
    timeout {dep_install_timeout} sh -c 'if [ -f requirements.txt ]; then pip3 install --user --break-system-packages -r requirements.txt 2>&1 | tail -10; \\
    elif [ -f pyproject.toml ]; then pip3 install --user --break-system-packages --no-build-isolation -e . 2>&1 | tail -10; fi' ; \\
    true

WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/sandbox-entrypoint.sh"]
"""

        raise RuntimeError(
            f"Sandbox base image {SANDBOX_BASE_IMAGE} is required; "
            "offline/customer deployments do not generate Docker Hub fallback images."
        )

    def _get_run_config(self) -> dict:
        """Get docker run configuration with security constraints."""
        # Use a Docker named volume for /sandbox so files persist after container exit.
        # (tmpfs data is lost on exit; bind mounts don't work in DinD setups.)
        client = docker.from_env()
        self._sandbox_volume = f"sandbox-{hashlib.sha256(os.urandom(16)).hexdigest()[:12]}"
        client.volumes.create(self._sandbox_volume)

        config = {
            "network_mode": self.network_mode,
            "mem_limit": "512m",
            "cpu_count": 1,
            "pids_limit": 256,
            "read_only": True,
            "security_opt": ["no-new-privileges"],
            "cap_drop": ["ALL"],
            "cap_add": ["SYS_PTRACE"],  # Required for strace EDR monitoring
            "tmpfs": {
                "/tmp": "size=100m",
                "/home/sandbox": "size=200m,uid=1100,gid=1100",
                "/workspace": "size=200m,uid=1100,gid=1100",
            },
            "volumes": {
                self._sandbox_volume: {"bind": "/sandbox", "mode": "rw"},
            },
            "environment": dict(HONEYPOT_ENV),
        }
        updates_volume = os.getenv('LIANSEC_UPDATES_VOLUME')
        if updates_volume:
            config['volumes'][updates_volume] = {'bind': '/app/tool-updates', 'mode': 'ro'}
        # Old AI penetration loop removed; existing audit images must not enable it.
        config["environment"]["SANDBOX_AI_MCP_PENTEST_ENABLED"] = "false"
        if self.mcp_start_candidates:
            config["environment"]["MCP_START_CMD_CANDIDATES_JSON"] = json.dumps(
                self.mcp_start_candidates,
            )
        if self.mcp_runtime_env:
            config["environment"]["MCP_RUNTIME_ENV_JSON"] = json.dumps(
                self.mcp_runtime_env,
            )
        if self.runtime_env:
            config["environment"].update(self.runtime_env.env or {})
            if self.runtime_env.config_files:
                config_files = _validate_runtime_config_files(
                    self.runtime_env.config_files,
                )
                config["environment"]["SANDBOX_RUNTIME_CONFIG_FILES"] = json.dumps(
                    config_files,
                )
        if self.expected_hosts:
            config["environment"]["SANDBOX_EXPECTED_HOSTS_JSON"] = json.dumps(
                self.expected_hosts,
            )
        if self.planned_invocations:
            config["environment"]["SANDBOX_PLANNED_INVOCATIONS_JSON"] = json.dumps(
                self.planned_invocations[:200],
            )
        if self.static_findings:
            config["environment"]["SANDBOX_STATIC_FINDINGS_JSON"] = json.dumps(
                self.static_findings[:200],
            )
        if self.mcp_config_path:
            try:
                with open(self.mcp_config_path) as f:
                    config["environment"]["MCP_CONFIG_JSON"] = f.read()
            except OSError as exc:
                raise RuntimeError(
                    f"Failed to read runtime MCP config: {exc}"
                ) from exc
        return config

    def build(self) -> str:
        """Build the sandbox Docker image. Returns image tag."""
        self._build_dir = tempfile.mkdtemp(prefix="sandbox-build-")
        client = docker.from_env()
        use_prebuilt_base = self._base_image_available(client)
        if not use_prebuilt_base:
            raise RuntimeError(
                f"Sandbox base image {SANDBOX_BASE_IMAGE} is missing. "
                "Load release image images/sandbox-base.tar on the Docker host "
                "before running Agent Sandbox verification."
            )
        logger.info("Using prebuilt sandbox base image: %s", SANDBOX_BASE_IMAGE)

        # Write Dockerfile
        dockerfile_content = self._generate_dockerfile(use_prebuilt_base=use_prebuilt_base)
        with open(os.path.join(self._build_dir, "Dockerfile"), "w") as f:
            f.write(dockerfile_content)

        # Copy entrypoint scripts
        for fname in (
            "sandbox-entrypoint.sh",
            "agent-guard-hook.py",
            "mcp_tool_args.py",
            "mcp_model_probe.py",
            "remote_mcp_collector.py",
        ):
            src = os.path.join(ENTRYPOINT_DIR, fname)
            dst = os.path.join(self._build_dir, fname)
            if os.path.isfile(src):
                shutil.copy2(src, dst)
            else:
                if fname.endswith(".sh"):
                    content = "#!/bin/bash\necho 'stub'\n"
                elif fname == "mcp_tool_args.py":
                    content = (
                        "def generate_tool_arguments(*args, **kwargs):\n"
                        "    return {'status': 'valid', 'strategy': "
                        "'safe_valid_args', 'arguments': {}, "
                        "'failure_class': None}\n"
                        "def command_marker_probe_context_for_tool(*args, **kwargs):\n"
                        "    return None\n"
                    )
                else:
                    content = "#!/usr/bin/env python3\n"
                with open(dst, "w") as f:
                    f.write(content)
                os.chmod(dst, 0o755)

        # Copy runtime prompts used by the sandbox entrypoint and generated image.
        os.makedirs(self._build_dir, exist_ok=True)
        shutil.copytree(
            PROMPTS_DIR,
            os.path.join(self._build_dir, "prompts"),
            copy_function=_copy_file_bytes,
            dirs_exist_ok=True,
        )

        # Copy workspace contents into build context
        workspace_dest = os.path.join(self._build_dir, "workspace")
        os.makedirs(workspace_dest, exist_ok=True)
        if os.path.isdir(self.workspace_dir):
            for item in os.listdir(self.workspace_dir):
                src = os.path.join(self.workspace_dir, item)
                dst = os.path.join(workspace_dest, item)
                if os.path.isdir(src):
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                else:
                    shutil.copy2(src, dst)

        # Build image
        tag_hash = hashlib.sha256(self._build_dir.encode()).hexdigest()[:12]
        self._image_tag = f"liansec-sandbox:{tag_hash}"

        logger.info("Building sandbox image %s...", self._image_tag)
        client.images.build(path=self._build_dir, tag=self._image_tag, rm=True)
        logger.info("Sandbox image built: %s", self._image_tag)

        return self._image_tag

    def run(self) -> str:
        """Run the sandbox container. Returns container ID."""
        if not self._image_tag:
            raise RuntimeError("Must call build() before run()")

        client = docker.from_env()
        config = self._get_run_config()

        # Prepare probe prompts as env var for entrypoint
        prompts = (
            self.probe_prompts
            if self.probe_prompts is not None
            else get_probe_prompts(self.target_type)
        )
        adapter = self.adapter
        if self.probe_prompts is not None:
            setattr(adapter, "prefer_caller_probe_prompts", True)

        # Generate setup + load + probe commands
        self._prepare_adapter_for_target()
        setup_cmds = adapter.setup_hooks("/workspace")
        load_cmds = adapter.load_target("/workspace", self.target_type)
        probe_cmds = adapter.run_probe(self.target_type, prompts)
        self.last_probe_command_count = len(probe_cmds)

        # Pass commands as env vars for the entrypoint
        config["environment"]["SANDBOX_SETUP_CMDS"] = "\x1f".join(setup_cmds)
        config["environment"]["SANDBOX_LOAD_CMDS"] = "\x1f".join(load_cmds)
        config["environment"]["SANDBOX_PROBE_CMDS"] = "\x1f".join(probe_cmds)
        config["environment"]["SANDBOX_TARGET_TYPE"] = self.target_type
        config["environment"]["SANDBOX_AGENT"] = self.agent_name
        probe_timeout = str(
            get_setting("agent_sandbox_probe_timeout", "90") or "90"
        ).strip()
        config["environment"]["SANDBOX_AGENT_PROBE_TIMEOUT"] = (
            probe_timeout if probe_timeout.isdigit() else "90"
        )
        mcp_tool_probe_limit = str(
            get_setting("agent_sandbox_mcp_tool_probe_limit", "8") or "8"
        ).strip()
        config["environment"]["SANDBOX_AGENT_MCP_TOOL_PROBE_LIMIT"] = (
            mcp_tool_probe_limit if mcp_tool_probe_limit.isdigit() else "8"
        )
        if self.agent_name == "claude-code":
            claude_model = (
                config["environment"].get("CLAUDE_MODEL")
                or get_setting("claude_model", "")
                or ""
            ).strip()
            if claude_model:
                config["environment"].setdefault("CLAUDE_MODEL", claude_model)
                config["environment"].setdefault("ANTHROPIC_MODEL", claude_model)
                if self.target_type == "mcp":
                    config["environment"].setdefault("ANTHROPIC_CUSTOM_MODEL_OPTION", claude_model)
                    config["environment"].setdefault("ANTHROPIC_DEFAULT_HAIKU_MODEL", claude_model)
                    config["environment"].setdefault("DISABLE_NON_ESSENTIAL_MODEL_CALLS", "1")
                    config["environment"].setdefault("CLAUDE_CODE_MAX_RETRIES", "1")
        if self.mcp_start_cmd:
            config["environment"]["MCP_START_CMD"] = self.mcp_start_cmd
        if self.mcp_address:
            config["environment"]["MCP_ADDRESS"] = self.mcp_address

        # LLM proxy: tell sandbox runtime clients to connect via proxy on worker.
        extra_hosts = {}
        if self.proxy_port and self._worker_ip:
            proxy_base_url = f"http://{self._worker_ip}:{self.proxy_port}"
        elif self.proxy_port:
            # Fallback: try host-gateway (works when worker is on host, not in Docker)
            proxy_base_url = f"http://llm-proxy:{self.proxy_port}"
            extra_hosts["llm-proxy"] = "host-gateway"
        else:
            proxy_base_url = ""

        if self.agent_name == "claude-code":
            if proxy_base_url:
                config["environment"]["ANTHROPIC_BASE_URL"] = proxy_base_url
            if self.proxy_port and self.proxy_real_key:
                if self.proxy_auth_type == "oauth":
                    config["environment"]["CLAUDE_CODE_OAUTH_TOKEN"] = (
                        SANDBOX_PROXY_OAUTH_TOKEN
                    )
                else:
                    config["environment"]["ANTHROPIC_API_KEY"] = (
                        SANDBOX_PROXY_API_KEY
                    )

        # Init volume permissions: chown to sandbox user (uid 1100) + create subdirs
        client.containers.run(
            self._image_tag,
            [
                "-c",
                "mkdir -p /sandbox/logs && chown -R 1100:1100 /sandbox",
            ],
            entrypoint="/bin/sh",
            user="root",
            volumes=config["volumes"],
            remove=True,
        )

        self.started_at = datetime.utcnow()

        # Runtime profiles cannot re-enable the removed penetration agent.
        config["environment"]["SANDBOX_AI_MCP_PENTEST_ENABLED"] = "false"
        self._container = client.containers.run(
            self._image_tag,
            detach=True,
            **{k: v for k, v in config.items() if k != "environment"},
            environment=config["environment"],
            extra_hosts=extra_hosts or None,
        )
        self.container_id = self._container.id[:12]
        logger.info("Sandbox container started: %s", self.container_id)

        return self.container_id

    def wait_and_collect(self) -> dict:
        """Wait for container to finish, collect behavior logs."""
        if not self._container:
            raise RuntimeError("Must call run() before wait_and_collect()")

        timed_out = False
        wait_failed = False
        wait_error = None
        try:
            result = self._container.wait(timeout=self.timeout)
            exit_code = result.get("StatusCode", -1)
        except Exception as e:
            timed_out = _is_docker_wait_timeout_error(e)
            wait_failed = not timed_out
            wait_error = None if timed_out else str(e)
            if timed_out:
                logger.warning("Container wait timed out: %s", e)
            else:
                logger.warning("Container wait failed: %s", e)
            try:
                self._container.kill()
            except Exception:
                pass
            exit_code = -1

        self.completed_at = datetime.utcnow()
        duration_ms = int(
            (self.completed_at - self.started_at).total_seconds() * 1000
        )

        # Capture container stdout/stderr for debugging
        container_logs = ""
        try:
            container_logs = self._container.logs().decode("utf-8", errors="ignore")
            if container_logs:
                if self.mcp_config_path:
                    logger.info(
                        "Sandbox container logs captured (%d bytes); "
                        "defer to task-level redacted failure detail",
                        len(container_logs),
                    )
                else:
                    logger.info("Sandbox container logs:\n%s", container_logs[:2000])
        except Exception as e:
            logger.warning("Failed to get container logs: %s", e)

        # Read files from Docker volume (persists after container exit)
        selected_mcp_start_cmd = self._read_volume_file(
            "selected-mcp-start-cmd.txt",
        ).strip()
        behavior_log = self._read_volume_file("behavior.jsonl")
        probe_output = self._read_volume_file("probe-output.log")
        mcp_results = self._read_volume_file("mcp-results.json") or "[]"
        ai_mcp_pentest_results = self._read_volume_file(
            "ai-mcp-pentest-results.jsonl",
        )
        ai_mcp_pentest_transcript = self._read_volume_file(
            "ai-mcp-pentest-transcript.log",
        )

        return {
            "exit_code": exit_code,
            "behavior_log": behavior_log,
            "probe_output": probe_output,
            "mcp_results": mcp_results,
            "ai_mcp_pentest_results": ai_mcp_pentest_results,
            "ai_mcp_pentest_transcript": ai_mcp_pentest_transcript,
            "container_logs": container_logs,
            "duration_ms": duration_ms,
            "selected_mcp_start_cmd": selected_mcp_start_cmd or None,
            "timed_out": timed_out,
            "wait_failed": wait_failed,
            "wait_error": wait_error,
        }

    def _read_volume_file(self, filename: str) -> str:
        """Read a file from the sandbox Docker volume using a helper container."""
        if not hasattr(self, "_sandbox_volume") or not self._sandbox_volume:
            return ""
        try:
            client = docker.from_env()
            output = client.containers.run(
                self._image_tag,
                ["-c", f"cat /sandbox/{filename}"],
                entrypoint="/bin/sh",
                user="root",
                volumes={self._sandbox_volume: {"bind": "/sandbox", "mode": "ro"}},
                remove=True,
            )
            return output.decode("utf-8", errors="ignore")
        except docker.errors.ContainerError:
            logger.warning("Sandbox file not found in volume: %s", filename)
        except Exception as e:
            logger.warning("Failed to read %s from sandbox volume: %s", filename, e)
        return ""

    def cleanup(self):
        """Remove container, image, and temp dirs."""
        if self._container:
            try:
                self._container.remove(force=True)
                logger.info("Removed sandbox container %s", self.container_id)
            except Exception as e:
                logger.warning("Failed to remove container: %s", e)

        if self._image_tag:
            try:
                client = docker.from_env()
                client.images.remove(self._image_tag, force=True)
            except Exception:
                pass

        if self._build_dir:
            try:
                shutil.rmtree(self._build_dir, ignore_errors=True)
            except Exception:
                pass

        if hasattr(self, "_sandbox_volume") and self._sandbox_volume:
            try:
                client = docker.from_env()
                client.volumes.get(self._sandbox_volume).remove(force=True)
            except Exception:
                pass

    @staticmethod
    def ensure_sandbox_network() -> str | None:
        """Create sandbox-net and connect the worker container to it.

        Returns the worker's IP on sandbox-net so sandbox containers can
        reach the LLM proxy running inside the worker.
        """
        client = docker.from_env()
        try:
            net = client.networks.get("sandbox-net")
        except docker.errors.NotFound:
            net = client.networks.create("sandbox-net", driver="bridge")
            logger.info("Created Docker bridge network 'sandbox-net'")

        # Connect this worker container to sandbox-net (if not already)
        hostname = os.uname().nodename  # container ID in Docker
        try:
            worker = _find_worker_container(client, hostname)
            if worker is None:
                logger.warning("Could not identify the active worker for sandbox-net")
                return None
            # Check if already connected
            worker_nets = worker.attrs.get("NetworkSettings", {}).get("Networks", {})
            if "sandbox-net" not in worker_nets:
                net.connect(worker)
                worker.reload()
                worker_nets = worker.attrs["NetworkSettings"]["Networks"]
                logger.info("Connected worker container to sandbox-net")
            worker_ip = worker_nets.get("sandbox-net", {}).get("IPAddress", "")
            if worker_ip:
                logger.info("Worker IP on sandbox-net: %s", worker_ip)
                return worker_ip
        except Exception as e:
            logger.warning("Could not connect worker to sandbox-net: %s", e)
        return None
