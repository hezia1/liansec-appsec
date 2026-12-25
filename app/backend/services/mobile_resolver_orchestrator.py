"""Docker orchestration for mobile resolver runs."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from backend.services.mobile_resolver_credentials import (
    materialize_mobile_resolver_credentials,
)
from backend.services.mobile_resolver_policy import credential_eligible_ecosystems
from backend.services.mobile_resolver_source import stage_mobile_resolver_source
from backend.services.mobile_resolution_report import (
    InvalidMobileResolutionReport,
    validate_mobile_resolution_report,
)
from backend.services.package_credential_resolver import (
    PackageCredentialContext,
    redact_package_secret_payload,
)


class MobileResolverDockerClient(Protocol):
    def create_network(self, name: str, internal: bool) -> str:
        ...

    def remove_network(self, name: str) -> None:
        ...

    def connect_network(self, network: str, container: str) -> None:
        ...

    def create_volume(self, name: str) -> str:
        ...

    def remove_volume(self, name: str) -> None:
        ...

    def copy_source_into_volume(self, workspace_dir: str, source_volume: str) -> None:
        ...

    def copy_credentials_into_volume(
        self,
        credential_dir: str,
        credential_volume: str,
    ) -> None:
        ...

    def prepare_writable_volume(self, volume: str, mount_path: str) -> None:
        ...

    def prepare_readable_volume(self, volume: str, mount_path: str) -> None:
        ...

    def run_container(self, **kwargs) -> dict[str, Any]:
        ...


@dataclass(frozen=True)
class MobileResolverDockerConfig:
    resolver_image: str
    egress_proxy_image: str
    helper_image: str = field(default_factory=lambda: os.getenv("MOBILE_SCA_RESOLVER_HELPER_IMAGE", "local-security-mobile-helper:2026.10.16-tools1-amd64"))
    resource_prefix: str = "mobile-resolver"
    cache_volume_prefix: str = "mobile-resolver-cache"
    outbound_network: str = "bridge"
    timeout_seconds: int = 600
    total_timeout_seconds: int = 1800


_PROTECTED_RESOURCE_PREFIXES = {"app-data", "postgres", "redis"}


def _static_fallback_report(reason: str, commands: list[dict[str, Any]] | None = None):
    return {
        "schema_version": 1,
        "status": "static_partial",
        "resolver_runtime": "linux_container",
        "ecosystems": [],
        "components": [],
        "edges": [],
        "generated_files": [],
        "commands": commands or [],
        "partial_reasons": [reason],
    }


class MobileResolverOrchestrator:
    def __init__(
        self,
        docker_client: MobileResolverDockerClient,
        config: MobileResolverDockerConfig,
    ) -> None:
        self._docker = docker_client
        self._config = config
        self._clock: Callable[[], float] = time.monotonic

    def _validate_resource_prefix(self) -> None:
        prefixes = {
            self._config.resource_prefix.lower(),
            self._config.cache_volume_prefix.lower(),
        }
        if prefixes & _PROTECTED_RESOURCE_PREFIXES:
            raise ValueError("protected resolver resource prefix")

    def _resource_name(self, scan_id: int, suffix: str) -> str:
        self._validate_resource_prefix()
        return f"{self._config.resource_prefix}-{scan_id}-{suffix}"

    def _cache_volume_name(self, scan_id: int) -> str:
        return f"{self._config.cache_volume_prefix}-{scan_id}"

    def _remaining_timeout(self, deadline: float) -> int | None:
        remaining = int(deadline - self._clock())
        if remaining <= 0:
            return None
        return min(self._config.timeout_seconds, remaining)

    def _safe_remove_volume(self, name: str, cleanup: dict[str, list[str]]) -> None:
        try:
            self._docker.remove_volume(name)
            cleanup["volumes_removed"].append(name)
        except Exception as exc:  # pragma: no cover - detail checked via behavior
            cleanup.setdefault("cleanup_errors", []).append(f"volume:{name}:{exc}")

    def _safe_remove_network(self, name: str, cleanup: dict[str, list[str]]) -> None:
        try:
            self._docker.remove_network(name)
            cleanup["networks_removed"].append(name)
        except Exception as exc:  # pragma: no cover - detail checked via behavior
            cleanup.setdefault("cleanup_errors", []).append(f"network:{name}:{exc}")

    def resolve(
        self,
        workspace_dir: str | Path,
        scan_id: int,
        package_credentials: PackageCredentialContext | None = None,
        allowed_destinations: dict[str, set[int]] | None = None,
    ) -> dict[str, Any]:
        workspace_path = Path(workspace_dir)
        network = self._resource_name(scan_id, "net")
        source_volume = self._resource_name(scan_id, "src")
        output_volume = self._resource_name(scan_id, "out")
        credential_volume = self._resource_name(scan_id, "creds")
        cache_volume = self._cache_volume_name(scan_id)
        cleanup: dict[str, list[str]] = {
            "networks_removed": [],
            "volumes_removed": [],
        }
        created_network: str | None = None
        created_volumes: list[str] = []
        deadline = self._clock() + self._config.total_timeout_seconds

        try:
            created_network = self._docker.create_network(network, internal=True)
            for volume in (
                source_volume,
                output_volume,
                credential_volume,
                cache_volume,
            ):
                self._docker.create_volume(volume)
                created_volumes.append(volume)

            self._docker.prepare_writable_volume(output_volume, "/out")
            self._docker.prepare_writable_volume(cache_volume, "/cache")

            with tempfile.TemporaryDirectory(prefix="mobile-resolver-src-") as source_tmp:
                staged_source = stage_mobile_resolver_source(
                    workspace_path,
                    Path(source_tmp) / "source",
                )
                self._docker.copy_source_into_volume(str(staged_source), source_volume)
                self._docker.prepare_readable_volume(source_volume, "/src")

            with tempfile.TemporaryDirectory(prefix="mobile-resolver-creds-") as cred_tmp:
                materialized = materialize_mobile_resolver_credentials(
                    context=package_credentials,
                    runtime_dir=Path(cred_tmp),
                    source_dir=workspace_path,
                    allowed_ecosystems=credential_eligible_ecosystems(),
                )
                self._docker.copy_credentials_into_volume(cred_tmp, credential_volume)
                credential_env = {
                    key: value.replace(cred_tmp, "/creds")
                    for key, value in materialized.env.items()
                }
                secret_values = list(materialized.secrets)

            metadata_result = None
            if credential_env:
                timeout_seconds = self._remaining_timeout(deadline)
                if timeout_seconds is None:
                    return {
                        "exit_code": 124,
                        "logs": "",
                        "report": _static_fallback_report(
                            "resolver_timeout_static_fallback_used",
                        ),
                        "cleanup": cleanup,
                    }
                metadata_result = self._docker.run_container(
                    phase="credentialed_metadata",
                    resolver_image=self._config.resolver_image,
                    egress_proxy_image=self._config.egress_proxy_image,
                    helper_image=self._config.helper_image,
                    network=created_network,
                    outbound_network=self._config.outbound_network,
                    source_volume=source_volume,
                    output_volume=output_volume,
                    credential_volume=credential_volume,
                    cache_volume=cache_volume,
                    allowed_destinations=allowed_destinations or {},
                    timeout_seconds=timeout_seconds,
                    credential_env=credential_env,
                    mount_credentials=True,
                    prior_report=None,
                    secret_values=secret_values,
                )

            timeout_seconds = self._remaining_timeout(deadline)
            if timeout_seconds is None:
                return {
                    "exit_code": 124,
                    "logs": "",
                    "report": _static_fallback_report(
                        "resolver_timeout_static_fallback_used",
                    ),
                    "cleanup": cleanup,
                }

            result = self._docker.run_container(
                phase="project_resolve",
                resolver_image=self._config.resolver_image,
                egress_proxy_image=self._config.egress_proxy_image,
                helper_image=self._config.helper_image,
                network=created_network,
                outbound_network=self._config.outbound_network,
                source_volume=source_volume,
                output_volume=output_volume,
                credential_volume=credential_volume,
                cache_volume=cache_volume,
                allowed_destinations=allowed_destinations or {},
                timeout_seconds=timeout_seconds,
                credential_env={},
                mount_credentials=False,
                prior_report=metadata_result["report"] if metadata_result else None,
                secret_values=secret_values,
            )
            result["cleanup"] = cleanup
            return result
        finally:
            for volume in reversed(created_volumes):
                self._safe_remove_volume(volume, cleanup)
            if created_network is not None:
                self._safe_remove_network(created_network, cleanup)


class DockerCliMobileResolverClient:
    def __init__(
        self,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        helper_image: str | None = None,
    ) -> None:
        self._runner = runner
        self._helper_image = helper_image or os.getenv("MOBILE_SCA_RESOLVER_HELPER_IMAGE", "local-security-mobile-helper:2026.10.16-tools1-amd64")

    def _run(
        self,
        args: list[str],
        *,
        timeout: int | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess:
        # The shipped helper has /bin/sh as its entrypoint; filesystem commands
        # must execute directly instead of being interpreted as shell file names.
        if len(args) > 1 and args[1] == "run" and self._helper_image in args:
            helper_index = args.index(self._helper_image)
            args = args[:helper_index] + ["--entrypoint="] + args[helper_index:]
        completed = self._runner(
            args,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if check and getattr(completed, "returncode", 0) != 0:
            raise subprocess.CalledProcessError(
                completed.returncode,
                args,
                output=getattr(completed, "stdout", ""),
                stderr=getattr(completed, "stderr", ""),
            )
        return completed

    def create_network(self, name: str, internal: bool) -> str:
        args = ["docker", "network", "create"]
        if internal:
            args.append("--internal")
        args.append(name)
        self._run(args)
        return name

    def remove_network(self, name: str) -> None:
        self._run(["docker", "network", "rm", name])

    def connect_network(self, network: str, container: str) -> None:
        self._run(["docker", "network", "connect", network, container])

    def create_volume(self, name: str) -> str:
        self._run(["docker", "volume", "create", name])
        return name

    def remove_volume(self, name: str) -> None:
        self._run(["docker", "volume", "rm", "-f", name])

    def prepare_writable_volume(self, volume: str, mount_path: str) -> None:
        self._run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{volume}:{mount_path}",
                self._helper_image,
                "chmod",
                "0777",
                mount_path,
            ]
        )

    def prepare_readable_volume(self, volume: str, mount_path: str) -> None:
        self._run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{volume}:{mount_path}",
                self._helper_image,
                "chmod",
                "-R",
                "a+rX",
                mount_path,
            ]
        )

    def copy_source_into_volume(self, workspace_dir: str, source_volume: str) -> None:
        helper = f"{source_volume}-helper"
        self._run(
            [
                "docker",
                "create",
                "--name",
                helper,
                "-v",
                f"{source_volume}:/src",
                self._helper_image,
                "true",
            ]
        )
        try:
            self._run(["docker", "cp", f"{workspace_dir}/.", f"{helper}:/src"])
        finally:
            self._cleanup(["docker", "rm", "-f", helper])

    def copy_credentials_into_volume(
        self,
        credential_dir: str,
        credential_volume: str,
    ) -> None:
        helper = f"{credential_volume}-helper"
        self._run(
            [
                "docker",
                "create",
                "--name",
                helper,
                "-v",
                f"{credential_volume}:/creds",
                self._helper_image,
                "true",
            ]
        )
        try:
            self._run(["docker", "cp", f"{credential_dir}/.", f"{helper}:/creds"])
        finally:
            self._cleanup(["docker", "rm", "-f", helper])

    def _cleanup(self, args: list[str]) -> None:
        try:
            self._run(args, check=False)
        except Exception:
            pass

    def _redact(self, text: str | None, secrets: set[str]) -> str:
        redacted = redact_package_secret_payload({"text": text or ""}, secrets)
        return str(redacted.get("text") or "")

    def _allowed_hosts(self, allowed_destinations: dict[str, set[int]]) -> str:
        return ",".join(
            f"{host}:{port}"
            for host, ports in sorted(allowed_destinations.items())
            for port in sorted(ports)
        )

    def _copy_report(
        self,
        output_volume: str,
        helper_image: str,
        secret_values: set[str],
    ) -> dict[str, Any]:
        try:
            completed = self._run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "-v",
                    f"{output_volume}:/out:ro",
                    helper_image,
                    "cat",
                    "/out/mobile-resolution-report.json",
                ],
                check=False,
            )
            report_text = completed.stdout or ""
        except Exception as exc:
            command = {
                "ecosystem": "mobile",
                "command": ["mobile-resolver-report-copy"],
                "exit_code": 1,
                "timed_out": False,
                "stderr_tail": self._redact(str(exc)[-2000:], secret_values),
            }
            return _static_fallback_report(
                "resolver_report_copy_failed_static_fallback_used",
                commands=[command],
            )

        if getattr(completed, "returncode", 1) != 0:
            stderr_tail = self._redact(
                (getattr(completed, "stderr", "") or "")[-2000:],
                secret_values,
            )
            command = {
                "ecosystem": "mobile",
                "command": ["mobile-resolver-report-copy"],
                "exit_code": getattr(completed, "returncode", 1),
                "timed_out": False,
                "stderr_tail": stderr_tail,
            }
            return _static_fallback_report(
                "resolver_report_copy_failed_static_fallback_used",
                commands=[command],
            )

        if not report_text.strip():
            stderr_tail = self._redact(
                (getattr(completed, "stderr", "") or "")[-2000:],
                secret_values,
            )
            command = {
                "ecosystem": "mobile",
                "command": ["mobile-resolver-report-copy"],
                "exit_code": getattr(completed, "returncode", 1),
                "timed_out": False,
                "stderr_tail": stderr_tail,
            }
            return _static_fallback_report(
                "resolver_report_copy_failed_static_fallback_used",
                commands=[command],
            )

        try:
            parsed_report = json.loads(report_text)
            validated_report = validate_mobile_resolution_report(parsed_report)
        except (json.JSONDecodeError, InvalidMobileResolutionReport) as exc:
            command = {
                "ecosystem": "mobile",
                "command": ["mobile-resolver-report-validate"],
                "exit_code": 1,
                "timed_out": False,
                "stderr_tail": self._redact(str(exc)[-2000:], secret_values),
            }
            return _static_fallback_report(
                "resolver_report_invalid_static_fallback_used",
                commands=[command],
            )
        redacted_report = redact_package_secret_payload(
            dict(validated_report),
            secret_values,
        )
        return redacted_report

    def run_container(self, **kwargs) -> dict[str, Any]:
        network = kwargs["network"]
        phase = str(kwargs.get("phase") or "project_resolve")
        proxy_name = f"{network}-proxy"
        resolver_name = f"{network}-{phase}-resolver"
        helper_image = kwargs.get("helper_image") or self._helper_image
        secret_values = set(kwargs.get("secret_values") or [])
        containers_removed = [proxy_name, resolver_name]

        proxy_command = [
            "docker",
            "run",
            "-d",
            "--name",
            proxy_name,
            "--network",
            network,
            "--network-alias",
            "mobile-egress-proxy",
            "-e",
            f"ALLOWED_HOSTS={self._allowed_hosts(kwargs.get('allowed_destinations') or {})}",
            kwargs["egress_proxy_image"],
        ]
        try:
            self._run(proxy_command)
            self.connect_network(kwargs.get("outbound_network", "bridge"), proxy_name)
            resolver_command = [
                "docker",
                "run",
                "--name",
                resolver_name,
                "--network",
                network,
                "-e",
                "HTTP_PROXY=http://mobile-egress-proxy:3128",
                "-e",
                "HTTPS_PROXY=http://mobile-egress-proxy:3128",
                "-e",
                "ALL_PROXY=http://mobile-egress-proxy:3128",
                "-e",
                "GIT_CONFIG_COUNT=2",
                "-e",
                "GIT_CONFIG_KEY_0=http.proxy",
                "-e",
                "GIT_CONFIG_VALUE_0=http://mobile-egress-proxy:3128",
                "-e",
                "GIT_CONFIG_KEY_1=https.proxy",
                "-e",
                "GIT_CONFIG_VALUE_1=http://mobile-egress-proxy:3128",
            ]
            if kwargs.get("mount_credentials"):
                for key, value in sorted((kwargs.get("credential_env") or {}).items()):
                    resolver_command.extend(["-e", f"{key}={value}"])

            resolver_command.extend(
                [
                    "-v",
                    f"{kwargs['source_volume']}:/src:ro",
                    "-v",
                    f"{kwargs['output_volume']}:/out",
                    "-v",
                    f"{kwargs['cache_volume']}:/cache",
                ]
            )
            if kwargs.get("mount_credentials"):
                resolver_command.extend(
                    ["-v", f"{kwargs['credential_volume']}:/creds:ro"]
                )

            resolver_command.extend(
                [
                    kwargs["resolver_image"],
                    "--source",
                    "/src",
                    "--output",
                    "/out/mobile-resolution-report.json",
                    "--phase",
                    phase,
                ]
            )
            if kwargs.get("prior_report"):
                resolver_command.extend(
                    ["--prior-report", "/out/mobile-resolution-report.json"]
                )

            try:
                completed = self._run(
                    resolver_command,
                    timeout=kwargs.get("timeout_seconds"),
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                return {
                    "exit_code": 124,
                    "logs": self._redact(str(exc), secret_values),
                    "report": _static_fallback_report(
                        "resolver_timeout_static_fallback_used",
                    ),
                    "cleanup": {
                        "containers_removed": containers_removed,
                        "networks_removed": [],
                        "volumes_removed": [],
                    },
                }

            report = self._copy_report(
                kwargs["output_volume"],
                helper_image,
                secret_values,
            )
            logs = self._redact(
                f"{getattr(completed, 'stdout', '')}{getattr(completed, 'stderr', '')}",
                secret_values,
            )
            return {
                "exit_code": getattr(completed, "returncode", 0),
                "logs": logs,
                "report": report,
                "cleanup": {
                    "containers_removed": containers_removed,
                    "networks_removed": [],
                    "volumes_removed": [],
                },
            }
        finally:
            self._cleanup(["docker", "rm", "-f", proxy_name])
            self._cleanup(["docker", "rm", "-f", resolver_name])
