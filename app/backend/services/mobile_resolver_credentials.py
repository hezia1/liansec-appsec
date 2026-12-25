"""Runtime-only credential materialization for mobile resolver containers."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from backend.services.package_credential_resolver import (
    PackageCredentialContext,
    redact_package_secret_payload,
)


@dataclass
class MobileResolverCredentialMaterialization:
    env: dict[str, str] = field(default_factory=dict)
    files: list[str] = field(default_factory=list)
    secrets: list[str] = field(default_factory=list)

    def redacted(self) -> dict:
        return redact_package_secret_payload(
            {"env": self.env, "files": self.files},
            set(self.secrets),
        )


def _host(url: str) -> str | None:
    try:
        return urlparse(url).hostname
    except ValueError:
        return None


def _paths_overlap(left: Path, right: Path) -> bool:
    return left == right or left in right.parents or right in left.parents


def materialize_mobile_resolver_credentials(
    context: PackageCredentialContext | None,
    runtime_dir: Path,
    source_dir: Path,
    allowed_ecosystems: set[str],
) -> MobileResolverCredentialMaterialization:
    if _paths_overlap(runtime_dir.resolve(), source_dir.resolve()):
        raise RuntimeError("runtime credential directory must not overlap the source tree")

    result = MobileResolverCredentialMaterialization()
    if context is None:
        return result

    credentials = [
        credential
        for credential in context.credentials
        if credential.ecosystem in allowed_ecosystems
        and credential.ecosystem != "hvigor"
    ]
    if not credentials:
        return result

    runtime_dir.mkdir(parents=True, exist_ok=True)
    netrc_lines = []
    ohpm_lines = []
    for credential in credentials:
        host = _host(credential.registry_url)
        if not host:
            continue
        result.secrets.append(credential.secret)
        username = credential.username or "token"
        netrc_lines.append(
            f"machine {host}\n  login {username}\n  password {credential.secret}\n"
        )
        if credential.ecosystem == "ohpm":
            ohpm_lines.append(f"registry={credential.registry_url}\n")
            ohpm_lines.append(f"//{host}/:_authToken={credential.secret}\n")

    if netrc_lines:
        netrc_path = runtime_dir / ".netrc"
        netrc_path.write_text("".join(netrc_lines), encoding="utf-8")
        netrc_path.chmod(0o600)
        result.env["NETRC"] = str(netrc_path)
        result.files.append(str(netrc_path))
    if ohpm_lines and "ohpm" in allowed_ecosystems:
        ohpm_path = runtime_dir / ".ohpmrc"
        ohpm_path.write_text("".join(ohpm_lines), encoding="utf-8")
        ohpm_path.chmod(0o600)
        result.env["OHPM_HOME"] = str(runtime_dir)
        result.files.append(str(ohpm_path))

    return result
