"""Safe discovery and policy helpers for Container/IaC scan targets."""

from __future__ import annotations

import os
from pathlib import Path

from backend.core.config import get_setting
from backend.services.container_iac.models import (
    ContainerIacInventory,
    ContainerIacTarget,
    TOOL_CHECKOV,
    TOOL_KUBESEC,
    TOOL_TFLINT,
    TOOL_TRIVY,
)


_SKIPPED_DIRS = {
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "venv",
}


def _max_discovery_files() -> int:
    try:
        value = int(get_setting("container_iac_max_discovery_files", "5000"))
    except (TypeError, ValueError):
        value = 5000
    return value if value > 0 else 5000


def _is_within_root(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root)
    except (OSError, ValueError):
        return False
    return True


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _safe_walk(root: Path, partial_reasons: list[str]):
    count = 0
    max_files = _max_discovery_files()
    for current, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in _SKIPPED_DIRS]
        for name in files:
            path = Path(current) / name
            if path.is_symlink() or not _is_within_root(root, path):
                continue
            count += 1
            if count > max_files:
                partial_reasons.append("max_discovery_files_exceeded")
                return
            yield path


def discover_container_iac_targets(workspace_dir: str) -> ContainerIacInventory:
    root = Path(workspace_dir).resolve()
    inventory = ContainerIacInventory(root=str(root))
    if not root.is_dir():
        inventory.partial_reasons.append("workspace_missing")
        return inventory

    for path in _safe_walk(root, inventory.partial_reasons):
        rel = _rel(root, path)
        lower_rel = rel.lower()
        name = path.name
        lower_name = name.lower()
        suffix = path.suffix.lower()

        if (
            name == "Dockerfile"
            or name.startswith("Dockerfile.")
            or name.endswith(".Dockerfile")
        ):
            inventory.targets.append(
                ContainerIacTarget("dockerfile", rel, (TOOL_TRIVY, TOOL_CHECKOV))
            )
        elif name == ".dockerignore":
            inventory.targets.append(ContainerIacTarget("dockerignore", rel, ("ai",)))
        elif lower_name in {
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
        }:
            inventory.targets.append(
                ContainerIacTarget("compose", rel, (TOOL_TRIVY, TOOL_CHECKOV))
            )
        elif suffix in {".yaml", ".yml"} and _looks_like_kubernetes_path(rel, path):
            inventory.targets.append(
                ContainerIacTarget(
                    "kubernetes",
                    rel,
                    (TOOL_KUBESEC, TOOL_CHECKOV, TOOL_TRIVY),
                )
            )
        elif name == "Chart.yaml":
            inventory.targets.append(
                ContainerIacTarget(
                    "helm",
                    rel,
                    (TOOL_KUBESEC, TOOL_CHECKOV, TOOL_TRIVY),
                )
            )
        elif lower_name in {"kustomization.yaml", "kustomization.yml"}:
            inventory.targets.append(
                ContainerIacTarget(
                    "kustomize",
                    rel,
                    (TOOL_KUBESEC, TOOL_CHECKOV, TOOL_TRIVY),
                )
            )
        elif suffix == ".tf":
            inventory.targets.append(
                ContainerIacTarget(
                    "terraform",
                    rel,
                    (TOOL_CHECKOV, TOOL_TRIVY, TOOL_TFLINT),
                )
            )
        elif suffix in {".json", ".yaml", ".yml"} and "cloudformation" in lower_rel:
            inventory.targets.append(
                ContainerIacTarget(
                    "cloudformation",
                    rel,
                    (TOOL_CHECKOV, TOOL_TRIVY),
                )
            )
        elif lower_rel.startswith(".github/workflows/"):
            inventory.targets.append(ContainerIacTarget("cicd", rel, (TOOL_CHECKOV,)))
        elif lower_name in {".gitlab-ci.yml", "bitbucket-pipelines.yml"}:
            inventory.targets.append(ContainerIacTarget("cicd", rel, (TOOL_CHECKOV,)))

    return inventory


def _looks_like_kubernetes_path(rel: str, path: Path) -> bool:
    lower = rel.lower()
    if any(
        token in lower
        for token in (
            "/charts/",
            "/deploy/",
            "/helm/",
            "/k8s/",
            "/kubernetes/",
            "/manifests/",
        )
    ):
        return True
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            head = handle.read(512).lower()
    except OSError:
        return False
    return "apiversion:" in head and "kind:" in head


def has_relevant_container_iac_changes(changed_files: list[str] | None) -> bool:
    for rel in changed_files or []:
        lower = rel.replace("\\", "/").lower()
        name = lower.rsplit("/", 1)[-1]
        if name.startswith("dockerfile") or name in {
            ".dockerignore",
            "compose.yaml",
            "compose.yml",
            "docker-compose.yaml",
            "docker-compose.yml",
        }:
            return True
        if name in {
            ".gitlab-ci.yml",
            "bitbucket-pipelines.yml",
            "chart.yaml",
            "kustomization.yaml",
            "kustomization.yml",
        }:
            return True
        if lower.startswith(".github/workflows/"):
            return True
        if lower.endswith(".tf"):
            return True
        if lower.endswith((".yaml", ".yml")) and any(
            token in lower
            for token in (
                "charts",
                "cloudformation",
                "deploy",
                "helm",
                "k8s",
                "kubernetes",
                "manifests",
            )
        ):
            return True
    return False


def resolve_container_iac_policy(
    policy_mode: str | None,
    changed_files: list[str] | None,
    *,
    has_repo_targets: bool,
    scan_mode: str = "pr",
) -> bool:
    mode = (policy_mode or "auto").strip().lower()
    if mode in {"on", "true", "1", "yes"}:
        return True
    if mode in {"off", "false", "0", "no"}:
        return False
    if scan_mode.strip().lower() == "full":
        return has_repo_targets
    return has_relevant_container_iac_changes(changed_files)
