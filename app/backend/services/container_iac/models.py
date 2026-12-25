from __future__ import annotations

from dataclasses import dataclass, field


SOURCE_CLASS = "container_iac"
TOOL_TRIVY = "trivy"
TOOL_KUBESEC = "kubesec"
TOOL_CHECKOV = "checkov"
TOOL_TFLINT = "tflint"
SOURCE_CIAC_AI_DENOISE = "ciac_ai_denoise"
SOURCE_CIAC_AI_SEMANTIC = "ciac_ai_semantic"


@dataclass(frozen=True)
class ContainerIacTarget:
    kind: str
    path: str
    tool_hints: tuple[str, ...] = ()


@dataclass
class ContainerIacInventory:
    root: str
    targets: list[ContainerIacTarget] = field(default_factory=list)
    partial_reasons: list[str] = field(default_factory=list)

    @property
    def has_targets(self) -> bool:
        return bool(self.targets)

    def by_kind(self) -> dict[str, list[str]]:
        grouped: dict[str, list[str]] = {}
        for target in self.targets:
            grouped.setdefault(target.kind, []).append(target.path)
        return grouped


@dataclass
class ContainerIacScanResult:
    status: str
    findings: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
