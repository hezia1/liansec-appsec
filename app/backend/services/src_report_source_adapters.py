"""Provider-neutral SRC report source adapter contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal


ExternalStateGroup = Literal[
    "active",
    "confirmed",
    "duplicate",
    "informational",
    "closed_invalid",
    "closed_resolved",
    "historical",
    "unknown",
]


@dataclass(slots=True)
class NormalizedSRCReportEnvelope:
    external_source_key: str
    external_id: str
    title: str | None = None
    url: str | None = None
    state: str | None = None
    state_group: ExternalStateGroup = "unknown"
    severity: str | None = None
    target: str | None = None
    labels: list[str] = field(default_factory=list)
    submitter: str | None = None
    submitted_at: datetime | None = None
    updated_at: datetime | None = None
    body: str | None = None
    raw_metadata: dict[str, Any] = field(default_factory=dict)

    def to_sync_payload(self) -> dict[str, Any]:
        external_raw_metadata = dict(self.raw_metadata)
        if self.updated_at is not None:
            external_raw_metadata.setdefault(
                "updated_at",
                self.updated_at.isoformat(),
            )

        return {
            "external_source_key": self.external_source_key,
            "external_id": self.external_id,
            "external_title": self.title,
            "external_url": self.url,
            "external_state": self.state,
            "external_state_group": self.state_group,
            "external_severity": self.severity,
            "external_target": self.target,
            "external_labels": list(self.labels),
            "submitter_handle": self.submitter,
            "submitted_at": self.submitted_at,
            "raw_text": self.body,
            "external_raw_metadata": external_raw_metadata,
        }
