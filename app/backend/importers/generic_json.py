"""Generic JSON report parser — fallback for unknown formats."""

import json
import logging

from backend.importers.base import ReportParser

logger = logging.getLogger(__name__)


class GenericJSONParser(ReportParser):

    @property
    def source_name(self) -> str:
        return "manual"

    def detect(self, raw_data: str | dict) -> bool:
        """Always matches as fallback."""
        data = self._ensure_dict(raw_data)
        return data is not None

    def parse(self, raw_data: str | dict) -> list[dict]:
        data = self._ensure_dict(raw_data)
        if not data:
            return []

        findings = []

        # Try common patterns
        items = []
        if isinstance(data, list):
            items = data
        elif "findings" in data:
            items = data["findings"]
        elif "vulnerabilities" in data:
            items = data["vulnerabilities"]
        elif "results" in data:
            items = data["results"]
        elif "issues" in data:
            items = data["issues"]

        if not isinstance(items, list):
            return []

        for item in items:
            if not isinstance(item, dict):
                continue
            findings.append({
                "title": item.get("title", item.get("name", item.get("id", "Unknown"))),
                "severity": (item.get("severity", item.get("level", "MEDIUM")) or "MEDIUM").upper(),
                "description": item.get("description", item.get("message", "")),
                "cve_id": item.get("cve_id", item.get("cve", item.get("id", ""))),
                "package_name": item.get("package_name", item.get("package", item.get("component", ""))),
                "package_version": item.get("package_version", item.get("version", "")),
                "fix_version": item.get("fix_version", item.get("fixed_version", "")),
                "raw_json": json.dumps(item),
            })

        return findings

    @staticmethod
    def _ensure_dict(raw_data: str | dict) -> dict | list | None:
        if isinstance(raw_data, (dict, list)):
            return raw_data
        try:
            return json.loads(raw_data)
        except (json.JSONDecodeError, TypeError):
            return None
