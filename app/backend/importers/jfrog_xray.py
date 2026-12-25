"""JFrog Xray report parser."""

import json
import logging

from backend.importers.base import ReportParser

logger = logging.getLogger(__name__)


class JFrogXrayParser(ReportParser):

    @property
    def source_name(self) -> str:
        return "jfrog_xray"

    def detect(self, raw_data: str | dict) -> bool:
        """Detect JFrog Xray format by looking for characteristic fields."""
        data = self._ensure_dict(raw_data)
        if not data:
            return False
        # Xray reports typically have "violations" or "vulnerabilities" with "component_id"
        if "violations" in data:
            return True
        vulns = data.get("vulnerabilities", data.get("security_violations", []))
        if vulns and isinstance(vulns, list) and len(vulns) > 0:
            first = vulns[0]
            if isinstance(first, dict) and ("component_id" in first or "issue_id" in first or "cve" in first):
                return True
        return False

    def parse(self, raw_data: str | dict) -> list[dict]:
        data = self._ensure_dict(raw_data)
        if not data:
            return []

        findings = []
        # Handle both "violations" and "vulnerabilities" keys
        items = data.get("violations", data.get("vulnerabilities", data.get("security_violations", [])))
        if not isinstance(items, list):
            return []

        for item in items:
            severity = (item.get("severity", "") or "").upper()
            if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                severity = self._map_severity(severity)

            cves = item.get("cves", [])
            cve_id = cves[0].get("cve", "") if cves and isinstance(cves[0], dict) else item.get("cve", "")

            components = item.get("impacted_artifacts", item.get("components", []))
            package = ""
            version = ""
            fix_version = ""
            if components and isinstance(components[0], dict):
                comp = components[0]
                package = comp.get("display_name", comp.get("name", comp.get("component_id", "")))
                version = comp.get("version", "")
                fix_versions = comp.get("fixed_versions", [])
                fix_version = fix_versions[0] if fix_versions else ""
            elif "component_id" in item:
                package = item["component_id"]

            findings.append({
                "title": item.get("summary", f"{cve_id} in {package}"),
                "severity": severity,
                "description": item.get("description", ""),
                "cve_id": cve_id,
                "package_name": package,
                "package_version": version,
                "fix_version": fix_version,
                "raw_json": json.dumps(item),
            })

        return findings

    @staticmethod
    def _map_severity(sev: str) -> str:
        mapping = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFORMATION": "INFO"}
        return mapping.get(sev.upper(), "MEDIUM")

    @staticmethod
    def _ensure_dict(raw_data: str | dict) -> dict | None:
        if isinstance(raw_data, dict):
            return raw_data
        try:
            return json.loads(raw_data)
        except (json.JSONDecodeError, TypeError):
            return None
