"""GroupAggregator — dashboard stats + vuln correlation for project groups."""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.db.models import (
    GroupSnapshot,
    Project,
    ProjectVulnerability,
    ScanTask,
)

logger = logging.getLogger(__name__)

# Risk weights per severity level
_RISK_WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5}


class GroupAggregator:
    """Aggregates security metrics across a set of projects in a group."""

    def __init__(self, db: Session):
        self.db = db

    # ------------------------------------------------------------------
    # F1: Dashboard stats
    # ------------------------------------------------------------------

    def get_stats(self, project_ids: List[int]) -> Dict[str, Any]:
        """Realtime severity/status counts from open ProjectVulnerabilities."""
        if not project_ids:
            return {
                "project_count": 0,
                "severity_counts": {},
                "status_counts": {},
                "total_open": 0,
            }

        base = self.db.query(ProjectVulnerability).filter(
            ProjectVulnerability.project_id.in_(project_ids),
        )

        # Severity distribution (open only)
        sev_rows = (
            base.filter(ProjectVulnerability.status == "open")
            .with_entities(
                ProjectVulnerability.severity,
                func.count(ProjectVulnerability.id).label("count"),
            )
            .group_by(ProjectVulnerability.severity)
            .all()
        )
        severity_counts = {row.severity.lower(): row.count for row in sev_rows if row.severity}

        # Status distribution (all statuses)
        status_rows = (
            base.with_entities(
                ProjectVulnerability.status,
                func.count(ProjectVulnerability.id).label("count"),
            )
            .group_by(ProjectVulnerability.status)
            .all()
        )
        status_counts = {row.status: row.count for row in status_rows}

        total_open = sum(
            c for sev, c in severity_counts.items() if sev is not None
        )

        return {
            "project_count": len(project_ids),
            "severity_counts": severity_counts,
            "status_counts": status_counts,
            "total_open": total_open,
        }

    def get_recent_scans(
        self, project_ids: List[int], limit: int = 10
    ) -> List[Dict[str, Any]]:
        """Return recent completed ScanTasks across projects."""
        if not project_ids:
            return []

        rows = (
            self.db.query(ScanTask, Project.name)
            .join(Project, ScanTask.project_id == Project.id)
            .filter(
                ScanTask.project_id.in_(project_ids),
                ScanTask.status == "completed",
            )
            .order_by(ScanTask.id.desc())
            .limit(limit)
            .all()
        )
        import json as _json

        results = []
        for r, project_name in rows:
            # Parse summary JSON for total_findings
            total = 0
            if r.summary:
                try:
                    s = _json.loads(r.summary) if isinstance(r.summary, str) else r.summary
                    total = s.get("total", 0)
                except Exception:
                    pass

            # Derive display type from scan_config (enable_sast / enable_sca)
            display_type = {"ai": "sast", "tool": "sca"}.get(r.scan_type, r.scan_type)
            if r.scan_config:
                try:
                    cfg = _json.loads(r.scan_config) if isinstance(r.scan_config, str) else (r.scan_config or {})
                    has_sast = cfg.get("enable_sast", False)
                    has_sca = cfg.get("enable_sca", False)
                    if has_sast and has_sca:
                        display_type = "sast+sca"
                    elif has_sca:
                        display_type = "sca"
                    elif has_sast:
                        display_type = "sast"
                except Exception:
                    pass

            results.append({
                "scan_id": r.id,
                "project_id": r.project_id,
                "project_name": project_name,
                "scan_type": r.scan_type,
                "display_type": display_type,
                "completed_at": str(r.completed_at) if r.completed_at else str(r.created_at) if r.created_at else None,
                "total_findings": total,
                "display_name": r.display_name,
                "status": r.status,
            })
        return results

    def compute_vuln_trend(
        self, project_ids: List[int], days: int = 30
    ) -> List[Dict[str, Any]]:
        """Daily open-vuln snapshot trend (last N days)."""
        if not project_ids:
            return []

        cutoff = datetime.utcnow() - timedelta(days=days)
        rows = (
            self.db.query(
                func.date(ProjectVulnerability.first_seen_at).label("day"),
                ProjectVulnerability.severity,
                func.count(ProjectVulnerability.id).label("count"),
            )
            .filter(
                ProjectVulnerability.project_id.in_(project_ids),
                ProjectVulnerability.status == "open",
                ProjectVulnerability.first_seen_at >= cutoff,
            )
            .group_by("day", ProjectVulnerability.severity)
            .all()
        )

        trend: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for row in rows:
            sev = row.severity.lower() if row.severity else "unknown"
            trend[str(row.day)][sev] = row.count

        return [
            {"date": day, **sevs} for day, sevs in sorted(trend.items())
        ]

    # ------------------------------------------------------------------
    # F1: Risk scores
    # ------------------------------------------------------------------

    def compute_risk_scores(
        self, project_ids: List[int]
    ) -> List[Dict[str, Any]]:
        """Per-project weighted risk score."""
        if not project_ids:
            return []

        rows = (
            self.db.query(
                ProjectVulnerability.project_id,
                ProjectVulnerability.severity,
                func.count(ProjectVulnerability.id).label("count"),
            )
            .filter(
                ProjectVulnerability.project_id.in_(project_ids),
                ProjectVulnerability.status == "open",
            )
            .group_by(ProjectVulnerability.project_id, ProjectVulnerability.severity)
            .all()
        )

        per_project: Dict[int, Dict[str, int]] = defaultdict(
            lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0}
        )
        for row in rows:
            sev = row.severity.lower() if row.severity else None
            if sev in per_project[row.project_id]:
                per_project[row.project_id][sev] = row.count

        results = []
        for pid in project_ids:
            counts = per_project.get(pid, {"critical": 0, "high": 0, "medium": 0, "low": 0})
            score = self._calculate_project_risk(**counts)
            results.append({"project_id": pid, "risk_score": score, **counts})

        return sorted(results, key=lambda x: x["risk_score"], reverse=True)

    # ------------------------------------------------------------------
    # F2: Vuln correlation
    # ------------------------------------------------------------------

    def get_vuln_correlation(
        self,
        project_ids: List[int],
        view: str = "cve",
        severity: Optional[str] = None,
        status: Optional[str] = None,
        page: int = 1,
        page_size: int = 20,
    ) -> Dict[str, Any]:
        """CVE or component dual-view correlation across projects."""
        if not project_ids:
            return {"view": view, "items": [], "total": 0, "page": page, "page_size": page_size}

        base = self.db.query(ProjectVulnerability).filter(
            ProjectVulnerability.project_id.in_(project_ids),
        )
        if severity:
            base = base.filter(func.lower(ProjectVulnerability.severity) == severity.lower())
        if status:
            base = base.filter(ProjectVulnerability.status == status)
        else:
            # Default: only open vulns — prevents fixed/suppressed PVs from
            # accumulating in the correlation over time (auto-growing "Unknown" bug).
            base = base.filter(ProjectVulnerability.status == "open")

        pvs = base.all()

        if view == "cve":
            items, total = self._correlate_by_cve(pvs, page, page_size)
        else:
            items, total = self._correlate_by_component(pvs, page, page_size)

        return {
            "view": view,
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
        }

    def _correlate_by_cve(
        self, pvs: list, page: int, page_size: int
    ) -> tuple:
        """Group PVs by cve_id, sort by affected_count desc."""
        # Build project name lookup
        project_ids = {pv.project_id for pv in pvs}
        project_map = {}
        if project_ids:
            rows = self.db.query(Project.id, Project.name).filter(
                Project.id.in_(project_ids)
            ).all()
            project_map = {r.id: r.name for r in rows}

        groups: Dict[str, Dict[str, Any]] = {}
        for pv in pvs:
            # Skip noise: PVs with no title AND no cve_id AND no severity
            # are phantom entries that provide no actionable information.
            if not pv.cve_id and not pv.title and not pv.severity:
                continue
            key = pv.cve_id or pv.fingerprint
            if key not in groups:
                groups[key] = {
                    "cve_id": pv.cve_id,
                    "title": pv.title,
                    "severity": pv.severity.lower() if pv.severity else None,
                    "affected_projects": {},  # project_id -> details
                    "count": 0,
                    "open_count": 0,
                }
            pid = pv.project_id
            if pid not in groups[key]["affected_projects"]:
                groups[key]["affected_projects"][pid] = {
                    "project_id": pid,
                    "project_name": project_map.get(pid, f"Project {pid}"),
                    "package_name": pv.package_name,
                    "package_version": pv.package_version,
                    "status": pv.status,
                }
            groups[key]["count"] += 1
            if pv.status == "open":
                groups[key]["open_count"] += 1

        items = sorted(
            groups.values(), key=lambda x: len(x["affected_projects"]), reverse=True
        )
        for idx, item in enumerate(items):
            item["affected_count"] = len(item["affected_projects"])
            item["affected_projects"] = list(item["affected_projects"].values())
            # Stable unique key for React rowKey (cve_id or index-based)
            item["key"] = item.get("cve_id") or f"vuln-{idx}"

        total = len(items)
        start = (page - 1) * page_size
        return items[start : start + page_size], total

    def _correlate_by_component(
        self, pvs: list, page: int, page_size: int
    ) -> tuple:
        """Group PVs by package_name + package_version."""
        # Build project name lookup
        project_ids = {pv.project_id for pv in pvs}
        project_map = {}
        if project_ids:
            rows = self.db.query(Project.id, Project.name).filter(
                Project.id.in_(project_ids)
            ).all()
            project_map = {r.id: r.name for r in rows}

        groups: Dict[str, Dict[str, Any]] = {}
        for pv in pvs:
            if not pv.package_name:
                continue
            # Skip noise: PVs with no severity are phantom entries
            if not pv.severity:
                continue
            key = f"{pv.package_name}@{pv.package_version or 'unknown'}"
            if key not in groups:
                groups[key] = {
                    "component": pv.package_name,
                    "package_name": pv.package_name,
                    "package_version": pv.package_version,
                    "affected_projects": {},
                    "vuln_count": 0,
                    "cve_count": 0,
                    "cve_ids": [],
                    "cve_details": {},  # cve_id -> severity
                    "severities": set(),
                }
            pid = pv.project_id
            if pid not in groups[key]["affected_projects"]:
                groups[key]["affected_projects"][pid] = {
                    "project_id": pid,
                    "project_name": project_map.get(pid, f"Project {pid}"),
                }
            groups[key]["vuln_count"] += 1
            if pv.cve_id and pv.cve_id not in groups[key]["cve_details"]:
                groups[key]["cve_ids"].append(pv.cve_id)
                groups[key]["cve_details"][pv.cve_id] = {
                    "cve_id": pv.cve_id,
                    "severity": pv.severity.lower() if pv.severity else "unknown",
                    "title": pv.title,
                }
                groups[key]["cve_count"] += 1
            if pv.severity:
                groups[key]["severities"].add(pv.severity.lower())

        items = sorted(
            groups.values(), key=lambda x: x["vuln_count"], reverse=True
        )
        for idx, item in enumerate(items):
            item["affected_count"] = len(item["affected_projects"])
            item["affected_projects"] = list(item["affected_projects"].values())
            item["severities"] = list(item["severities"])
            item["cve_details"] = list(item["cve_details"].values())
            # Stable unique key for React rowKey
            item["key"] = f"{item['package_name']}@{item.get('package_version') or 'unknown'}-{idx}"

        total = len(items)
        start = (page - 1) * page_size
        return items[start : start + page_size], total

    # ------------------------------------------------------------------
    # Snapshot persistence
    # ------------------------------------------------------------------

    def save_snapshot(
        self, group_id: int, snapshot_type: str, data: Dict[str, Any]
    ) -> None:
        """Upsert a precomputed snapshot by (group_id, snapshot_type)."""
        existing = (
            self.db.query(GroupSnapshot)
            .filter(
                GroupSnapshot.group_id == group_id,
                GroupSnapshot.snapshot_type == snapshot_type,
            )
            .first()
        )
        if existing:
            existing.data = data
            existing.computed_at = datetime.utcnow()
        else:
            snap = GroupSnapshot(
                group_id=group_id,
                snapshot_type=snapshot_type,
                data=data,
                computed_at=datetime.utcnow(),
            )
            self.db.add(snap)
        self.db.commit()

    def get_snapshot(
        self, group_id: int, snapshot_type: str
    ) -> Optional[Dict[str, Any]]:
        """Read a precomputed snapshot."""
        row = (
            self.db.query(GroupSnapshot)
            .filter(
                GroupSnapshot.group_id == group_id,
                GroupSnapshot.snapshot_type == snapshot_type,
            )
            .first()
        )
        if not row:
            return None
        return {
            "snapshot_type": row.snapshot_type,
            "data": row.data,
            "computed_at": str(row.computed_at),
        }

    # ------------------------------------------------------------------
    # Per-project summaries (for member projects table)
    # ------------------------------------------------------------------

    def get_project_summaries(
        self, project_ids: List[int]
    ) -> List[Dict[str, Any]]:
        """Per-project open vuln count, scan count, and risk score."""
        if not project_ids:
            return []

        # Open vuln counts per project
        vuln_rows = (
            self.db.query(
                ProjectVulnerability.project_id,
                func.count(ProjectVulnerability.id).label("count"),
            )
            .filter(
                ProjectVulnerability.project_id.in_(project_ids),
                ProjectVulnerability.status == "open",
            )
            .group_by(ProjectVulnerability.project_id)
            .all()
        )
        vuln_map = {r.project_id: r.count for r in vuln_rows}

        # Scan counts per project
        scan_rows = (
            self.db.query(
                ScanTask.project_id,
                func.count(ScanTask.id).label("count"),
            )
            .filter(
                ScanTask.project_id.in_(project_ids),
                ScanTask.status == "completed",
            )
            .group_by(ScanTask.project_id)
            .all()
        )
        scan_map = {r.project_id: r.count for r in scan_rows}

        # Risk scores (reuse existing method)
        risk_list = self.compute_risk_scores(project_ids)
        risk_map = {r["project_id"]: r["risk_score"] for r in risk_list}

        return [
            {
                "project_id": pid,
                "open_vulns": vuln_map.get(pid, 0),
                "scan_count": scan_map.get(pid, 0),
                "risk_score": round(risk_map.get(pid, 0.0), 1),
            }
            for pid in project_ids
        ]

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _calculate_project_risk(
        critical: int = 0, high: int = 0, medium: int = 0, low: int = 0
    ) -> float:
        """Weighted risk score capped at 10.0.

        Formula: sum(count * weight) / total_count, capped at 10.
        With no vulns returns 0.0.
        """
        total = critical + high + medium + low
        if total == 0:
            return 0.0
        weighted = (
            critical * _RISK_WEIGHTS["critical"]
            + high * _RISK_WEIGHTS["high"]
            + medium * _RISK_WEIGHTS["medium"]
            + low * _RISK_WEIGHTS["low"]
        )
        return min(weighted / total, 10.0)
