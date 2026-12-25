"""Graph orchestrator — coordinates graph build, PV sync, and skill evolution.

P3: Post-scan sync hook (incremental graph update + PV sync).
P4: Full evolution conditions + independent build API.
"""

import logging
import os
import re
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


def post_scan_sync(
    project_id: int,
    scan_id: int,
    workspace_dir: str,
    scan_mode: str,
    skill_name: str | None = None,
    scan_output: str = "",
    findings: list | None = None,
) -> None:
    """Sync graph, PV, and knowledge after scan completes.

    Called from scan_task.py after reconciler finishes.
    Delegates to post_scan_evolution for graph build + PV sync to avoid duplicate work.
    """
    # Delegate to post_scan_evolution (single pipeline for graph build + sync + evolution)
    post_scan_evolution(
        project_id=project_id,
        scan_id=scan_id,
        workspace_dir=workspace_dir,
        scan_mode=scan_mode,
        skill_name=skill_name,
        scan_output=scan_output,
        findings=findings,
    )


def post_scan_evolution(
    project_id: int,
    scan_id: int,
    workspace_dir: str,
    scan_mode: str,
    skill_name: str | None = None,
    scan_output: str = "",
    findings: list | None = None,
) -> None:
    """Full post-scan pipeline: graph build + PV sync + annotation + coverage + evolution."""
    from backend.core.database import SessionLocal
    from backend.services.graph_builder import GraphBuilder

    db = SessionLocal()
    try:
        gb = GraphBuilder(project_id)

        # 1. Build graph if not exists, or incremental update
        if workspace_dir and os.path.isdir(workspace_dir):
            if not gb.graph_db.exists():
                logger.info(f"First-time graph build for project {project_id}")
                gb.build(workspace_dir)
            else:
                gb.ensure_fresh(workspace_dir, scan_mode)
            gb.update_project_model(db)

        # 2. PV + hotspot sync
        skill_dir = _find_skill_dir(skill_name)
        if skill_dir and gb.graph_db.exists():
            from backend.services.knowledge_sync import (
                sync_pv_to_findings,
                generate_hotspots_md,
                generate_architecture_md,
                generate_business_context_md,
            )
            sync_pv_to_findings(project_id, skill_dir, db)
            generate_hotspots_md(gb, project_id, skill_dir, db)

            # 3. Architecture + business context refresh if structural changes
            metadata = gb._load_metadata()
            if metadata.get("build_type") == "full":
                generate_architecture_md(gb, skill_dir)
                generate_business_context_md(gb, skill_dir)

            # 4. Skill evolution (save community count for next comparison)
            if should_evolve_skill(project_id, db, gb):
                evolve_skill(project_id, skill_dir, db, gb)
                # Persist community count after evolution (moved from should_evolve_skill)
                metadata = gb._load_metadata()
                metadata["community_count"] = len(gb.query_communities())
                gb._save_metadata(metadata)

        # 5. Annotate graph nodes with newly created PVs
        if gb.graph_db.exists():
            try:
                from backend.db.models import ProjectVulnerability
                new_pvs = (
                    db.query(ProjectVulnerability)
                    .filter(
                        ProjectVulnerability.project_id == project_id,
                        ProjectVulnerability.first_seen_scan_id == scan_id,
                    )
                    .all()
                )
                if new_pvs:
                    gb.annotate_with_pv(new_pvs)
                    logger.info(
                        f"Annotated graph with {len(new_pvs)} new PVs "
                        f"for project {project_id}, scan {scan_id}"
                    )
            except Exception as e:
                logger.warning(f"PV graph annotation failed (non-blocking): {e}")

        # 6. Coverage check
        if findings is not None and gb.graph_db.exists():
            from backend.services.skill_evolver import ScanCoverageTracker
            tracker = ScanCoverageTracker(gb)
            expected = tracker.compute_expected_scope(scan_mode)
            warnings = tracker.check_coverage(expected, findings, scan_output)
            if warnings:
                logger.warning(f"Scan {scan_id} coverage warnings: {warnings}")

    except Exception as e:
        logger.error(f"post_scan_evolution failed: {e}", exc_info=True)
    finally:
        db.close()


def _find_skill_dir(skill_name: str | None) -> Path | None:
    """Find skill directory on disk."""
    if not skill_name:
        return None
    from backend.services.skill_matcher import SKILLS_BASE_DIR
    skill_dir = Path(SKILLS_BASE_DIR) / skill_name
    return skill_dir if skill_dir.is_dir() else None


def should_evolve_skill(project_id: int, db: Session, gb=None) -> bool:
    """Check if skill needs evolution based on 4 conditions (design spec P4).

    Conditions:
    1. New PVs >= 3 in last 7 days
    2. New code modules detected (community count changed)
    3. FP rate > 30%
    4. 3 consecutive scans with no new findings (mark low-risk)
    """
    from backend.db.models import ProjectVulnerability

    # Condition 1: New PVs >= 3
    recent_cutoff = datetime.utcnow() - timedelta(days=7)
    recent_pvs = (
        db.query(ProjectVulnerability)
        .filter(
            ProjectVulnerability.project_id == project_id,
            ProjectVulnerability.created_at >= recent_cutoff,
        )
        .count()
    )
    if recent_pvs >= 3:
        return True

    # Condition 2: New code modules (compare community count with metadata)
    if gb and gb.graph_db.exists():
        metadata = gb._load_metadata()
        prev_count = metadata.get("community_count", 0)
        current_communities = gb.query_communities()
        if len(current_communities) != prev_count:
            return True

    # Condition 3: FP rate > 30%
    total_pvs = db.query(ProjectVulnerability).filter(ProjectVulnerability.project_id == project_id).count()
    fp_pvs = db.query(ProjectVulnerability).filter(
        ProjectVulnerability.project_id == project_id,
        ProjectVulnerability.status == "false_positive",
    ).count()
    if total_pvs > 5 and fp_pvs / total_pvs > 0.3:
        return True

    # Condition 4: 3 consecutive scans with no new findings
    # (Deferred - complex to implement, requires scan history tracking)

    return False


def evolve_skill(project_id: int, skill_dir: Path, db: Session, gb=None) -> None:
    """Evolve skill: auto-fix + audit routing table update."""
    from backend.services.skill_evolver import validate_skill, auto_fix_skill
    from backend.db.models import Project

    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        return

    lang = project.language or "python"

    # 1. Quality gate auto-fix
    issues = validate_skill(skill_dir, [lang])
    if issues:
        auto_fix_skill(skill_dir, issues, [lang])
        logger.info(f"Evolved skill for project {project_id}: fixed {len(issues)} issues")

    # 2. Update audit routing table in SKILL.md
    if gb and gb.graph_db.exists():
        _update_audit_routing_table(gb, project_id, skill_dir, db)


def _update_audit_routing_table(
    graph_builder, project_id: int, skill_dir: Path, db: Session
) -> None:
    """Generate/update audit routing table section in SKILL.md.

    Creates a markdown table mapping code modules (communities) to
    business context, trust boundaries, historical vulns, and audit priority.
    """
    communities = graph_builder.query_communities()
    if not communities:
        return

    from backend.services.knowledge_sync import load_business_knowledge
    knowledge = load_business_knowledge(graph_builder)

    # Build module -> domain mapping
    module_domain_map = {}
    for domain in knowledge.get("business_domains", []):
        for mod in domain.get("modules", []):
            module_domain_map[mod] = domain

    # Build PV history per module path
    from backend.db.models import ProjectVulnerability
    pvs = db.query(ProjectVulnerability).filter(ProjectVulnerability.project_id == project_id).all()
    pv_by_path = {}
    for pv in pvs:
        fp = getattr(pv, "file_path", "")
        pv_by_path.setdefault(fp, []).append(pv)

    # Generate routing table
    lines = ["\n## Audit Routing Table (auto-generated from code graph)\n"]
    for i, community in enumerate(communities):
        name = community.get("name", f"Module {i+1}")
        node_count = community.get("node_count", "?")
        path = community.get("path", "")

        domain = module_domain_map.get(name, {})
        trust = domain.get("trust_boundary", "internal")
        critical = domain.get("security_critical", False)
        domain_name = domain.get("name", "Unmapped")

        # Count historical vulns for this module
        module_pvs = [pv for fp, pv_list in pv_by_path.items() if fp.startswith(path) for pv in pv_list]
        open_pvs = [pv for pv in module_pvs if getattr(pv, "status", "") == "open"]
        pv_items = []
        for pv in module_pvs[:3]:
            cwe_ids = getattr(pv, "cwe_ids", [])
            cwe = cwe_ids[0] if cwe_ids else "?"
            pv_items.append(f"PV-{pv.id} ({cwe}, {getattr(pv, 'status', '?')})")
        pv_summary = ", ".join(pv_items)

        priority = "P0" if critical or open_pvs else "P2"

        lines.append(f"### Module {i+1}: {name}/ (Community, {node_count} nodes)")
        lines.append(f"- **Business Domain**: {domain_name} {'⚠️ security_critical' if critical else ''}")
        lines.append(f"- **Trust Boundary**: {trust}")
        if pv_summary:
            lines.append(f"- **Historical Vulns**: {pv_summary}")
        lines.append(f"- **Audit Priority**: {priority}")
        lines.append("")

    routing_md = "\n".join(lines)

    # Insert/replace routing table in SKILL.md
    skill_md_path = skill_dir / "SKILL.md"
    if skill_md_path.exists():
        content = skill_md_path.read_text(encoding="utf-8")
        # Replace existing routing table or append
        # Pattern matches the header line plus everything up to the next ## heading
        # or end-of-file. re.DOTALL ensures multi-line module entries (### blocks
        # with child list items) are fully captured instead of being left behind,
        # which previously caused duplicate appending.
        pattern = r'\n## Audit Routing Table \(auto-generated.*?(?=\n## |\Z)'
        if re.search(pattern, content, re.DOTALL):
            content = re.sub(pattern, routing_md + "\n", content, flags=re.DOTALL)
        else:
            content += "\n" + routing_md
        skill_md_path.write_text(content, encoding="utf-8")
        logger.info(f"Updated audit routing table in SKILL.md for project {project_id}")
