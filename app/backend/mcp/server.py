#!/usr/bin/env python3
"""LianSec Diagnostic MCP Server.

Provides diagnostic and platform observation tools via MCP stdio protocol.

Usage:
    python -m backend.mcp.server

Environment Variables:
    LIANSEC_MCP_TOKEN: Auth token for MCP client connections
    LIANSEC_MCP_USER_ID: User ID to impersonate (for project access)
    LIANSEC_MCP_USER_ROLE: User role for permission checks (default: viewer)
"""

import asyncio
import logging
import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from mcp.server.fastmcp import FastMCP
from sqlalchemy import text

from backend.core.database import SessionLocal, engine
from backend.core.config import config

logger = logging.getLogger(__name__)

# -----------------------------------------------------------------------------
# FastMCP Server
# -----------------------------------------------------------------------------
mcp = FastMCP(
    name="liansec",
    instructions="""LianSec Security Platform - MCP Tools

Operational rule: prefer bounded security-admin analytics tools for broad questions.
Use legacy list_* tools only for small pages; they return compact fields and cap limit at 20.

Platform tools (compact project/scan/vuln data):
- list_projects(limit, offset) - List accessible projects, compact fields only
- get_project(id) - Project details + stats
- list_scans(project_id?, status?, limit, offset) - List scans, compact fields only
- get_scan(id) - Scan details + findings summary
- list_vulnerabilities(project_id, severity?, status?, limit, offset) - List vulns, compact fields only
- trigger_scan(project_id, scan_type) - Trigger new scan (requires user+ role)

Security admin analytics tools:
- search_projects(project_query?, group_query?, language?, limit) - Fuzzy project/group search
- get_latest_scan(project_query?, group_query?, scan_type?, branch?) - Latest completed scan lookup
- aggregate_findings(filters, group_by) - Severity/status/source aggregation
- list_findings_by_project(filters, limit_per_project, include_fix_summary)
  - Grouped findings for reports
- scan_health_summary(scan_type?, project_query?, group_query?, time_range?)
  - Scan operations health
- classify_findings(filters?, group_by?) - Finding classification by security/project/source/location
- remediation_progress(filters?, group_by?) - Vulnerability lifecycle progress and MTTR
- sca_exposure_search(component_query?, version_range?, cve?, license_query?, direct_only?,
  project_ids?, group_query?, group_ids?, latest_only?, branch?, limit?)
  - Dependency/CVE/license exposure search across latest SBOMs
- finding_detail(finding_id?, project_vulnerability_id?, scan_id?, fingerprint?,
  project_id?, project_query?, cve?, package_query?, package_name?)
  - One finding/vulnerability detail

Chat tools (actions from AI chat):
- retest_vulns(project_name, vuln_ids, branch) - Retest vulnerabilities
- search_components(name, version?, min_version?, max_version?) - Search SBOM across projects (0-day/supply chain)

SCA tools (dependency analysis):
- get_dependency_graph(project_id, max_depth=3) - Dependency edges with direct/transitive classification
- get_upgrade_plan(project_id, component_name?) - Graph-aware upgrade levers
- search_cves(project_id, keyword, limit=50) - Search CVEs across project SBOM

Graph tools (code structure analysis):
- get_security_graph(project_id) - Code graph nodes, edges, communities, business knowledge
- get_graph_status(project_id) - Graph build + knowledge extraction status
- build_graph(project_id) - Trigger async graph build (requires user+ role)
- list_skills(project_id) - List skill mappings with quality gate results

Skill feedback tools (false-positive calibration):
- skill_feedback_context(source_type, source_id, target_skill_id?, false_positive_reason?)
  - Build redacted context for a finding/vulnerability
- read_skill_content(skill_id) - Read proposal-safe Skill content and content hash
- propose_skill_patch(...) - Create a reviewed proposal record only; does not apply changes
- list_skill_patch_proposals(status?, skill_id?, limit?) - List visible proposals
- get_skill_patch_proposal(proposal_id) - Get one visible proposal

Security task read tools (cross-domain task/report visibility):
- list_security_tasks(kinds?, project_query?, group_query?, status?, severity?, branch?, time_range?)
  - Unified compact timeline across ScanTask, Agent Scan, Vuln Test, SRC reports, periodic executions, and batch jobs
- get_security_task(kind, id, include_findings?) - Typed detail lookup from a list_security_tasks task_ref
- security_task_health_summary(kinds?, project_query?, group_query?, time_range?, group_by?)
  - Status/severity health across all visible security task domains
- list_agent_scan_tasks(...) / get_agent_scan_task(task_id) - Agent Scan read detail
- list_vuln_tests(...) - DAST/Vuln Test task list
- list_src_reports(...) / get_src_report(report_id) - SRC report and finding read detail
- list_src_periodic_tasks(...) - SRC periodic sync task list
- list_batch_jobs(...) - Batch job progress list

Diagnostic tools (observability):
- query_errors(project?, since?, until?, status_code?, limit, offset) - Search request_errors
- read_logs(trace_id?, module?, level?, since?, until?, limit, offset) - Read structured logs
- analyze_trace(trace_id) - Full trace analysis (error + logs + audit)
- system_info() - Version, DB, OS, disk, task stats
- export_diagnostic(trace_id?, since?, until?) - Diagnostic package (redacted)
- export_task_diagnostic(project_id, type, id?, name?, hours?) - Task-level diagnostic export
- get_vuln_test(vuln_test_id) - VulnTest details + execution log
- get_scan_log(scan_id) - ScanTask log text

Auth: LIANSEC_MCP_TOKEN + LIANSEC_MCP_USER_ID + LIANSEC_MCP_USER_ROLE
Role hierarchy: super_admin > admin > user > viewer
"""
)


# -----------------------------------------------------------------------------
# Database Initialization
# -----------------------------------------------------------------------------
def _init_db() -> bool:
    """Verify database connectivity and log configuration.

    Returns:
        True if database is accessible, False otherwise.
    """
    try:
        # Test connectivity
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))

        # Log config (sanitized)
        logger.info(
            "mcp.init db=%s pool_size=%s",
            config.DATABASE_URL.split("://")[0] + "://***",
            engine.pool.size(),
        )
        return True
    except Exception as e:
        logger.error("mcp.init db_failed: %s", e)
        return False


# -----------------------------------------------------------------------------
# Register Tool Modules
# -----------------------------------------------------------------------------
# Import tool modules to register their @mcp.tool() decorated functions
# These imports must happen after mcp instance is created
#
# IMPORTANT: When run via `python -m backend.mcp.server`, this module is
# loaded as __main__. Tool modules import `from backend.mcp.server import mcp`,
# which would create a SECOND mcp instance under a different module namespace.
# Fix: register this module under its canonical name before importing tools,
# so `from backend.mcp.server import mcp` resolves to THIS mcp instance.
if __name__ == "__main__" and "backend.mcp.server" not in sys.modules:
    sys.modules["backend.mcp.server"] = sys.modules["__main__"]

try:
    from backend.mcp import tools_diagnostic
    logger.info("mcp.register tools_diagnostic loaded")
except ImportError:
    logger.warning("mcp.register tools_diagnostic not found (will fail on tool call)")

try:
    from backend.mcp import tools_platform
    logger.info("mcp.register tools_platform loaded")
except ImportError:
    logger.warning("mcp.register tools_platform not found (will fail on tool call)")

try:
    from backend.mcp import tools_security_admin  # noqa: F401
    logger.info("mcp.register tools_security_admin loaded")
except ImportError:
    logger.warning("mcp.register tools_security_admin not found (will fail on tool call)")

try:
    from backend.mcp import tools_chat
    logger.info("mcp.register tools_chat loaded")
except ImportError:
    logger.warning("mcp.register tools_chat not found (will fail on tool call)")

try:
    from backend.mcp import tools_sca
    logger.info("mcp.register tools_sca loaded")
except ImportError:
    logger.warning("mcp.register tools_sca not found (will fail on tool call)")

try:
    from backend.mcp import tools_graph
    logger.info("mcp.register tools_graph loaded")
except ImportError:
    logger.warning("mcp.register tools_graph not found (will fail on tool call)")

try:
    from backend.mcp import tools_skill_feedback  # noqa: F401
    logger.info("mcp.register tools_skill_feedback loaded")
except ImportError:
    logger.warning(
        "mcp.register tools_skill_feedback not found (will fail on tool call)"
    )

try:
    from backend.mcp import tools_security_tasks  # noqa: F401
    logger.info("mcp.register tools_security_tasks loaded")
except ImportError:
    logger.warning(
        "mcp.register tools_security_tasks not found (will fail on tool call)"
    )


# -----------------------------------------------------------------------------
# Main Entry Point
# -----------------------------------------------------------------------------
def main() -> None:
    """Run the MCP server as a stdio process."""
    # Set up basic logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )

    logger.info("mcp.start name=liansec version=1.0.0")

    # Initialize database
    if not _init_db():
        logger.error("mcp.start db_init_failed - starting anyway")

    # Run stdio server
    asyncio.run(mcp.run_stdio_async())


if __name__ == "__main__":
    main()
