"""LianSec — FastAPI application."""

import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.core.config import config
from backend.core.branding import PRODUCT_TITLE
from backend.core.ai_runtime import AIUnavailableError
from backend.core.trace_context import get_trace_id
from backend.core.trace_middleware import trace_id_middleware
from backend.core.database import Base, engine, SessionLocal
from backend.db.seed import seed_default_data
from backend.api.auth import router as auth_router
from backend.api.scans import router as scans_router
from backend.api.unified_scan import router as unified_scan_router
from backend.api.projects import router as projects_router
from backend.api.project_runtime_profiles import (
    router as project_runtime_profiles_router,
)
from backend.api.skills import router as skills_router
from backend.api.users import router as users_router
from backend.api.modules import router as modules_router
from backend.api.webhooks import router as webhooks_router
from backend.api.skill_creation import router as skill_creation_router
from backend.api.skill_feedback import router as skill_feedback_router
from backend.api.findings import router as findings_router
from backend.api.schedules import router as schedules_router
from backend.api.stats import router as stats_router
from backend.api.policies import router as policies_router
from backend.api.health import router as health_router
from backend.api.pentest import router as pentest_router
from backend.api.pentest_evidence import router as pentest_evidence_router
from backend.api.pentest_review_sources import router as pentest_review_sources_router
from backend.api.pentest_reports import router as pentest_reports_router
from backend.api.chat import router as chat_router, vuln_router as vuln_chat_router, sca_router as sca_chat_router, general_router as general_chat_router
from backend.api.tools import router as tools_router
from backend.api.audit import router as audit_router
from backend.api.sbom import router as sbom_router, sbom_global_router
from backend.api.reports import router as reports_router
from backend.api.report_shares import router as report_shares_router
from backend.api.aspm import router as aspm_router
from backend.api.settings import router as settings_router
from backend.api.vulnerabilities import router as vulnerabilities_router, project_vuln_router
from backend.api.license import router as license_router
from backend.api.local_system import router as local_system_router
from backend.api.sso_admin import router as sso_admin_router
from backend.api.admin_failures import router as admin_failures_router
from backend.api.admin_logs import router as admin_logs_router, errors_router as admin_errors_router
from backend.api.admin_diagnostic import router as admin_diagnostic_router
from backend.api.groups import router as groups_router
from backend.api.batch import router as batch_router
from backend.api.src_reports import router as src_reports_router
from backend.api.src_findings import router as src_findings_router
from backend.api.periodic_tasks import router as periodic_tasks_router
from backend.api.credentials import router as credentials_router
from backend.api.bounty_rules import router as bounty_rules_router
from backend.api.src_mcp import router as src_mcp_router
from backend.api.src_external_actions import router as src_external_actions_router
from backend.api.grc import router as grc_router
from backend.agent_scan.router import router as agent_scan_router

# Configure logging
from backend.core.logging_config import setup_logging
setup_logging(level=config.LOG_LEVEL, json_format=config.LOG_JSON)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    logger.info("LianSec starting...")

    if os.getenv("LIANSEC_EXISTING_SCHEMA_ONLY", "false").lower() == "true":
        # Schema-compatible maintenance images must not re-run historical data backfills.
        # Fail before any initialization write if this database is not ready for this source.
        from sqlalchemy import inspect
        with engine.connect() as connection:
            if engine.dialect.name == "postgresql":
                connection.exec_driver_sql("SET TRANSACTION READ ONLY")
            inspector = inspect(connection)
            existing_tables = set(inspector.get_table_names())
            missing = {}
            for table in Base.metadata.tables.values():
                if table.name not in existing_tables:
                    missing[table.name] = ["table"]
                    continue
                columns = {column["name"] for column in inspector.get_columns(table.name)}
                absent = set(table.columns.keys()) - columns
                if absent:
                    missing[table.name] = sorted(absent)
            if missing:
                raise RuntimeError("Existing-schema maintenance image requires initialized tables/columns: " + str(missing))
        logger.info("Existing schema verified; schema creation, migrations and seed writes skipped")
    else:
        # Prepare legacy schemas for ORM tables whose composite FKs require
        # referenced uniqueness before create_all can add newly introduced tables.
        from backend.db.migrations import prepare_create_all_dependencies
        prepare_create_all_dependencies(engine)

        # Create tables
        Base.metadata.create_all(bind=engine)
        logger.info("Database tables created")

        # Lightweight migrations for columns added after initial schema
        from backend.db.migrations import run_pending_migrations
        run_pending_migrations(engine)
        logger.info("Migrations checked")

        # Seed default data
        db = SessionLocal()
        try:
            seed_default_data(db)
            _auto_migrate_keycloak(db)
        finally:
            db.close()

    # Build custom CA bundle from Settings (if configured)
    try:
        from backend.core.ca_bundle import ensure_ca_bundle
        ensure_ca_bundle()
    except Exception as e:
        logger.warning(f"CA bundle setup skipped: {e}")

    # Initialize Celery autodiscovery
    try:
        from backend.core.celery_app import celery_app
        _ = celery_app
        logger.info("Celery app initialized")
    except Exception as e:
        logger.warning(f"Celery init skipped: {e}")

    # Register tool plugins
    try:
        from backend.tools import register_default_plugins
        register_default_plugins()
        from backend.tools import tool_registry
        logger.info(f"Registered tools: {tool_registry.list_all()}, available: {tool_registry.list_available()}")
    except Exception as e:
        logger.warning(f"Tool plugin registration skipped: {e}")

    # Initialize scheduler
    try:
        from backend.services.scheduler import init_scheduler
        init_scheduler()
    except Exception as e:
        logger.warning(f"Scheduler init skipped: {e}")

    logger.info(f"Auth mode: {config.auth_mode}")
    logger.info(f"Server: http://{config.SERVER_HOST}:{config.SERVER_PORT}")
    logger.info(f"Max concurrent scans: {config.MAX_CONCURRENT_SCANS}")

    yield

    # Shutdown
    try:
        from backend.services.scheduler import shutdown_scheduler
        shutdown_scheduler()
    except Exception:
        pass
    logger.info("LianSec stopped")


def _auto_migrate_keycloak(db):
    """If KEYCLOAK_URL env is set and no SSOProvider exists, auto-create one."""
    if not config.KEYCLOAK_URL:
        return
    from backend.db.models import SSOProvider
    existing = db.query(SSOProvider).first()
    if existing:
        return
    provider = SSOProvider(
        name="Keycloak (auto-migrated)",
        issuer_url=f"{config.KEYCLOAK_URL.rstrip('/')}/realms/{config.KEYCLOAK_REALM}",
        client_id=config.KEYCLOAK_CLIENT_ID,
        client_secret=config.KEYCLOAK_CLIENT_SECRET or None,
        groups_claim="realm_access.roles",
        role_mapping='{"admin": ["admin"], "user": ["*"]}',
        is_active=True,
    )
    db.add(provider)
    db.commit()
    logger.info(f"Auto-migrated Keycloak config to SSOProvider: {provider.issuer_url}")


app = FastAPI(
    title=PRODUCT_TITLE,
    description="AI-Powered Application Security Platform — SAST, SCA, DAST & ASPM",
    version=os.environ.get("LIANSEC_VERSION", "dev"),
    lifespan=lifespan,
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in config.CORS_ORIGINS.split(",")],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Prometheus middleware
try:
    from backend.core.metrics import PrometheusMiddleware
    app.add_middleware(PrometheusMiddleware)
except Exception:
    pass

# This edition has no commercial activation middleware. Authentication, project and
# module authorization remain enforced by the existing route dependencies.
# Assign server-generated trace IDs to normal responses, errors and background work.
app.middleware("http")(trace_id_middleware)


# ---------------------------------------------------------------------------
# Global exception handler (line A platform observability)
# ---------------------------------------------------------------------------
_OBSERVABILITY_SKIP_PREFIXES = ("/metrics", "/api/health", "/favicon")


@app.exception_handler(Exception)
async def _platform_exception_handler(request: Request, exc: Exception):
    """Capture non-scan platform exceptions into ``request_errors``.

    Skip rules (Invariant #12 — write-amplification protection):
      * paths under /metrics, /api/health, /favicon return 500 WITHOUT sinking
      * HTTPException with status<500 is handled by Starlette (we re-raise)
    """
    path = request.url.path or ""
    if any(path.startswith(p) for p in _OBSERVABILITY_SKIP_PREFIXES):
        # Skip the sink but still produce a JSON 500 so the client is not
        # hanging on an unhandled exception. No trace id leakage either.
        return JSONResponse(
            status_code=500,
            content={"error": "Internal Server Error"},
        )
    if isinstance(exc, HTTPException) and exc.status_code < 500:
        # Client errors are not platform failures — mimic Starlette's default
        # HTTPException shape and skip the sink.
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=getattr(exc, "headers", None) or {},
        )

    trace_id = get_trace_id()
    try:
        from backend.services import error_sink
        error_sink.record_exception(
            exc=exc,
            request=request,
            trace_id=trace_id,
            source="http",
            status_code=500,
        )
    except Exception:
        # Meta-fail safety (Invariant #8) — never mask the original.
        logger.exception("exception_handler meta-fail")

    headers = {"X-Trace-Id": trace_id} if trace_id else {}
    return JSONResponse(
        status_code=500,
        content={"error": "Internal Server Error", "trace_id": trace_id},
        headers=headers,
    )


@app.exception_handler(AIUnavailableError)
async def ai_not_configured(request: Request, exc):
    return JSONResponse(status_code=409, content={"detail": {"code": "AI_NOT_CONFIGURED", "message": "请先在本地部署管理中配置并启用模型服务"}})


# Include routers
app.include_router(auth_router)
app.include_router(scans_router)
app.include_router(unified_scan_router)
app.include_router(grc_router)
app.include_router(projects_router)
app.include_router(project_runtime_profiles_router)
app.include_router(skill_creation_router)  # before skills_router (has /create, /creation-tasks)
app.include_router(skill_feedback_router)  # before skills_router
app.include_router(skills_router)          # has /{skill_id} catch-all
app.include_router(users_router)
app.include_router(modules_router)
app.include_router(webhooks_router)
app.include_router(findings_router)
app.include_router(schedules_router)
app.include_router(stats_router)
app.include_router(policies_router)
app.include_router(health_router)
app.include_router(pentest_router)
app.include_router(pentest_evidence_router)
app.include_router(pentest_review_sources_router)
app.include_router(pentest_reports_router)
app.include_router(chat_router)
app.include_router(vuln_chat_router)
app.include_router(sca_chat_router)
app.include_router(general_chat_router)
app.include_router(tools_router)
app.include_router(audit_router)
app.include_router(sbom_router)
app.include_router(sbom_global_router)
app.include_router(reports_router)
app.include_router(report_shares_router)
app.include_router(aspm_router)
app.include_router(settings_router)
app.include_router(vulnerabilities_router)
app.include_router(project_vuln_router)
app.include_router(license_router)
app.include_router(local_system_router)
app.include_router(sso_admin_router)
app.include_router(admin_failures_router)  # /api/admin/failures — Phase 3
app.include_router(admin_logs_router)  # /api/admin/logs — Phase 3
app.include_router(admin_errors_router)  # /api/admin/errors — Phase 3
app.include_router(admin_diagnostic_router)  # /api/projects/{id}/diagnostic — Phase 6
app.include_router(groups_router)  # /api/groups — PR-O
app.include_router(batch_router)  # /api/batch — PR-T
app.include_router(credentials_router)  # /api/credentials — Task 6
app.include_router(bounty_rules_router)  # /api/bounty-rules — Rule Library API
app.include_router(src_mcp_router)  # /api/src-mcp — SRC MCP profiles
app.include_router(src_external_actions_router)  # /api/src-external-actions — SRC MCP writeback drafts
app.include_router(src_reports_router)  # /api/src-reports — SRC Report Verification
app.include_router(src_findings_router)  # /api/src-findings — SRC Finding Bounty Evaluation
app.include_router(periodic_tasks_router)  # /api/periodic-tasks — Periodic SRC Verification
app.include_router(agent_scan_router)  # /api/agent-scan — PR-Q


# Prometheus metrics endpoint
@app.get("/metrics")
async def metrics():
    from backend.core.metrics import get_metrics, get_metrics_content_type
    return Response(
        content=get_metrics(),
        media_type=get_metrics_content_type(),
    )


def main():
    import uvicorn

    uvicorn.run(
        "backend.main:app",
        host=config.SERVER_HOST,
        port=config.SERVER_PORT,
        reload=False,
        access_log=False,
    )


if __name__ == "__main__":
    main()
