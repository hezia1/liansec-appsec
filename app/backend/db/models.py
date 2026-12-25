"""Database models for LianSec."""

import uuid
from datetime import datetime
from sqlalchemy import (
    Boolean, CheckConstraint, Column, DateTime, Float, ForeignKey,
    ForeignKeyConstraint, Index, Integer, LargeBinary, Numeric, String, Text,
    UniqueConstraint, JSON, func, text,
)
from sqlalchemy.orm import relationship, backref
from backend.core.database import Base


class BountyScoringRuleSet(Base):
    __tablename__ = "bounty_scoring_rule_sets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(20), default="draft")
    current_version_id = Column(
        Integer,
        ForeignKey("bounty_scoring_rule_versions.id"),
        nullable=True,
    )
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )


class BountyScoringRuleVersion(Base):
    __tablename__ = "bounty_scoring_rule_versions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_set_id = Column(
        Integer,
        ForeignKey("bounty_scoring_rule_sets.id"),
        nullable=False,
        index=True,
    )
    version_number = Column(Integer, nullable=False)
    source_text = Column(Text, nullable=False)
    parsed_draft_json = Column(Text, nullable=True)
    structured_rules_json = Column(Text, nullable=False)
    default_dedup_candidate_limit = Column(Integer, default=10)
    default_dedup_ai_enabled = Column(Boolean, default=True)
    default_similarity_thresholds = Column(JSON, nullable=True)
    status = Column(String(20), default="draft")
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    published_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    published_at = Column(DateTime, nullable=True)


class BountyEvaluation(Base):
    __tablename__ = "bounty_evaluations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(
        Integer,
        ForeignKey("src_report_findings.id"),
        nullable=False,
        index=True,
    )
    rule_version_id = Column(
        Integer,
        ForeignKey("bounty_scoring_rule_versions.id"),
        nullable=False,
        index=True,
    )
    status = Column(String(20), default="pending")
    eligibility_result = Column(String(40), nullable=True)
    recommended_severity = Column(String(20), nullable=True)
    severity_reason = Column(Text, nullable=True)
    bounty_range_min = Column(Numeric(12, 2), nullable=True)
    bounty_range_max = Column(Numeric(12, 2), nullable=True)
    bounty_currency = Column(String(10), nullable=True)
    bounty_position = Column(String(10), nullable=True)
    recommended_bounty_amount = Column(Numeric(12, 2), nullable=True)
    bounty_reason = Column(Text, nullable=True)
    duplicate_result = Column(String(40), nullable=True)
    duplicate_confidence = Column(String(20), nullable=True)
    duplicate_of_finding_id = Column(
        Integer,
        ForeignKey("src_report_findings.id"),
        nullable=True,
    )
    duplicate_reason = Column(Text, nullable=True)
    operator_reply = Column(Text, nullable=True)
    evaluation_confidence = Column(String(20), nullable=True)
    asset_tier = Column(String(50), nullable=True)
    band_factor = Column(Numeric(6, 4), nullable=True)
    tier_factor = Column(Numeric(6, 4), nullable=True)
    prompt_version = Column(String(40), nullable=True)
    input_hash = Column(String(64), nullable=True, index=True)
    final_eligibility_result = Column(String(40), nullable=True)
    final_severity = Column(String(20), nullable=True)
    final_bounty_amount = Column(Numeric(12, 2), nullable=True)
    final_operator_reply = Column(Text, nullable=True)
    override_reason = Column(Text, nullable=True)
    overridden_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    overridden_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    evaluated_at = Column(DateTime, nullable=True)


class SRCFindingDedupProfile(Base):
    __tablename__ = "src_finding_dedup_profiles"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(
        Integer,
        ForeignKey("src_report_findings.id"),
        nullable=False,
        unique=True,
        index=True,
    )
    project_id = Column(
        Integer,
        ForeignKey("projects.id"),
        nullable=True,
        index=True,
    )
    rule_scope_key = Column(String(300), nullable=True, index=True)
    asset_host = Column(String(300), nullable=True, index=True)
    normalized_path = Column(Text, nullable=True)
    normalized_endpoint = Column(Text, nullable=True)
    method = Column(String(20), nullable=True)
    parameter_names = Column(JSON, nullable=True)
    vuln_type = Column(String(100), nullable=True, index=True)
    business_object = Column(String(200), nullable=True)
    evidence_markers = Column(JSON, nullable=True)
    payload_markers = Column(JSON, nullable=True)
    root_cause_hint = Column(Text, nullable=True)
    dedup_summary = Column(Text, nullable=True)
    deterministic_fingerprint = Column(String(64), nullable=True, index=True)
    instance_key = Column(Text, nullable=True)
    embedding_model = Column(String(100), nullable=True)
    embedding_vector = Column(JSON, nullable=True)
    profile_hash = Column(String(64), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )


class Project(Base):
    __tablename__ = "projects"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), unique=True, nullable=False, index=True)
    project_type = Column(String(20), default="source")  # source / vendor
    vendor_name = Column(String(200))  # vendor company name (vendor projects)
    repo_url = Column(String(500))
    language = Column(String(50))
    framework = Column(String(100))
    local_path = Column(String(500))
    is_active = Column(Boolean, default=True)
    git_platform = Column(String(20), default="bitbucket")  # bitbucket / gitlab / github
    bitbucket_project = Column(String(100))
    bitbucket_repo = Column(String(100))
    gitlab_project_id = Column(Integer)
    gitlab_path = Column(String(200))
    # GitHub
    github_owner = Column(String(200))   # GitHub org or username
    github_repo = Column(String(200))    # Repository name
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Deploy config (Phase 2: sandbox auto-deploy)
    dockerfile_path = Column(String(500), nullable=True)       # relative path, e.g. "Dockerfile"
    dockerfile_content = Column(Text, nullable=True)           # AI-generated Dockerfile
    build_context = Column(String(500), default=".")
    expose_port = Column(Integer, nullable=True)               # e.g. 8080
    deploy_env_vars = Column(Text, nullable=True)              # JSON: {"DB_URL": "sqlite:///test.db"}
    health_check_path = Column(String(200), default="/")
    deploy_docs_path = Column(String(500), nullable=True)      # path to deploy docs for AI reference

    # Artifact scanning (Phase: SCA/SBOM enhancement)
    artifact_path = Column(String(500), nullable=True)         # relative path to artifact file (e.g. "app.jar"), null = source project

    # Deploy artifact persistence (auto-updated after successful sandbox deploy)
    deploy_notes = Column(Text, nullable=True)                  # AI deployment notes / lessons learned
    deploy_last_updated_at = Column(DateTime, nullable=True)
    deploy_last_updated_by_test_id = Column(Integer, nullable=True)  # VulnTest.id that last updated
    deploy_verified_commit = Column(Text, nullable=True)         # commit SHA at last successful deploy
    deploy_method = Column(Text, nullable=True)                  # "project_dockerfile" | "project_compose" | "ai_generated" | "cached"
    deploy_supplementary_files = Column(Text, nullable=True)      # JSON: {".env": "DB_URL=xxx", ...} — files Claude created outside git

    # Code graph (PR-N: SAST code graph integration)
    has_graph = Column(Boolean, default=False)
    graph_node_count = Column(Integer, default=0)
    graph_edge_count = Column(Integer, default=0)
    graph_last_updated = Column(DateTime)
    graph_branch = Column(String(255))
    graph_commit_sha = Column(String(40))
    knowledge_status = Column(String(20), default="pending")   # pending|running|done|failed
    knowledge_error = Column(Text, nullable=True)

    # Bounty budget
    bounty_rule_version_id = Column(
        Integer,
        ForeignKey("bounty_scoring_rule_versions.id"),
        nullable=True,
    )
    total_bounty = Column(Numeric(12, 2), nullable=True)  # total bounty budget
    bounty_currency = Column(String(10), default="CNY")

    # Relationships
    scans = relationship("ScanTask", back_populates="project")
    skills = relationship("ProjectSkill", back_populates="project", cascade="all, delete-orphan")
    members = relationship("ProjectMember", back_populates="project", cascade="all, delete-orphan")
    api_keys = relationship("ProjectApiKey", back_populates="project", cascade="all, delete-orphan")
    policy = relationship("ScanPolicy", back_populates="project", uselist=False, cascade="all, delete-orphan")
    schedules = relationship("ScanSchedule", back_populates="project", cascade="all, delete-orphan")
    runtime_profiles = relationship(
        "ProjectRuntimeProfile",
        back_populates="project",
        cascade="all, delete-orphan",
    )


class PentestProjectBinding(Base):
    __tablename__ = "pentest_project_bindings"

    platform_project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    binding_id = Column(String(36), nullable=False, unique=True)
    native_project_id = Column(String(36), nullable=False, unique=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"))
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class PentestEvidenceSnapshot(Base):
    __tablename__ = "pentest_evidence_snapshots"
    __table_args__ = (
        Index("ix_pentest_evidence_snapshot_case", "platform_project_id", "native_project_id", "finding_id"),
        CheckConstraint("kind IN ('observation', 'control')", name="ck_pentest_evidence_kind"),
    )

    id = Column(String(36), primary_key=True)
    platform_project_id = Column(Integer, nullable=False)
    native_project_id = Column(String(36), nullable=False)
    finding_id = Column(String(36), nullable=False)
    conversation_id = Column(String(36))
    execution_id = Column(String(100))
    kind = Column(String(16), nullable=False)
    condition = Column(Text, nullable=False)
    captured_at = Column(DateTime(timezone=True), nullable=False)
    sha256 = Column(String(64), nullable=False)
    size = Column(Integer, nullable=False)
    raw = Column(LargeBinary, nullable=False)
    recorded_by = Column(Integer, nullable=False)
    recorded_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class PentestEvidenceReview(Base):
    __tablename__ = "pentest_evidence_reviews"
    __table_args__ = (
        Index("ix_pentest_evidence_review_case", "platform_project_id", "native_project_id", "finding_id"),
        CheckConstraint("outcome IN ('supports', 'inconclusive', 'refutes')", name="ck_pentest_review_outcome"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    platform_project_id = Column(Integer, nullable=False)
    native_project_id = Column(String(36), nullable=False)
    finding_id = Column(String(36), nullable=False)
    conversation_id = Column(String(36))
    observation_id = Column(String(36), ForeignKey("pentest_evidence_snapshots.id"), nullable=False)
    control_id = Column(String(36), ForeignKey("pentest_evidence_snapshots.id"), nullable=False)
    outcome = Column(String(16), nullable=False)
    rationale = Column(Text, nullable=False)
    reviewed_by = Column(Integer, nullable=False)
    reviewed_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class PentestReviewSource(Base):
    __tablename__ = "pentest_review_sources"
    __table_args__ = (
        UniqueConstraint("review_id", "linked_by", "kind", "finding_id", name="uq_pentest_review_source"),
        CheckConstraint("kind IN ('sast', 'agent')", name="ck_pentest_review_source_kind"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    review_id = Column(Integer, ForeignKey("pentest_evidence_reviews.id"), nullable=False)
    kind = Column(String(12), nullable=False)
    finding_id = Column(Integer, nullable=False)
    linked_by = Column(Integer, nullable=False)
    linked_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class ProjectGRCIntegration(Base):
    __tablename__ = "project_grc_integrations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(
        Integer,
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    enabled = Column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    callback_url = Column(String(2000), nullable=True)
    app_id = Column(String(200), nullable=True)
    secret_ciphertext = Column(Text, nullable=True)
    allow_private_network = Column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    created_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    updated_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime,
        nullable=False,
        default=datetime.utcnow,
        server_default=func.now(),
    )
    updated_at = Column(
        DateTime,
        nullable=False,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
        server_default=func.now(),
    )


class GRCCallbackDelivery(Base):
    __tablename__ = "grc_callback_deliveries"
    __table_args__ = (
        CheckConstraint(
            "status IN ('waiting','pending','sending','succeeded',"
            "'exhausted')",
            name="ck_grc_delivery_status",
        ),
        Index("ix_grc_delivery_due", "status", "next_attempt_at"),
        Index("ix_grc_delivery_stale", "status", "updated_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    group_id = Column(String(36), nullable=False, unique=True, index=True)
    project_id = Column(
        Integer,
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    callback_url = Column(String(2000), nullable=False)
    app_id = Column(String(200), nullable=False)
    secret_ciphertext = Column(Text, nullable=False)
    allow_private_network = Column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    callback_context = Column(Text, nullable=True)
    payload_json = Column(JSON, nullable=True)
    payload_hash = Column(String(64), nullable=True)
    status = Column(
        String(20),
        nullable=False,
        default="waiting",
        server_default="waiting",
    )
    attempt_count = Column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    next_attempt_at = Column(DateTime, nullable=True)
    last_error = Column(String(2000), nullable=True)
    created_at = Column(
        DateTime,
        nullable=False,
        default=datetime.utcnow,
        server_default=func.now(),
    )
    updated_at = Column(
        DateTime,
        nullable=False,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
        server_default=func.now(),
    )
    completed_at = Column(DateTime, nullable=True)


class GRCCallbackAttempt(Base):
    __tablename__ = "grc_callback_attempts"
    __table_args__ = (
        UniqueConstraint(
            "delivery_id",
            "attempt_no",
            name="uq_grc_callback_attempt_no",
        ),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    delivery_id = Column(
        Integer,
        ForeignKey("grc_callback_deliveries.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    attempt_no = Column(Integer, nullable=False)
    requested_at = Column(DateTime, nullable=False)
    completed_at = Column(DateTime, nullable=False)
    duration_ms = Column(Integer, nullable=False)
    timestamp_header = Column(String(20), nullable=False)
    response_status = Column(Integer, nullable=True)
    response_body = Column(Text, nullable=True)
    error_message = Column(String(2000), nullable=True)
    success = Column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )


class SkillMapping(Base):
    __tablename__ = "skill_mappings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    skill_name = Column(String(200), unique=True, nullable=False, index=True)
    display_name = Column(String(200))
    description = Column(Text)
    languages = Column(String(500))  # JSON: ["python", "typescript"]
    frameworks = Column(String(500))  # JSON: ["fastapi"]
    skill_type = Column(String(50), default="generic")  # project_specific / generic
    skill_category = Column(String(50), default="code_review")  # code_review / web_security / mobile_security
    purposes = Column(Text, nullable=True)  # JSON array
    categories = Column(Text, nullable=True)  # JSON array
    agent_target_types = Column(Text, nullable=True)  # JSON array
    container_iac_domains = Column(Text, nullable=True)  # JSON array
    tags = Column(Text, nullable=True)  # JSON array
    default_for = Column(Text, nullable=True)  # JSON array
    priority = Column(Integer, default=0)
    is_active = Column(Boolean, default=True)
    is_bundled = Column(Boolean, default=False)  # Built-in skills: not downloadable
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)  # Ownership tracking
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    projects = relationship("ProjectSkill", back_populates="skill", cascade="all, delete-orphan")


class ProjectSkill(Base):
    __tablename__ = "project_skills"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    skill_id = Column(Integer, ForeignKey("skill_mappings.id"), nullable=False)
    is_primary = Column(Boolean, default=False)
    priority = Column(Integer, default=1)

    # Relationships
    project = relationship("Project", back_populates="skills")
    skill = relationship("SkillMapping", back_populates="projects")


class ScanTask(Base):
    __tablename__ = "scan_tasks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True)
    standalone_owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    standalone_source = Column(String(36), nullable=True)
    standalone_language = Column(String(80), nullable=True)
    status = Column(String(20), default="pending", index=True)  # pending/running/completed/failed/cancelled
    trigger_type = Column(String(20), default="api")  # api/pr_webhook/jenkins/lark/scheduled
    scan_type = Column(String(20), default="sast")  # sast/sca/both; legacy ai/tool accepted
    scan_mode = Column(String(20), default="full")  # full/pr/diff/file/retest

    # Display name: #BUILD_ID | repo | branch | PR_ID | commit
    display_name = Column(String(500))

    # Git context
    branch = Column(String(200))
    base_branch = Column(String(200))
    commit_sha = Column(String(64))
    base_commit_sha = Column(String(64))

    # PR context
    pr_id = Column(String(100))
    pr_url = Column(String(500))
    pr_source = Column(String(20))  # bitbucket / gitlab

    # CI/CD context
    ci_build_number = Column(String(100))
    ci_job_name = Column(String(200))
    ci_service_name = Column(String(200))
    ci_repository_name = Column(String(200))

    # Scan config
    target_files = Column(Text)  # JSON list of files
    scan_config = Column(Text, nullable=True)  # JSON: {tool_types, enable_sca_denoise, skill_override} — preserves request-time options for retry
    retest_vuln_ids = Column(Text, nullable=True)  # JSON: list of ProjectVulnerability IDs
    skill_used = Column(String(200))
    triggered_by = Column(String(200))
    callback_url = Column(String(500))

    # Celery task tracking (Phase 3A)
    celery_task_id = Column(String(255), nullable=True, index=True)
    progress = Column(Integer, default=0)

    # Execution results
    started_at = Column(DateTime)
    completed_at = Column(DateTime)
    duration_ms = Column(Integer)
    error_message = Column(Text)
    summary = Column(Text)  # JSON: {"total": 5, "high": 2, ...}
    # Append-only structured execution log — surfaced via /api/scans/{id}/logs
    # and included in diagnostic bundles. Capped at ~200KB by the writer to
    # avoid unbounded growth.
    log_text = Column(Text, nullable=True)

    # Supplementary scan linkage (e.g., Docker audit auto-triggered by code scan)
    parent_task_id = Column(Integer, ForeignKey("scan_tasks.id"), nullable=True, index=True)

    # Q2 decision, Phase 7 F-LB7-8 AI silent failure defense.
    # Nullable tri-state: TRUE = AI scan verified success (strict judgment in
    # scan_task.py); FALSE = AI scan failed (error/hit_max_turns/non-dict);
    # NULL = unknown (legacy rows without evidence, or SIGKILL before commit).
    # Reconciler's layer-2 guard treats NULL the same as FALSE — skip empty
    # ai bucket sweep to prevent mass-orphan. Migration 037.
    ai_scan_succeeded = Column(Boolean, nullable=True)

    # PR2 SCA denoise silent-failure defense (Migration 039).
    # Nullable tri-state mirroring ai_scan_succeeded: TRUE = grype returned a
    # non-error result; FALSE = grype errored (or syft failed earlier);
    # NULL = legacy row without backfill evidence. Reconciler's layer-2 guard
    # treats NULL the same as FALSE — skip mark-fixed sweep to prevent
    # mass-orphan of open SCA PV rows. Manual retry tasks
    # (scan_mode='sca_denoise', D17) are intentionally NULL forever.
    grype_scan_succeeded = Column(Boolean, nullable=True)

    # Unified scan group
    group_id = Column(String(36), nullable=True, index=True)

    # SAST PR webhook retest durability and fenced execution (Migration 111).
    sast_reconcile_succeeded = Column(Boolean, nullable=True)
    execution_lease_expires_at = Column(DateTime, nullable=True, index=True)
    execution_attempt = Column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    execution_claim_token = Column(String(36), nullable=True, index=True)

    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    project = relationship("Project", back_populates="scans")
    findings = relationship("ScanFinding", back_populates="scan_task", cascade="all, delete-orphan")
    child_tasks = relationship(
        "ScanTask",
        backref=backref("parent_task", remote_side="ScanTask.id"),
        foreign_keys="ScanTask.parent_task_id",
    )
    effect_deliveries = relationship(
        "ScanEffectDelivery",
        back_populates="scan_task",
        passive_deletes=True,
    )


class ScanEffectDelivery(Base):
    """Durable, idempotent delivery state for terminal scan effects."""

    __tablename__ = "scan_effect_deliveries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_task_id = Column(
        Integer,
        ForeignKey("scan_tasks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    effect_type = Column(String(64), nullable=False)
    idempotency_key = Column(
        String(128),
        nullable=False,
        unique=True,
        index=True,
    )
    payload_json = Column(JSON, nullable=False)
    target_json = Column(JSON, nullable=False)
    payload_hash = Column(String(64), nullable=False)
    status = Column(String(20), nullable=False, default="pending")
    attempt_count = Column(Integer, nullable=False, default=0, server_default="0")
    external_ref = Column(String(500), nullable=True)
    last_error = Column(String(2000), nullable=True)
    created_at = Column(
        DateTime,
        nullable=False,
        default=datetime.utcnow,
        server_default=func.now(),
    )
    updated_at = Column(
        DateTime,
        nullable=False,
        default=datetime.utcnow,
        server_default=func.now(),
        onupdate=datetime.utcnow,
    )

    scan_task = relationship("ScanTask", back_populates="effect_deliveries")

    __table_args__ = (
        UniqueConstraint(
            "scan_task_id",
            "effect_type",
            name="uq_scan_effect_delivery_task_type",
        ),
    )


class ScanDiagnosticEvent(Base):
    """Machine-readable diagnostic event for scan-family tasks."""
    __tablename__ = "scan_diagnostic_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(
        Integer, ForeignKey("projects.id"), nullable=True, index=True,
    )
    owner_user_id = Column(
        Integer, ForeignKey("users.id"), nullable=True, index=True,
    )
    task_type = Column(String(30), nullable=False, index=True)
    task_id = Column(Integer, nullable=False, index=True)
    stage = Column(String(80), nullable=False, index=True)
    tool = Column(String(80), nullable=False)
    level = Column(String(20), nullable=False, default="info", index=True)
    message = Column(String(500), nullable=False)
    data_json = Column(Text, nullable=True)
    created_at = Column(
        DateTime,
        default=datetime.utcnow,
        server_default=func.now(),
        nullable=False,
        index=True,
    )

    __table_args__ = (
        Index(
            "ix_scan_diag_project_task_created",
            "project_id", "task_type", "task_id", "created_at",
        ),
        Index(
            "ix_scan_diag_owner_task_created",
            "owner_user_id", "task_type", "task_id", "created_at",
        ),
        Index(
            "ix_scan_diag_task_stage",
            "task_type", "task_id", "stage",
        ),
        Index(
            "ix_scan_diag_level_created",
            "level", "created_at",
        ),
    )


class ScanFinding(Base):
    __tablename__ = "scan_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_task_id = Column(Integer, ForeignKey("scan_tasks.id"), nullable=False)
    source = Column(String(20), default="ai")  # ai/semgrep/gitleaks/grype
    title = Column(String(500))
    severity = Column(String(20))  # CRITICAL/HIGH/MEDIUM/LOW/INFO
    file_path = Column(String(500))
    line_number = Column(Integer)
    description = Column(Text)
    recommendation = Column(Text)
    cwe_id = Column(String(20))
    cve_id = Column(String(50))
    advisory_id = Column(String(50), nullable=True)  # PR-AB: GHSA/OSV/RUSTSEC primary id when cve_id is a CVE alias
    package_name = Column(String(200))
    package_version = Column(String(100))  # PR-H: package version for SCA fingerprint dimension
    vulnerable_code = Column(Text, nullable=True)  # Code snippet showing the vulnerability
    is_fp = Column(Boolean, default=False)  # AI noise reduction marked as false positive
    fp_source = Column(String(20), nullable=True)  # "ai_denoise" / "user" / "unknown" / NULL
    raw_json = Column(Text)

    # SCA denoise (Phase 3B)
    priority = Column(String(5), nullable=True)  # P0/P1/P2/P3

    # Finding lifecycle (Phase 4D)
    status = Column(String(20), default="open")  # open / suppressed / accepted_risk / fixed
    suppressed_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    suppressed_at = Column(DateTime, nullable=True)
    suppressed_reason = Column(Text, nullable=True)
    fingerprint = Column(String(64), nullable=True, index=True)  # SHA256(file_path + cwe_id + title)

    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    scan_task = relationship("ScanTask", back_populates="findings")


class ProjectMember(Base):
    __tablename__ = "project_members"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    role = Column(String(20), default="viewer")  # owner / editor / viewer
    created_at = Column(DateTime, default=datetime.utcnow)

    project = relationship("Project", back_populates="members")
    user = relationship("User", back_populates="project_memberships")


class ProjectApiKey(Base):
    __tablename__ = "project_api_keys"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True)  # NULL = global key
    key_hash = Column(String(64), nullable=False, index=True)
    name = Column(String(200), nullable=False)
    is_active = Column(Boolean, default=True)
    expires_at = Column(DateTime, nullable=True)  # NULL = never expires
    created_by = Column(String(100), nullable=True)
    # Explicit for new credentials; NULL is retained for legacy-row fallback.
    key_type = Column(String(20), nullable=True)  # global / project / personal
    created_at = Column(DateTime, default=datetime.utcnow)

    project = relationship("Project", back_populates="api_keys")


class ModulePermissionGroup(Base):
    __tablename__ = "module_permission_groups"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    modules = relationship(
        "ModulePermissionGroupModule",
        back_populates="group",
        cascade="all, delete-orphan",
    )
    members = relationship(
        "ModulePermissionGroupMember",
        back_populates="group",
        cascade="all, delete-orphan",
    )


class ModulePermissionGroupModule(Base):
    __tablename__ = "module_permission_group_modules"
    __table_args__ = (
        UniqueConstraint(
            "group_id",
            "module_key",
            name="uq_module_permission_group_module",
        ),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    group_id = Column(
        Integer,
        ForeignKey("module_permission_groups.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    module_key = Column(String(80), nullable=False, index=True)
    role = Column(String(30), nullable=False)

    group = relationship("ModulePermissionGroup", back_populates="modules")


class ModulePermissionGroupMember(Base):
    __tablename__ = "module_permission_group_members"
    __table_args__ = (
        UniqueConstraint(
            "group_id",
            "user_id",
            name="uq_module_permission_group_member",
        ),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    group_id = Column(
        Integer,
        ForeignKey("module_permission_groups.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    group = relationship("ModulePermissionGroup", back_populates="members")
    user = relationship("User", back_populates="module_permission_group_memberships")


class SSOProvider(Base):
    """OIDC SSO provider configuration (one active at a time)."""
    __tablename__ = "sso_providers"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)         # "Corporate Keycloak"
    provider_type = Column(String(20), default="oidc")
    is_active = Column(Boolean, default=True)

    # OIDC core
    issuer_url = Column(String(500), nullable=False)   # https://keycloak.corp/realms/main
    client_id = Column(String(200), nullable=False)
    client_secret = Column(String(500))                # optional for PKCE
    scopes = Column(String(500), default="openid profile email")

    # Endpoints (auto-discovered from .well-known, or manual for offline)
    authorization_endpoint = Column(String(500))
    token_endpoint = Column(String(500))
    jwks_uri = Column(String(500))
    userinfo_endpoint = Column(String(500))

    # Static JWKS (offline environments — paste JSON)
    jwks_static = Column(Text)

    # Claim mapping
    username_claim = Column(String(100), default="preferred_username")
    email_claim = Column(String(100), default="email")
    groups_claim = Column(String(100), default="groups")  # Keycloak: "realm_access.roles"

    # Global role mapping (JSON) — admin/user/viewer
    role_mapping = Column(Text)
    # {"admin": ["platform-admins"], "user": ["developers"], "viewer": ["*"]}

    # Project role auto-assignment (JSON, optional)
    project_role_mapping = Column(Text)
    # {"backend-devs": {"project_name": "backend-service", "role": "editor"}}

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(200), unique=True, nullable=False, index=True)
    password_hash = Column(String(128))  # bcrypt or sha256 hash; null for SSO users
    role = Column(String(50), default="user")  # admin / user / viewer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # SSO fields
    sso_provider_id = Column(Integer, ForeignKey("sso_providers.id"), nullable=True)
    sso_subject = Column(String(500))      # IdP "sub" claim (immutable identifier)
    sso_email = Column(String(300))
    sso_groups = Column(Text)              # JSON: latest IdP groups
    last_sso_login = Column(DateTime)

    project_memberships = relationship("ProjectMember", back_populates="user", cascade="all, delete-orphan")
    module_permission_group_memberships = relationship(
        "ModulePermissionGroupMember",
        back_populates="user",
        cascade="all, delete-orphan",
    )


# === New models for Phase 3-4 ===


class SkillCreationTask(Base):
    """Track async skill creation via Claude Agent SDK."""
    __tablename__ = "skill_creation_tasks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    mode = Column(String(20), default="generic")  # generic / project
    config_json = Column(Text)  # Full creation config
    requested_purposes = Column(Text, nullable=True)
    requested_categories = Column(Text, nullable=True)
    requested_agent_target_types = Column(Text, nullable=True)
    requested_tags = Column(Text, nullable=True)
    status = Column(String(20), default="pending")  # pending/running/completed/completed_with_warn/failed
    celery_task_id = Column(String(255), nullable=True, index=True)
    result_skill_name = Column(String(200), nullable=True)
    error_message = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)


class CredentialProfile(Base):
    """Credential metadata profile; secrets are referenced, not stored raw."""
    __tablename__ = "credential_profiles"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    kind = Column(String(50), nullable=False)
    secret_refs = Column(JSON, nullable=True)
    config = Column(JSON, nullable=True)
    allowed_hosts = Column(JSON, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class ProjectRuntimeProfile(Base):
    """Reusable Web/API runtime target for project-scoped DAST verification."""
    __tablename__ = "project_runtime_profiles"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(
        Integer,
        ForeignKey("projects.id"),
        nullable=False,
        index=True,
    )
    name = Column(String(200), nullable=False)
    environment = Column(String(50), nullable=True)
    base_url = Column(String(1000), nullable=False)
    is_default = Column(Boolean, default=False, nullable=False)
    branch_mapping = Column(JSON, nullable=True)
    scope_allow_hosts = Column(JSON, nullable=True)
    scope_path_prefixes = Column(JSON, nullable=True)
    scope_deny_paths = Column(JSON, nullable=True)
    safe_mode = Column(Boolean, default=True, nullable=False)
    rate_limit_per_minute = Column(Integer, nullable=True)
    auth_mode = Column(String(50), default="none", nullable=False)
    credential_profile_id = Column(
        Integer,
        ForeignKey("credential_profiles.id"),
        nullable=True,
    )
    test_identities = Column(JSON, nullable=True)
    login_url = Column(String(1000), nullable=True)
    login_flow = Column(JSON, nullable=True)
    login_validation = Column(JSON, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )

    project = relationship("Project", back_populates="runtime_profiles")
    credential_profile = relationship(
        "CredentialProfile",
        foreign_keys=[credential_profile_id],
    )

    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "name",
            name="uq_project_runtime_profiles_project_name",
        ),
        Index(
            "ix_project_runtime_profiles_project_default",
            "project_id",
            "is_default",
        ),
    )


class ScanPolicy(Base):
    """Per-project scan policy (one per project)."""
    __tablename__ = "scan_policies"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), unique=True, nullable=False)
    enabled_tools = Column(Text, nullable=True)  # JSON: ["semgrep", "gitleaks", "sca"]  # DEPRECATED but kept for backward compat
    enable_sca = Column(Boolean, nullable=True)  # None = use default (True)
    enable_sca_mode = Column(String(20), nullable=True, default="auto")
    enable_container_iac = Column(String(20), nullable=True, default="auto")
    enable_container_iac_ai = Column(Boolean, nullable=True, default=True)
    container_iac_disabled_tools = Column(JSON, nullable=True)
    container_iac_skill_mode = Column(String(30), nullable=True)
    container_iac_skill_overrides = Column(JSON, nullable=True)
    container_iac_disabled_default_skills = Column(JSON, nullable=True)
    enable_ai_scan = Column(Boolean, default=True)
    enable_sca_denoise = Column(Boolean, default=True)
    severity_threshold = Column(String(20), nullable=True)  # CRITICAL/HIGH/MEDIUM/LOW
    auto_comment = Column(Boolean, default=True)
    skill_override = Column(String(200), nullable=True)
    max_findings_before_block = Column(Integer, nullable=True)
    branch_include = Column(Text, nullable=True)  # JSON: ["main", "release/*"]
    branch_exclude = Column(Text, nullable=True)  # JSON: ["docs/*", "test/*"]
    # Sandbox (PR-R)
    sandbox_enabled = Column(Boolean, nullable=True, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    project = relationship("Project", back_populates="policy")


class PRWebhookThrottleState(Base):
    """Durable coalescing state for PR webhook update events."""

    __tablename__ = "pr_webhook_throttle_states"

    id = Column(Integer, primary_key=True, autoincrement=True)
    provider = Column(String(20), nullable=False, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    repo_key = Column(String(300), nullable=False, index=True)
    pr_id = Column(String(100), nullable=False, index=True)
    target_branch = Column(String(200), nullable=True)
    source_branch = Column(String(200), nullable=True)
    latest_commit_sha = Column(String(64), nullable=True, index=True)
    latest_event_at = Column(DateTime, nullable=False, index=True)
    first_pending_at = Column(DateTime, nullable=False, index=True)
    last_scan_task_id = Column(Integer, ForeignKey("scan_tasks.id"), nullable=True)
    last_sast_discovery_task_id = Column(
        Integer,
        ForeignKey("scan_tasks.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    last_sast_discovery_completed_at = Column(
        DateTime,
        nullable=True,
        index=True,
    )
    last_sast_discovery_vulnerability_ids_json = Column(JSON, nullable=True)
    last_scanned_commit_sha = Column(String(64), nullable=True, index=True)
    last_scan_created_at = Column(DateTime, nullable=True, index=True)
    active_scan_task_ids_json = Column(JSON, nullable=True)
    pending_changed_files_json = Column(JSON, nullable=True)
    pending_pr_identity_json = Column(JSON, nullable=True)
    pending_git_fetch_refs_json = Column(JSON, nullable=True)
    pending_notify_json = Column(JSON, nullable=True)
    pending_lane_policy_json = Column(JSON, nullable=True)
    pending_update_count = Column(Integer, nullable=False, default=0)
    decision_status = Column(String(40), nullable=False, default="idle", index=True)
    decision_reason = Column(String(120), nullable=True)
    next_eligible_at = Column(DateTime, nullable=True, index=True)
    created_at = Column(DateTime, server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime,
        server_default=func.now(),
        onupdate=datetime.utcnow,
        nullable=False,
    )

    project = relationship("Project")
    last_scan_task = relationship("ScanTask", foreign_keys=[last_scan_task_id])
    last_sast_discovery_task = relationship(
        "ScanTask",
        foreign_keys=[last_sast_discovery_task_id],
    )

    __table_args__ = (
        UniqueConstraint(
            "provider",
            "project_id",
            "pr_id",
            name="uq_pr_webhook_throttle_provider_project_pr",
        ),
        Index("ix_pr_webhook_throttle_project_status", "project_id", "decision_status"),
        Index("ix_pr_webhook_throttle_next", "decision_status", "next_eligible_at"),
    )


class ScanSchedule(Base):
    """Periodic scan schedule."""
    __tablename__ = "scan_schedules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    cron_expression = Column(String(100), nullable=False)  # "0 2 * * *"
    scan_config = Column(Text, nullable=True)  # JSON: {scan_type, tool_types, ...}
    is_active = Column(Boolean, default=True)
    last_run_at = Column(DateTime, nullable=True)
    next_run_at = Column(DateTime, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    project = relationship("Project", back_populates="schedules")


class AuditLog(Base):
    """Immutable audit trail for sensitive operations."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    username = Column(String(200))  # Redundant — preserved if user deleted
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(50))  # scan, finding, skill, project, user, report
    resource_id = Column(String(100), nullable=True)
    details = Column(Text, nullable=True)  # JSON
    ip_address = Column(String(50), nullable=True)
    user_agent = Column(String(500), nullable=True)
    success = Column(Boolean, default=True)
    # Phase 2.5 — join key with request_errors. Migration 032 backfills this
    # column on existing deployments. Index is created in the migration; we
    # deliberately do NOT pass index=True here to avoid duplicate single-col
    # indexes via Base.metadata.create_all (see F-C1-2 from Phase 1).
    trace_id = Column(String(64), nullable=True)


class ProjectSBOM(Base):
    """SBOM (Software Bill of Materials) for a project."""
    __tablename__ = "project_sboms"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True)
    scan_task_id = Column(Integer, ForeignKey("scan_tasks.id"), nullable=True)
    branch = Column(String(200), default="main")
    format = Column(String(20), default="cyclonedx")  # cyclonedx / spdx
    spec_version = Column(String(10), default="1.5")
    raw_sbom = Column(Text)  # Full JSON
    total_components = Column(Integer, default=0)
    total_vulnerabilities = Column(Integer, default=0)
    dependency_graph_status = Column(String(20), nullable=True)
    dependency_graph_coverage = Column(Float, nullable=True)
    dependency_graph_summary = Column(Text, nullable=True)
    sca_diagnostics = Column(Text, nullable=True)
    generated_at = Column(DateTime)
    created_at = Column(DateTime, default=datetime.utcnow)

    project = relationship("Project", backref="sboms")
    components = relationship("SBOMComponent", back_populates="sbom", cascade="all, delete-orphan")


class SBOMComponent(Base):
    """Individual component in an SBOM."""
    __tablename__ = "sbom_components"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sbom_id = Column(Integer, ForeignKey("project_sboms.id"), nullable=False)
    name = Column(String(300), nullable=False)
    version = Column(String(100))
    type = Column(String(50))  # library / framework / application / os
    purl = Column(String(500), nullable=True)  # Package URL
    license = Column(Text, nullable=True)
    licenses_json = Column(JSON, nullable=True)
    is_direct = Column(Boolean, default=False)
    is_internal = Column(Boolean, nullable=True)  # None=auto-detect via patterns, True/False=manual override
    resolved_by = Column(String(40), nullable=True)
    metadata_confidence = Column(String(20), nullable=True)
    version_source = Column(String(40), nullable=True)
    version_is_dynamic = Column(Boolean, default=False)
    resolver_warnings = Column(Text, nullable=True)
    vuln_count = Column(Integer, default=0)
    highest_severity = Column(String(20), nullable=True)
    source_url = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    sbom = relationship("ProjectSBOM", back_populates="components")
    vulnerabilities = relationship("SCAVulnerability", back_populates="component", cascade="all, delete-orphan")


class SCAVulnerability(Base):
    """SCA vulnerability from Grype scan, linked to an SBOM component."""
    __tablename__ = "sca_vulnerabilities"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sbom_id = Column(Integer, ForeignKey("project_sboms.id"), nullable=False, index=True)
    sbom_component_id = Column(Integer, ForeignKey("sbom_components.id"), nullable=False, index=True)
    cve_id = Column(String(50), nullable=False, index=True)
    advisory_id = Column(String(50), nullable=True)  # PR-AB: GHSA/OSV/RUSTSEC primary id when cve_id is a CVE alias
    severity = Column(String(20))
    description = Column(Text)
    fix_versions = Column(Text)  # JSON array of version strings
    fix_state = Column(String(20))  # fixed / not-fixed / unknown
    data_source = Column(String(200))
    raw_match = Column(Text)
    ai_priority = Column(String(5), nullable=True)  # P0/P1/P2/P3
    ai_reason = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    component = relationship("SBOMComponent", back_populates="vulnerabilities")
    sbom = relationship("ProjectSBOM")

    __table_args__ = (
        UniqueConstraint("sbom_id", "sbom_component_id", "cve_id", name="uq_sca_vuln"),
    )


class DependencyEdge(Base):
    """Edge in a dependency graph — links parent component to child component."""
    __tablename__ = "dependency_edges"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sbom_id = Column(Integer, ForeignKey("project_sboms.id"), nullable=False, index=True)
    parent_id = Column(Integer, ForeignKey("sbom_components.id"), nullable=True)  # NULL = root (direct dep)
    child_id = Column(Integer, ForeignKey("sbom_components.id"), nullable=False)
    depth = Column(Integer, default=0)
    rel_type = Column(String(20), default="depends_on")
    relation_source = Column(String(40), nullable=True)
    resolver_warnings = Column(Text, nullable=True)

    sbom = relationship("ProjectSBOM")
    parent = relationship("SBOMComponent", foreign_keys=[parent_id])
    child = relationship("SBOMComponent", foreign_keys=[child_id])


class ImportedReport(Base):
    """External security report (JFrog Xray, Snyk, etc.)."""
    __tablename__ = "imported_reports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True)
    source = Column(String(50))  # jfrog_xray / snyk / manual
    filename = Column(String(300))
    raw_data = Column(Text)
    findings_count = Column(Integer, default=0)
    ai_assessment = Column(Text, nullable=True)  # AI assessment result JSON
    ai_verdict = Column(String(20), nullable=True)  # APPROVE / BLOCK / CONDITIONAL
    analyze_status = Column(String(20), nullable=True)  # pending / running / completed / failed
    analyze_progress = Column(Integer, default=0)  # 0-100
    analyze_error = Column(String(500), nullable=True)
    ticket_no = Column(String(100), nullable=True, index=True)  # 关联工单号
    deploy_desc = Column(Text, nullable=True)  # 部署场景描述（Stage 2 准入评估用）
    uploaded_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    findings = relationship("ImportedFinding", back_populates="report", cascade="all, delete-orphan")


class ImportedFinding(Base):
    """Finding from an imported external report."""
    __tablename__ = "imported_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    report_id = Column(Integer, ForeignKey("imported_reports.id"), nullable=False)
    title = Column(String(500))
    severity = Column(String(20))
    description = Column(Text, nullable=True)
    cve_id = Column(String(50), nullable=True)
    package_name = Column(Text, nullable=True)
    package_version = Column(Text, nullable=True)
    fix_version = Column(Text, nullable=True)
    ai_priority = Column(String(5), nullable=True)  # P0/P1/P2/P3
    ai_reason = Column(Text, nullable=True)  # AI 降噪理由
    raw_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    report = relationship("ImportedReport", back_populates="findings")


class ChatSession(Base):
    """User-owned AI Chat conversation session."""

    __tablename__ = "chat_sessions"
    __table_args__ = (
        Index(
            "ix_chat_sessions_user_scope_updated",
            "user_id",
            "scope_type",
            "updated_at",
        ),
        Index(
            "ix_chat_sessions_user_scope_id_updated",
            "user_id",
            "scope_type",
            "scope_id",
            "updated_at",
        ),
        Index("ix_chat_sessions_user_archived", "user_id", "archived_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    scope_type = Column(String(32), nullable=False, index=True)
    scope_id = Column(String(128), nullable=True, index=True)
    title = Column(String(255), nullable=False, default="New Chat")
    provider_session_id = Column(String(255), nullable=True, index=True)
    summary = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    archived_at = Column(DateTime, nullable=True, index=True)

    messages = relationship(
        "ChatMessage",
        back_populates="session",
        cascade="all, delete-orphan",
        order_by="ChatMessage.created_at",
    )


class ChatMessage(Base):
    """Persisted user-visible AI Chat message."""

    __tablename__ = "chat_messages"
    __table_args__ = (
        Index("ix_chat_messages_session_created", "session_id", "created_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(
        Integer,
        ForeignKey("chat_sessions.id"),
        nullable=False,
        index=True,
    )
    role = Column(String(16), nullable=False)
    content = Column(Text, nullable=False)
    tool_calls = Column(Text, nullable=True)
    action_results = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    session = relationship("ChatSession", back_populates="messages")


class ChatTurn(Base):
    """One user request/assistant response execution turn."""

    __tablename__ = "chat_turns"
    __table_args__ = (
        Index("ix_chat_turns_session_started", "session_id", "started_at"),
        Index("ix_chat_turns_status_started", "status", "started_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(Integer, ForeignKey("chat_sessions.id"), nullable=False, index=True)
    user_message_id = Column(Integer, ForeignKey("chat_messages.id"), nullable=True, index=True)
    assistant_message_id = Column(Integer, ForeignKey("chat_messages.id"), nullable=True, index=True)
    provider_session_id = Column(String(255), nullable=True, index=True)
    status = Column(String(32), nullable=False, default="running", index=True)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    completed_at = Column(DateTime, nullable=True, index=True)
    duration_ms = Column(Integer, nullable=True)

    events = relationship(
        "ChatTurnEvent",
        back_populates="turn",
        cascade="all, delete-orphan",
        order_by="ChatTurnEvent.seq",
    )


class ChatTurnEvent(Base):
    """Persisted runtime event for a chat turn."""

    __tablename__ = "chat_turn_events"
    __table_args__ = (
        Index("ix_chat_turn_events_turn_seq", "turn_id", "seq", unique=True),
        Index("ix_chat_turn_events_type_created", "event_type", "created_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    turn_id = Column(Integer, ForeignKey("chat_turns.id"), nullable=False, index=True)
    seq = Column(Integer, nullable=False)
    event_type = Column(String(64), nullable=False, index=True)
    payload_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    turn = relationship("ChatTurn", back_populates="events")


# === Part 2 + Part 4: Runtime Settings & Vulnerability Lifecycle ===


class SystemSetting(Base):
    """Runtime-configurable system settings (admin-managed)."""
    __tablename__ = "system_settings"

    key = Column(String(100), primary_key=True)
    value = Column(Text, nullable=False)
    description = Column(String(500))
    category = Column(String(50))  # scan, worker, ai
    updated_at = Column(DateTime, onupdate=datetime.utcnow)
    updated_by = Column(String(100))


class License(Base):
    """License activation record."""
    __tablename__ = "licenses"

    id = Column(Integer, primary_key=True, autoincrement=True)
    license_key = Column(Text, nullable=False)
    license_id = Column(String(120), nullable=True, unique=True, index=True)
    license_mode = Column(String(20), nullable=False, default="reset")
    payload_json = Column(Text, nullable=True)
    activated_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    replaces_license_id = Column(String(120), nullable=True)
    licensed_to = Column(String(200), nullable=False)
    max_projects = Column(Integer, nullable=False)
    max_users = Column(Integer, nullable=False)
    features = Column(Text)
    expires_at = Column(DateTime, nullable=False)
    issued_at = Column(DateTime, nullable=False)
    activated_at = Column(DateTime, default=datetime.utcnow)
    is_active = Column(Boolean, default=True)


class LicenseEntitlement(Base):
    """Effective entitlement snapshot for the active commercial period."""
    __tablename__ = "license_entitlements"
    __table_args__ = (
        Index("ux_license_entitlements_row_module", "license_row_id", "module", unique=True),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    license_row_id = Column(Integer, ForeignKey("licenses.id"), nullable=False, index=True)
    external_license_id = Column(String(120), nullable=False, index=True)
    module = Column(String(40), nullable=False, index=True)
    enabled = Column(Boolean, nullable=False, default=False)
    quota_limit = Column(Integer, nullable=True)
    period_starts_at = Column(DateTime, nullable=False)
    period_ends_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class LicenseUsageLedger(Base):
    """Append-only quota usage and license adjustment ledger."""
    __tablename__ = "license_usage_ledger"

    id = Column(Integer, primary_key=True, autoincrement=True)
    license_row_id = Column(Integer, ForeignKey("licenses.id"), nullable=False, index=True)
    external_license_id = Column(String(120), nullable=False, index=True)
    module = Column(String(40), nullable=False, index=True)
    delta = Column(Integer, nullable=False)
    reason = Column(String(40), nullable=False, index=True)
    task_type = Column(String(40), nullable=True, index=True)
    task_id = Column(Integer, nullable=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True, index=True)
    group_id = Column(Integer, ForeignKey("project_groups.id"), nullable=True, index=True)
    request_id = Column(String(120), nullable=True, index=True)
    metadata_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)


class VulnMasterSsoCode(Base):
    """One-time launch code issued by LianSec for VulnMaster sidecar login."""
    __tablename__ = "vuln_master_sso_codes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    code_hash = Column(String(64), nullable=False, unique=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    username = Column(String(200), nullable=False)
    nonce = Column(String(128), nullable=True)
    capabilities_json = Column(Text, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    consumed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class ProjectVulnerability(Base):
    """Tracks a unique vulnerability across scans for a project+branch."""
    __tablename__ = "project_vulnerabilities"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    branch = Column(String(200), nullable=False, index=True)
    fingerprint = Column(String(64), nullable=False, index=True)

    # Status: open / fixed / suppressed / accepted_risk
    status = Column(String(20), default="open", index=True)

    # Snapshot fields (copied from latest finding to avoid joins)
    severity = Column(String(20))
    title = Column(String(500))
    file_path = Column(String(500))
    cwe_id = Column(String(20))
    cve_id = Column(String(50))
    advisory_id = Column(String(50), nullable=True)  # PR-AB: GHSA/OSV/RUSTSEC primary id when cve_id is a CVE alias
    package_name = Column(String(200))
    package_version = Column(String(100))  # PR-H: package version for SCA fingerprint dimension
    source = Column(String(20))

    # 6-tuple identity scope (line B Phase 7 — Invariant #23)
    #   (project_id, branch, skill_used, source_class, pr_id, source)
    # Reconciler mark-fixed sweep only touches rows matching the current
    # scan's 6-tuple; legacy NULL rows are dedup-only. See
    # docs/implementation/vuln-lifecycle.md.
    #
    # DEPRECATED: Phase 7 removed ``scan_type`` from identity scope, kept
    # for backward-compat audit metadata; still written on create but
    # never filtered on in ``_pv_scope_filter``.
    scan_type = Column(String(20), nullable=True)
    skill_used = Column(String(200), nullable=True)
    pr_id = Column(String(100), nullable=True)  # String(100) mirrors ScanTask.pr_id (F-LB-1)
    # source_class:
    #   - PG: migration 034 sets NOT NULL after backfill runs.
    #   - SQLite: 034 is a no-op (full-table rebuild too risky); invariant
    #     enforced at ORM layer via default='sast' + explicit writes in the
    #     reconciler. Column is therefore left nullable in ORM metadata so
    #     that ``Base.metadata.create_all`` on a fresh SQLite DB matches
    #     what the migration will leave behind.
    source_class = Column(String(20), nullable=True, default="sast")

    # Lifecycle tracking
    first_seen_scan_id = Column(Integer, ForeignKey("scan_tasks.id"))
    first_seen_at = Column(DateTime)
    last_seen_scan_id = Column(Integer, ForeignKey("scan_tasks.id"))
    last_seen_at = Column(DateTime)
    fixed_by_scan_id = Column(Integer, ForeignKey("scan_tasks.id"), nullable=True)
    fixed_at = Column(DateTime, nullable=True)

    # Severity adjustment (downgrade by admin)
    adjusted_severity = Column(String(20), nullable=True)    # admin override, e.g. CRITICAL→MEDIUM
    adjust_reason = Column(Text, nullable=True)
    adjusted_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    adjusted_at = Column(DateTime, nullable=True)

    # Suppression
    suppressed_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    suppressed_at = Column(DateTime, nullable=True)
    suppressed_reason = Column(Text, nullable=True)

    # False positive marking (Bug #6 — PR-I)
    is_fp = Column(Boolean, default=False)
    fp_source = Column(String(20), nullable=True)  # "ai_denoise" / "user" / "unknown" / NULL (PR-J)
    status_before_fp = Column(String(20), nullable=True)  # status before FP marking, for restore on unmark
    fp_marked_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    fp_marked_at = Column(DateTime, nullable=True)
    fp_reason = Column(Text, nullable=True)

    # Link to latest finding detail
    latest_finding_id = Column(Integer, ForeignKey("scan_findings.id"), nullable=True)

    # Phase 3: DAST verification tracking
    dast_verified_at = Column(DateTime, nullable=True)
    dast_verified_by_test_id = Column(Integer, ForeignKey("vuln_tests.id"), nullable=True)
    # PR-D1: tested-state tristate tracking (Bug #4 fix). Migration 042.
    dast_tested_at = Column(DateTime, nullable=True)
    dast_tested_by_test_id = Column(Integer, nullable=True)  # FK-shape to vuln_tests.id
    dast_verdict = Column(String(32), nullable=True)  # verified_exploitable / tested_inconclusive / tested_not_exploitable

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    __table_args__ = (
        UniqueConstraint("project_id", "branch", "fingerprint", name="uq_pv_project_branch_fp"),
        UniqueConstraint(
            "project_id",
            "id",
            name="uq_project_vulnerabilities_project_id_id",
        ),
        Index("ix_pv_project_branch_status", "project_id", "branch", "status"),
        # line B Phase 6 — reconciler 4-tuple scope lookup (migration 033)
        Index(
            "ix_pv_scope",
            "project_id", "branch", "scan_type", "skill_used", "source_class",
        ),
    )

    # Relationships
    project = relationship("Project")
    latest_finding = relationship("ScanFinding", foreign_keys=[latest_finding_id])


class VulnerabilitySlaReminder(Base):
    __tablename__ = "vulnerability_sla_reminders"

    vulnerability_id = Column(Integer, ForeignKey("project_vulnerabilities.id", ondelete="CASCADE"), primary_key=True)
    recipient_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True)
    due_at = Column(DateTime, primary_key=True)
    stage = Column(String(20), primary_key=True)
    created_at = Column(DateTime, nullable=False)


class ProjectSlaSnapshot(Base):
    __tablename__ = "project_sla_snapshots"

    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    day = Column(String(10), primary_key=True)
    observed_at = Column(DateTime, nullable=False)
    due_soon = Column(Integer, nullable=False)
    overdue = Column(Integer, nullable=False)
    disposed = Column(Integer, nullable=False)


class VulnTest(Base):
    """Vulnerability test (web pentest / mobile security analysis)."""
    __tablename__ = "vuln_tests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    test_type = Column(String(20), nullable=False, index=True)  # web / mobile
    test_mode = Column(String(30), nullable=False)
        # web: pentest / report_verify / sast_verify / custom
        # mobile: report_verify / sast_verify / hunt
    status = Column(String(20), default="pending", index=True)  # pending/running/completed/failed/cancelled
    display_name = Column(String(500))

    # Target
    target_url = Column(String(1000), nullable=True)       # web
    target_app = Column(String(500), nullable=True)         # mobile: app name
    apk_path = Column(String(500), nullable=True)           # mobile: uploaded APK

    # Authentication (web)
    auth_type = Column(String(20), nullable=True)           # cookie/jwt/basic/custom_header
    auth_config = Column(Text, nullable=True)               # JSON

    # Input files
    uploaded_report_path = Column(String(500), nullable=True)
    uploaded_report_name = Column(String(300), nullable=True)
    custom_prompt = Column(Text, nullable=True)

    # Mobile
    hunt_pattern = Column(String(100), nullable=True)       # sql-injection, hardcoded-secrets, etc.

    # Execution
    celery_task_id = Column(String(255), nullable=True, index=True)
    progress = Column(Integer, default=0)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    duration_ms = Column(Integer, nullable=True)
    error_message = Column(Text, nullable=True)
    skill_used = Column(String(200), nullable=True)

    # Streaming / session tracking
    claude_session_id = Column(String(255), nullable=True)  # For streaming event correlation

    # Results
    summary = Column(Text, nullable=True)                   # JSON
    report_markdown = Column(Text, nullable=True)           # VERIFICATION_REPORT.md
    evidence_dir = Column(String(500), nullable=True)

    # Ownership
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True)
    runtime_profile_id = Column(
        Integer,
        ForeignKey("project_runtime_profiles.id"),
        nullable=True,
    )
    runtime_snapshot = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Phase 1+2: SAST injection + sandbox
    sast_findings_injected = Column(Integer, default=0)
    auto_deploy = Column(Boolean, default=False)
    sandbox_container_id = Column(String(255), nullable=True)
    deploy_ref = Column(String(500), nullable=True)  # branch/commit/PR ref for sandbox checkout
    execution_log = Column(Text, nullable=True)  # JSON: persisted Redis streaming log for replay after TTL

    # Unified scan group
    group_id = Column(String(36), nullable=True, index=True)

    findings = relationship("VulnTestFinding", back_populates="vuln_test",
                          cascade="all, delete-orphan")
    runtime_profile = relationship("ProjectRuntimeProfile")


class VulnTestFinding(Base):
    """Finding from a vulnerability test."""
    __tablename__ = "vuln_test_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    vuln_test_id = Column(Integer, ForeignKey("vuln_tests.id"), nullable=False, index=True)
    title = Column(String(500))
    severity = Column(String(20))
    category = Column(String(100), nullable=True)           # SQL Injection, XSS, etc.
    description = Column(Text)
    evidence = Column(Text, nullable=True)                  # PoC details
    evidence_files = Column(Text, nullable=True)            # JSON: ["screenshots/xss.png"]
    recommendation = Column(Text, nullable=True)
    cwe_id = Column(String(20), nullable=True)
    cvss_score = Column(String(10), nullable=True)
    verified = Column(Boolean, default=False)               # confirmed exploitable
    raw_json = Column(Text, nullable=True)

    # Phase 3: DAST ↔ SAST linkage
    linked_vuln_id = Column(Integer, ForeignKey("project_vulnerabilities.id"), nullable=True)
    verification_status = Column(String(20), nullable=True)  # confirmed / not_reproduced / inconclusive
    is_fp = Column(Boolean, default=False)
    fp_reason = Column(Text, nullable=True)
    fp_marked_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    fp_marked_at = Column(DateTime, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)

    vuln_test = relationship("VulnTest", back_populates="findings")
    linked_vuln = relationship("ProjectVulnerability", foreign_keys=[linked_vuln_id])


class VulnSnapshot(Base):
    """Point-in-time snapshot recorded after each reconciliation."""
    __tablename__ = "vuln_snapshots"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), index=True)
    branch = Column(String(200), index=True)
    scan_task_id = Column(Integer, ForeignKey("scan_tasks.id"))
    scan_mode = Column(String(20))
    open_total = Column(Integer)
    new_count = Column(Integer)
    fixed_count = Column(Integer)
    critical_count = Column(Integer)
    high_count = Column(Integer)
    medium_count = Column(Integer)
    low_count = Column(Integer)
    created_at = Column(DateTime, default=datetime.utcnow)


class RequestError(Base):
    """Line A platform observability — one row per captured non-scan exception.

    Written by ``backend/services/error_sink.py`` from:
      * the global FastAPI exception handler (HTTP path)
      * the Celery ``task_failure`` signal (non-scan tasks, Phase 2)
      * the ``BackgroundTasks`` dispatcher fallback (Phase 2)

    ``trace_id`` is the join key between this table and ``audit_logs`` (see
    Phase 2.5). ``details_json`` is plain ``Text`` — SQLite is the default
    backend and the project never uses JSONB (Invariant #9).
    """

    __tablename__ = "request_errors"

    id = Column(Integer, primary_key=True, autoincrement=True)
    trace_id = Column(String(64), nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    user_id = Column(Integer, nullable=True)
    route = Column(String(500), nullable=True)
    method = Column(String(10), nullable=True)
    status_code = Column(Integer, nullable=True)
    exception_class = Column(String(200), nullable=True)
    brief_message = Column(String(500), nullable=True)
    details_json = Column(Text, nullable=True)
    celery_task_id = Column(String(100), nullable=True)
    source = Column(String(30), nullable=False)


class ProjectGroup(Base):
    """Project group for organizing related projects."""
    __tablename__ = "project_groups"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    color = Column(String(20), nullable=True)  # Hex color, e.g. "#3b82f6"
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    mappings = relationship("ProjectGroupMapping", back_populates="group", cascade="all, delete-orphan")


class ProjectGroupMapping(Base):
    """Many-to-many mapping between projects and groups."""
    __tablename__ = "project_group_mappings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    group_id = Column(Integer, ForeignKey("project_groups.id", ondelete="CASCADE"), nullable=False)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)

    __table_args__ = (
        UniqueConstraint("group_id", "project_id", name="uq_group_project"),
    )

    group = relationship("ProjectGroup", back_populates="mappings")
    project = relationship("Project")


class GroupSnapshot(Base):
    """Precomputed analytics snapshot for a project group."""
    __tablename__ = "group_snapshots"

    id = Column(Integer, primary_key=True, autoincrement=True)
    group_id = Column(Integer, ForeignKey("project_groups.id", ondelete="CASCADE"), nullable=False, index=True)
    snapshot_type = Column(String(50), nullable=False)
    data = Column(JSON, nullable=False)
    computed_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index("ix_group_snapshot_type", "group_id", "snapshot_type"),
    )


class GroupProjectEdge(Base):
    """Directed edge between projects in a group topology."""
    __tablename__ = "group_project_edges"

    id = Column(Integer, primary_key=True, autoincrement=True)
    group_id = Column(Integer, ForeignKey("project_groups.id", ondelete="CASCADE"), nullable=False, index=True)
    source_project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    target_project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    edge_type = Column(String(50), nullable=False)
    label = Column(String(200), nullable=True)
    confidence = Column(String(20), default="confirmed")
    metadata_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    created_by = Column(String(50), nullable=True)

    __table_args__ = (
        UniqueConstraint("group_id", "source_project_id", "target_project_id", "edge_type", name="uq_group_edge"),
    )


class AttackChain(Base):
    """Reconstructed attack chain across projects in a group."""
    __tablename__ = "attack_chains"

    id = Column(Integer, primary_key=True, autoincrement=True)
    group_id = Column(Integer, ForeignKey("project_groups.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(300), nullable=False)
    feasibility = Column(String(20), nullable=False)
    source = Column(String(20), nullable=False)
    template_name = Column(String(200), nullable=True)
    reasoning = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    steps = relationship("AttackChainStep", back_populates="chain", cascade="all, delete-orphan", order_by="AttackChainStep.step_order")


class AttackChainStep(Base):
    """Single step in an attack chain."""
    __tablename__ = "attack_chain_steps"

    id = Column(Integer, primary_key=True, autoincrement=True)
    chain_id = Column(Integer, ForeignKey("attack_chains.id", ondelete="CASCADE"), nullable=False, index=True)
    step_order = Column(Integer, nullable=False)
    phase = Column(String(20), nullable=False)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    vuln_id = Column(Integer, ForeignKey("project_vulnerabilities.id"), nullable=True)
    cwe_id = Column(String(20), nullable=True)
    cve_id = Column(String(50), nullable=True)
    description = Column(Text, nullable=True)

    chain = relationship("AttackChain", back_populates="steps")


class BatchJob(Base):
    """Tracks batch import and multi-select operation jobs."""
    __tablename__ = "batch_jobs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    job_type = Column(String(30), nullable=False)  # create_projects | build_graph | create_skill | scan
    status = Column(String(20), default="pending")  # pending | validating | running | completed | partial_failure | failed
    total_count = Column(Integer, default=0)
    success_count = Column(Integer, default=0)
    failed_count = Column(Integer, default=0)
    concurrency = Column(Integer, default=2)
    items = Column(Text, nullable=True)  # JSON: [{project_id, project_name, status, error, task_id}]
    validation_errors = Column(Text, nullable=True)  # JSON: [{row, field, error}]
    options = Column(Text, nullable=True)  # JSON: operation-specific options
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)


class SRCReport(Base):
    """Uploaded SRC penetration test report awaiting verification."""
    __tablename__ = "src_reports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True)
    filename = Column(String(300))
    file_type = Column(String(10))  # docx/doc/html/md
    raw_text = Column(Text, nullable=True)
    parse_status = Column(String(20), default="pending")  # pending/running/completed/failed
    findings_count = Column(Integer, default=0)
    verify_all = Column(Boolean, default=False)
    auth_type = Column(String(20), nullable=True)
    auth_config = Column(Text, nullable=True)  # JSON
    source_type = Column(String(20), default="upload")  # "upload" (one-time) / "periodic"
    external_id = Column(String(300), nullable=True)  # External unique ID for dedup (e.g. SRC-2026-001)
    external_title = Column(String(500), nullable=True)
    external_url = Column(Text, nullable=True)
    submitter_handle = Column(String(200), nullable=True)
    submitted_at = Column(DateTime, nullable=True)
    periodic_task_id = Column(Integer, ForeignKey("src_periodic_tasks.id"), nullable=True)  # scoped dedup per task
    external_source_key = Column(String(500), nullable=True, index=True)
    mcp_credential_profile_id = Column(
        Integer,
        ForeignKey("credential_profiles.id"),
        nullable=True,
    )
    external_company = Column(String(200), nullable=True)
    external_program = Column(String(300), nullable=True)
    external_state = Column(String(100), nullable=True, index=True)
    external_state_group = Column(String(50), nullable=True, index=True)
    external_severity = Column(String(50), nullable=True)
    external_labels = Column(JSON, nullable=True)
    external_target = Column(Text, nullable=True)
    external_raw_metadata = Column(JSON, nullable=True)
    external_content_hash = Column(String(100), nullable=True)
    external_metadata_hash = Column(String(100), nullable=True)
    last_content_changed_at = Column(DateTime, nullable=True)
    sync_status = Column(String(40), nullable=True, index=True)
    liansec_status = Column(String(40), nullable=True, index=True)
    is_new = Column(Boolean, default=False, index=True)
    first_seen_at = Column(DateTime, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)
    last_synced_at = Column(DateTime, nullable=True)
    last_status_recomputed_at = Column(DateTime, nullable=True)
    display_severity = Column(String(20), nullable=True, index=True)
    display_severity_source = Column(String(30), nullable=True)
    bounty_rule_version_id = Column(
        Integer,
        ForeignKey("bounty_scoring_rule_versions.id"),
        nullable=True,
    )
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    findings = relationship("SRCReportFinding", back_populates="report", cascade="all, delete-orphan")
    execution_links = relationship(
        "SRCPeriodicExecutionReport",
        back_populates="report",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index(
            "uq_src_reports_external_identity",
            "external_source_key",
            "external_id",
            unique=True,
            sqlite_where=external_source_key.isnot(None) & external_id.isnot(None),
            postgresql_where=external_source_key.isnot(None) & external_id.isnot(None),
        ),
    )


class SRCReportFinding(Base):
    """Extracted vulnerability finding from an SRC report."""
    __tablename__ = "src_report_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    report_id = Column(Integer, ForeignKey("src_reports.id"), nullable=False)
    title = Column(String(500))
    severity = Column(String(20))
    vuln_type = Column(String(100), nullable=True)
    target_url = Column(Text, nullable=True)
    affected_endpoint = Column(Text, nullable=True)
    description = Column(Text, nullable=True)
    suggested_steps = Column(Text, nullable=True)
    request_example = Column(Text, nullable=True)
    review_status = Column(String(20), default="pending")  # pending/pending_review/confirmed/edited/rejected
    test_case = Column(Text, nullable=True)  # JSON
    test_auth_type = Column(String(20), nullable=True)
    test_auth_config = Column(Text, nullable=True)  # JSON
    vuln_test_id = Column(Integer, ForeignKey("vuln_tests.id"), nullable=True)
    verify_result = Column(String(20), default="pending")  # pending/running/reproduced/failed/blocked/uncertain
    liansec_finding_status = Column(String(40), nullable=True, index=True)

    # Cross-report deduplication
    dedup_fingerprint = Column(String(64), nullable=True, index=True)
    dedup_of_finding_id = Column(Integer, ForeignKey("src_report_findings.id"), nullable=True)
    dedup_status = Column(String(20), default="unique")  # unique, duplicate
    dedup_of_external_id = Column(String(300), nullable=True)
    dedup_reason = Column(Text, nullable=True)
    dedup_evidence_markers = Column(JSON, nullable=True)

    # Periodic execution linkage
    periodic_execution_id = Column(Integer, ForeignKey("src_periodic_executions.id"), nullable=True)
    periodic_status = Column(String(30), nullable=True)  # pending_verification/verified/pending_submit/submitted
    periodic_result = Column(String(30), nullable=True)  # false_positive/valid/unsupported
    needs_credential = Column(Boolean, default=False)
    credential_data = Column(JSON, nullable=True)

    # Bounty
    bounty_amount = Column(Numeric(12, 2), nullable=True)
    external_finding_id = Column(String(300), nullable=True)
    external_finding_url = Column(Text, nullable=True)
    bounty_rule_version_id = Column(
        Integer,
        ForeignKey("bounty_scoring_rule_versions.id"),
        nullable=True,
    )
    latest_bounty_evaluation_id = Column(
        Integer,
        ForeignKey("bounty_evaluations.id"),
        nullable=True,
    )

    # Relationships
    report = relationship("SRCReport", back_populates="findings")
    periodic_execution = relationship("SRCPeriodicExecution", back_populates="findings")


class SRCPeriodicTask(Base):
    """Periodic SRC verification task — pulls reports from external API on schedule."""
    __tablename__ = "src_periodic_tasks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    source_kind = Column(String(20), default="skill", nullable=False)
    mcp_credential_profile_id = Column(
        Integer,
        ForeignKey("credential_profiles.id"),
        nullable=True,
    )
    mcp_server_name = Column(String(200), nullable=True)
    mcp_fetch_instructions = Column(Text, nullable=True)
    mcp_read_policy = Column(
        JSON,
        nullable=True,
        default=lambda: {"mode": "auto_read_only"},
    )
    mcp_write_policy = Column(
        JSON,
        nullable=True,
        default=lambda: {"mode": "human_confirmed"},
    )
    skill_md_path = Column(String(500), nullable=True)
    skill_md_raw = Column(Text, nullable=True)
    schedule_type = Column(String(20), default="daily")  # hourly/daily/weekly/cron
    cron_expression = Column(String(100), nullable=True)
    time_window_start = Column(String(5), nullable=True)  # "09:00"
    time_window_end = Column(String(5), nullable=True)  # "18:00"
    approval_mode = Column(String(20), default="auto")  # auto, manual, none
    webhook_type = Column(String(20), nullable=True)  # wecom/feishu/dingtalk/custom
    webhook_url = Column(String(500), nullable=True)
    # 事件驱动告警配置：events 三类基础事件开关、severity_levels 勾选的
    # 告警级别、report_bounty_threshold 单报告赏金阈值、digest 执行摘要开关
    notify_config = Column(JSON, nullable=True)
    total_reports_processed = Column(Integer, default=0)  # Cumulative count of reports fetched across all executions
    last_fetched_at = Column(DateTime, nullable=True)  # Timestamp cursor for incremental fetch (NULL=never fetched)
    sync_mode = Column(String(30), default="incremental")
    active_state_filter = Column(JSON, nullable=True)
    history_state_filter = Column(JSON, nullable=True)
    last_seen_external_id = Column(String(300), nullable=True)
    last_sync_started_at = Column(DateTime, nullable=True)
    last_sync_completed_at = Column(DateTime, nullable=True)
    auto_verify_state_groups = Column(JSON, nullable=True)
    status = Column(String(20), default="active")  # active/paused/error
    locked = Column(Boolean, default=False)
    locked_at = Column(DateTime, nullable=True)
    bounty_enabled = Column(Boolean, default=False)
    bounty_rule_version_id = Column(
        Integer,
        ForeignKey("bounty_scoring_rule_versions.id"),
        nullable=True,
    )
    dedup_candidate_limit_override = Column(Integer, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    mcp_credential_profile = relationship(
        "CredentialProfile",
        foreign_keys=[mcp_credential_profile_id],
    )
    executions = relationship("SRCPeriodicExecution", back_populates="task", cascade="all, delete-orphan")
    execution_report_links = relationship(
        "SRCPeriodicExecutionReport",
        back_populates="task",
        cascade="all, delete-orphan",
    )


class SRCPeriodicExecution(Base):
    """A single execution run of a periodic SRC verification task."""
    __tablename__ = "src_periodic_executions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    task_id = Column(Integer, ForeignKey("src_periodic_tasks.id"), nullable=False)
    execution_number = Column(Integer, default=0)  # per-task sequence: 1, 2, 3...
    status = Column(String(30), default="pending")  # pending/running/awaiting_credentials/verifying/submitting/completed/failed
    phase = Column(String(30), nullable=True)  # fetch/parse/testcase/credential_check/verify/submit/notify
    reports_fetched = Column(Integer, default=0)
    findings_parsed = Column(Integer, default=0)
    findings_verified = Column(Integer, default=0)
    findings_valid = Column(Integer, default=0)
    findings_false_positive = Column(Integer, default=0)
    findings_unsupported = Column(Integer, default=0)
    findings_error = Column(Integer, default=0)
    findings_submitted = Column(Integer, default=0)
    fetch_scope = Column(JSON, nullable=True)
    fetched_report_ids = Column(JSON, nullable=True)
    fetch_diagnostics = Column(JSON, nullable=True)
    notification_sent = Column(Boolean, default=False)
    notification_status = Column(String(20), nullable=True)  # success/failed
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    task = relationship("SRCPeriodicTask", back_populates="executions")
    findings = relationship("SRCReportFinding", back_populates="periodic_execution",
                            cascade="all, delete-orphan")
    report_links = relationship(
        "SRCPeriodicExecutionReport",
        back_populates="execution",
        cascade="all, delete-orphan",
    )


class SRCPeriodicExecutionReport(Base):
    """Join table recording how one periodic execution handled one SRC report."""
    __tablename__ = "src_periodic_execution_reports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    periodic_execution_id = Column(
        Integer,
        ForeignKey("src_periodic_executions.id"),
        nullable=False,
        index=True,
    )
    periodic_task_id = Column(
        Integer,
        ForeignKey("src_periodic_tasks.id"),
        nullable=False,
        index=True,
    )
    report_id = Column(Integer, ForeignKey("src_reports.id"), nullable=False, index=True)
    external_id = Column(String(300), nullable=False, index=True)
    external_state = Column(String(100), nullable=True)
    sync_action = Column(String(40), nullable=False)
    parse_action = Column(String(40), nullable=True)
    reason = Column(Text, nullable=True)
    diagnostics = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    report = relationship("SRCReport", back_populates="execution_links")
    execution = relationship("SRCPeriodicExecution", back_populates="report_links")
    task = relationship("SRCPeriodicTask", back_populates="execution_report_links")


class SRCExternalAction(Base):
    """Human-confirmed external SRC writeback action draft."""
    __tablename__ = "src_external_actions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    periodic_task_id = Column(
        Integer,
        ForeignKey("src_periodic_tasks.id"),
        nullable=False,
        index=True,
    )
    periodic_execution_id = Column(
        Integer,
        ForeignKey("src_periodic_executions.id"),
        nullable=True,
        index=True,
    )
    report_id = Column(
        Integer,
        ForeignKey("src_reports.id"),
        nullable=True,
        index=True,
    )
    finding_id = Column(
        Integer,
        ForeignKey("src_report_findings.id"),
        nullable=True,
        index=True,
    )
    action_type = Column(String(50), nullable=False)
    status = Column(String(30), default="draft", nullable=False, index=True)
    proposal_json = Column(JSON, nullable=False)
    approved_json = Column(JSON, nullable=True)
    approved_payload_json = Column(JSON, nullable=True)
    mcp_tool_name = Column(String(200), nullable=True)
    mcp_tool_arguments_redacted = Column(JSON, nullable=True)
    credential_profile_id = Column(
        Integer,
        ForeignKey("credential_profiles.id"),
        nullable=False,
    )
    credential_profile_updated_at = Column(DateTime, nullable=True)
    mcp_server_name = Column(String(200), nullable=True)
    tool_schema_digest = Column(String(100), nullable=True)
    external_report_id = Column(String(200), nullable=True, index=True)
    dry_run = Column(Boolean, default=True, nullable=False)
    idempotency_key = Column(String(200), nullable=False, unique=True)
    external_action_id = Column(String(200), nullable=True)
    mcp_execution_result = Column(JSON, nullable=True)
    result_json = Column(JSON, nullable=True)
    error_message = Column(Text, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    approved_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    sent_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    approved_at = Column(DateTime, nullable=True)
    sent_at = Column(DateTime, nullable=True)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )

    task = relationship("SRCPeriodicTask", foreign_keys=[periodic_task_id])
    execution = relationship(
        "SRCPeriodicExecution",
        foreign_keys=[periodic_execution_id],
    )
    report = relationship("SRCReport", foreign_keys=[report_id])
    finding = relationship("SRCReportFinding", foreign_keys=[finding_id])
    credential_profile = relationship(
        "CredentialProfile",
        foreign_keys=[credential_profile_id],
    )

    __table_args__ = (
        Index("ix_src_external_actions_task_status", "periodic_task_id", "status"),
        Index(
            "ix_src_external_actions_report_status",
            "external_report_id",
            "status",
        ),
        Index("ix_src_external_actions_finding_status", "finding_id", "status"),
    )


SRC_EXTERNAL_ACTION_STATUSES = {
    "draft",
    "approved",
    "sending",
    "sent",
    "failed",
    "cancelled",
    "reconcile_required",
}


class ReportShare(Base):
    """Reusable public HTML report share link."""
    __tablename__ = "report_shares"

    id = Column(Integer, primary_key=True, autoincrement=True)
    report_type = Column(String(32), nullable=False, index=True)
    resource_id = Column(Integer, nullable=False, index=True)
    project_id = Column(Integer, nullable=True, index=True)
    branch = Column(String(255), nullable=True, index=True)
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    token_ciphertext = Column(Text, nullable=False)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    revoked_at = Column(DateTime, nullable=True)
    last_accessed_at = Column(DateTime, nullable=True)
    access_count = Column(Integer, default=0, nullable=False)
    metadata_json = Column(Text, nullable=True)
    filters_json = Column(Text, nullable=True)


class SkillPatchProposal(Base):
    """Proposed patch to a security review skill, with review evidence."""
    __tablename__ = "skill_patch_proposals"
    __table_args__ = (
        Index(
            "ix_skill_patch_proposals_project_branch_fp",
            "project_id", "branch", "fingerprint",
        ),
        Index(
            "ix_skill_patch_proposals_skill_status",
            "skill_id", "status",
        ),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    skill_id = Column(Integer, ForeignKey("skill_mappings.id"), nullable=False, index=True)
    source_skill_used = Column(String(200), nullable=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=True, index=True)
    branch = Column(String(255), nullable=True, index=True)
    scan_task_id = Column(Integer, ForeignKey("scan_tasks.id"), nullable=True, index=True)
    finding_id = Column(Integer, ForeignKey("scan_findings.id"), nullable=True, index=True)
    project_vulnerability_id = Column(
        Integer,
        ForeignKey("project_vulnerabilities.id"),
        nullable=True,
        index=True,
    )
    agent_scan_task_id = Column(Integer, ForeignKey("agent_scan_tasks.id"), nullable=True, index=True)
    agent_scan_finding_id = Column(Integer, ForeignKey("agent_scan_findings.id"), nullable=True, index=True)
    proposal_scope = Column(
        String(20),
        default="global_skill",
        server_default="global_skill",
        nullable=False,
    )
    agent_scan_fp_memory_id = Column(
        Integer,
        ForeignKey("agent_scan_fp_memories.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    fingerprint = Column(String(64), nullable=True, index=True)
    status = Column(String(32), default="draft", nullable=False, index=True)
    fp_reason = Column(Text, nullable=False)
    evidence_json = Column(JSON, nullable=True)
    base_skill_version = Column(String(100), nullable=True)
    base_content_hash = Column(String(80), nullable=False)
    proposal_json = Column(JSON, nullable=True)
    diff_text = Column(Text, nullable=False)
    risk_summary = Column(Text, nullable=True)
    quality_gate_result = Column(JSON, nullable=True)
    applied_content_hash = Column(String(80), nullable=True)
    applied_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_by_user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    applied_at = Column(DateTime, nullable=True)

    skill = relationship("SkillMapping")
    project = relationship("Project")
    scan_task = relationship("ScanTask")
    finding = relationship("ScanFinding")
    project_vulnerability = relationship("ProjectVulnerability")
    agent_scan_fp_memory = relationship("AgentScanFalsePositiveMemory")
    created_by_user = relationship("User", foreign_keys=[created_by_user_id])
    applied_by_user = relationship("User", foreign_keys=[applied_by_user_id])
    application_logs = relationship(
        "SkillPatchApplicationLog",
        back_populates="proposal",
    )


class SkillPatchApplicationLog(Base):
    """Append-only log of applying a skill patch proposal."""
    __tablename__ = "skill_patch_application_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    proposal_id = Column(
        Integer,
        ForeignKey("skill_patch_proposals.id"),
        nullable=False,
        index=True,
    )
    skill_id = Column(Integer, ForeignKey("skill_mappings.id"), nullable=False, index=True)
    previous_content = Column(Text, nullable=False)
    new_content = Column(Text, nullable=False)
    diff_text = Column(Text, nullable=False)
    actor_user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    result = Column(String(32), nullable=False)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    proposal = relationship("SkillPatchProposal", back_populates="application_logs")
    skill = relationship("SkillMapping")
    actor = relationship("User", foreign_keys=[actor_user_id])


class ProjectFact(Base):
    """Project-scoped evidence node in the attack-path fact DAG."""

    __tablename__ = "project_facts"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "related_vulnerability_id"],
            [
                "project_vulnerabilities.project_id",
                "project_vulnerabilities.id",
            ],
            name="fk_project_facts_related_vulnerability",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "project_id",
            "fact_key",
            name="uq_project_facts_project_key",
        ),
        Index(
            "ix_project_facts_project_category",
            "project_id",
            "category",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id = Column(
        Integer,
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    fact_key = Column(String(255), nullable=False)
    category = Column(String(32), nullable=False, default="note", index=True)
    summary = Column(String(500), nullable=True)
    body = Column(Text, nullable=True)
    confidence = Column(
        String(32),
        nullable=False,
        default="tentative",
        index=True,
    )
    pinned = Column(Boolean, default=False, nullable=False)
    related_vulnerability_id = Column(
        Integer,
        nullable=True,
        index=True,
    )
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
        nullable=False,
    )

    project = relationship("Project", passive_deletes=True)
    related_vulnerability = relationship("ProjectVulnerability", viewonly=True)


class ProjectFactEdge(Base):
    """Project-scoped directed edge between two fact DAG nodes."""

    __tablename__ = "project_fact_edges"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "source_fact_key"],
            ["project_facts.project_id", "project_facts.fact_key"],
            name="fk_project_fact_edges_source",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "target_fact_key"],
            ["project_facts.project_id", "project_facts.fact_key"],
            name="fk_project_fact_edges_target",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "project_id",
            "source_fact_key",
            "target_fact_key",
            "edge_type",
            name="uq_project_fact_edges_identity",
        ),
        Index(
            "ix_project_fact_edges_project_path",
            "project_id",
            "source_fact_key",
            "target_fact_key",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id = Column(
        Integer,
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source_fact_key = Column(String(255), nullable=False)
    target_fact_key = Column(String(255), nullable=False)
    edge_type = Column(String(32), nullable=False, default="leads_to", index=True)
    confidence = Column(String(32), nullable=False, default="confirmed")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
        nullable=False,
    )

    project = relationship("Project", passive_deletes=True)


# Agent Supply Chain Scanner (PR-Q)
from backend.agent_scan.models import (  # noqa: F401,E402
    AgentScanFalsePositiveMemory,
    AgentScanFinding,
    AgentScanTarget,
    AgentScanTask,
)


class LocalUsageEvent(Base):
    """Operational usage ledger; no license row or commercial quota dependency."""
    __tablename__ = "local_usage_events"
    __table_args__ = (Index("ux_local_usage_request_module_ordinal", "request_id", "module", "ordinal", unique=True),)
    id = Column(Integer, primary_key=True)
    request_id = Column(String(255), nullable=False, index=True)
    module = Column(String(64), nullable=False, index=True)
    ordinal = Column(Integer, nullable=False, default=0)
    delta = Column(Integer, nullable=False, default=1)
    reason = Column(String(64), nullable=False)
    task_type = Column(String(64))
    task_id = Column(Integer)
    project_id = Column(Integer, index=True)
    group_id = Column(String(255))
    metadata_json = Column(Text, default="{}")
    created_by = Column(Integer)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
