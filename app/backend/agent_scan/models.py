"""ORM models for Agent Supply Chain Security Scanner."""

from datetime import datetime

from sqlalchemy import (
    Boolean, Column, Integer, String, Text, Float, DateTime, ForeignKey, JSON,
    Index, UniqueConstraint, func,
)
from sqlalchemy.orm import foreign, relationship
from backend.core.database import Base


class AgentScanTarget(Base):
    __tablename__ = "agent_scan_targets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False)
    # skill | mcp | plugin | ai_agent
    target_type = Column(String(20), nullable=False)
    # url | archive | source_code | mcp_address | mcp_config
    source_type = Column(String(20), nullable=False)
    source_value = Column(Text, nullable=False)
    source_hash = Column(String(64), nullable=True)
    start_cmd = Column(String(500), nullable=True)   # MCP server startup command (user override)
    metadata_json = Column(JSON, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    tasks = relationship("AgentScanTask", back_populates="target", cascade="all, delete-orphan")
    memories = relationship(
        "AgentScanFalsePositiveMemory",
        back_populates="target",
        cascade="all, delete-orphan",
    )


class AgentScanTask(Base):
    __tablename__ = "agent_scan_tasks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    target_id = Column(Integer, ForeignKey("agent_scan_targets.id"), nullable=False)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    # Intentionally not a DB-level ForeignKey: agent_scan_tasks and
    # agent_scan_task_runs reference each other conceptually, and avoiding a
    # circular FK keeps SQLite/PostgreSQL startup migrations simple.
    current_run_id = Column(Integer, nullable=True, index=True)
    status = Column(String(20), default="pending", index=True)
    scan_mode = Column(String(20), nullable=False)  # rules_only | ai_only | rules_and_ai
    target_type = Column(String(20), nullable=False, index=True)

    # Scan config
    scan_config = Column(JSON, nullable=True)

    # Execution
    celery_task_id = Column(String(255), nullable=True, index=True)
    progress = Column(Integer, default=0)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    duration_ms = Column(Integer, nullable=True)
    error_message = Column(Text, nullable=True)
    log_text = Column(Text, nullable=True)

    # Results
    summary = Column(JSON, nullable=True)
    trust_score = Column(Float, nullable=True)
    checklist = Column(JSON, nullable=True)

    # Sandbox (PR-R)
    sandbox_enabled = Column(Boolean, nullable=True, default=False)
    sandbox_agent = Column(String(30), nullable=True)     # "claude-code" / "cline" / None=auto
    sandbox_status = Column(String(20), nullable=True)     # pending/running/completed/failed/timeout
    sandbox_result = Column(JSON, nullable=True)           # behavior summary JSON
    sandbox_started_at = Column(DateTime, nullable=True)
    sandbox_completed_at = Column(DateTime, nullable=True)
    sandbox_container_id = Column(String(80), nullable=True)

    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    target = relationship("AgentScanTarget", back_populates="tasks")
    runs = relationship(
        "AgentScanTaskRun",
        back_populates="task",
        cascade="all, delete-orphan",
        foreign_keys="AgentScanTaskRun.task_id",
        order_by="AgentScanTaskRun.run_number",
    )
    current_run = relationship(
        "AgentScanTaskRun",
        primaryjoin=lambda: AgentScanTask.current_run_id == foreign(AgentScanTaskRun.id),
        viewonly=True,
        uselist=False,
    )
    findings = relationship("AgentScanFinding", back_populates="scan_task", cascade="all, delete-orphan")
    report_shares = relationship(
        "AgentScanReportShare",
        back_populates="task",
        cascade="all, delete-orphan",
    )


class AgentScanTaskRun(Base):
    __tablename__ = "agent_scan_task_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    task_id = Column(
        Integer,
        ForeignKey("agent_scan_tasks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    run_number = Column(Integer, nullable=False)
    requested_execution_mode = Column(String(20), nullable=False, default="auto")
    execution_mode = Column(String(20), nullable=False)
    baseline_run_id = Column(
        Integer,
        ForeignKey("agent_scan_task_runs.id"),
        nullable=True,
        index=True,
    )
    scan_mode = Column(String(20), nullable=False)
    scan_config = Column(JSON, nullable=True)
    target_snapshot = Column(JSON, nullable=True)
    status = Column(String(20), default="pending", index=True)
    progress = Column(Integer, default=0)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    duration_ms = Column(Integer, nullable=True)
    error_message = Column(Text, nullable=True)
    log_text = Column(Text, nullable=True)
    summary = Column(JSON, nullable=True)
    trust_score = Column(Float, nullable=True)
    checklist = Column(JSON, nullable=True)
    sandbox_enabled = Column(Boolean, nullable=True, default=False)
    sandbox_agent = Column(String(30), nullable=True)
    sandbox_status = Column(String(20), nullable=True)
    sandbox_result = Column(JSON, nullable=True)
    sandbox_started_at = Column(DateTime, nullable=True)
    sandbox_completed_at = Column(DateTime, nullable=True)
    sandbox_container_id = Column(String(80), nullable=True)
    celery_task_id = Column(String(255), nullable=True, index=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    task = relationship(
        "AgentScanTask",
        back_populates="runs",
        foreign_keys=[task_id],
    )
    baseline_run = relationship(
        "AgentScanTaskRun",
        remote_side=[id],
        foreign_keys=[baseline_run_id],
    )
    findings = relationship(
        "AgentScanFinding",
        back_populates="scan_run",
        cascade="all, delete-orphan",
        foreign_keys="AgentScanFinding.scan_run_id",
    )


class AgentScanFinding(Base):
    __tablename__ = "agent_scan_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_task_id = Column(Integer, ForeignKey("agent_scan_tasks.id", ondelete="CASCADE"), nullable=False)
    scan_run_id = Column(
        Integer,
        ForeignKey("agent_scan_task_runs.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    source = Column(String(20), nullable=False)  # rule | ai | mcp_detector | plugin_detector | skill_detector
    category = Column(String(50), nullable=False)
    rule_id = Column(String(50), nullable=True)
    title = Column(String(500), nullable=False)
    severity = Column(String(20), nullable=False)  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    original_severity = Column(String(20), nullable=True)
    effective_severity = Column(String(20), nullable=True, index=True)
    severity_adjustment = Column(JSON, nullable=True)
    risk_tag = Column(String(50), nullable=True)
    file_path = Column(String(500), nullable=True)
    line_number = Column(Integer, nullable=True)
    matched_text = Column(Text, nullable=True)
    context = Column(Text, nullable=True)
    description = Column(Text, nullable=True)
    recommendation = Column(Text, nullable=True)
    cwe_id = Column(String(20), nullable=True)
    target_types = Column(JSON, nullable=True)
    raw_json = Column(JSON, nullable=True)
    ai_verdict = Column(String(10), nullable=True)  # TP | FP (from AI denoise)
    ai_confidence = Column(Integer, nullable=True)  # 0-100 confidence score
    ai_reason = Column(String(500), nullable=True)
    suppression_type = Column(String(40), nullable=True)
    suppressed_by_fp_memory_id = Column(
        Integer,
        ForeignKey(
            "agent_scan_fp_memories.id",
            name="fk_agent_scan_findings_suppressed_by_fp_memory",
            ondelete="SET NULL",
            use_alter=True,
        ),
        nullable=True,
        index=True,
    )
    suppression_metadata = Column(JSON, nullable=True)
    # Sandbox verification (PR-R)
    sandbox_verified = Column(Boolean, nullable=True)      # True=confirmed / False=not triggered / None=not verified
    sandbox_evidence = Column(JSON, nullable=True)          # {"syscalls": [...], "hook_events": [...]}
    lifecycle_status = Column(String(20), default="new", index=True)
    baseline_finding_id = Column(
        Integer,
        ForeignKey("agent_scan_findings.id"),
        nullable=True,
        index=True,
    )
    fingerprint = Column(String(64), nullable=True, index=True)
    status = Column(String(20), default="open")
    created_at = Column(DateTime, default=datetime.utcnow)

    scan_task = relationship("AgentScanTask", back_populates="findings")
    scan_run = relationship(
        "AgentScanTaskRun",
        back_populates="findings",
        foreign_keys=[scan_run_id],
    )
    baseline_finding = relationship(
        "AgentScanFinding",
        remote_side=[id],
        foreign_keys=[baseline_finding_id],
    )
    suppressed_by_fp_memory = relationship(
        "AgentScanFalsePositiveMemory",
        foreign_keys=[suppressed_by_fp_memory_id],
    )


class AgentScanFalsePositiveMemory(Base):
    __tablename__ = "agent_scan_fp_memories"
    __table_args__ = (
        UniqueConstraint(
            "target_id",
            "skill_key",
            "signature_version",
            "signature_hash",
            name="uq_agent_scan_fp_memory_signature",
        ),
        Index(
            "ix_agent_scan_fp_memory_target_skill_status",
            "target_id",
            "skill_key",
            "status",
        ),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    target_id = Column(
        Integer,
        ForeignKey("agent_scan_targets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_type = Column(String(20), nullable=False)
    skill_id = Column(
        Integer,
        ForeignKey("skill_mappings.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    skill_key = Column(String(200), nullable=False, index=True)
    source = Column(String(20), nullable=False)
    rule_id = Column(String(100), nullable=True)
    category = Column(String(100), nullable=False)
    normalized_file_path = Column(String(1000), nullable=False)
    finding_fingerprint = Column(String(64), nullable=True)
    matched_text_hash = Column(String(64), nullable=True)
    signature_hash = Column(String(64), nullable=False)
    signature_version = Column(
        Integer,
        nullable=False,
        default=1,
        server_default="1",
    )
    title = Column(String(500), nullable=False)
    reason = Column(Text, nullable=False)
    applies_when = Column(JSON, nullable=True)
    still_report_when = Column(JSON, nullable=True)
    source_task_id = Column(
        Integer,
        ForeignKey("agent_scan_tasks.id", ondelete="SET NULL"),
        nullable=True,
    )
    source_run_id = Column(
        Integer,
        ForeignKey("agent_scan_task_runs.id", ondelete="SET NULL"),
        nullable=True,
    )
    source_finding_id = Column(
        Integer,
        ForeignKey("agent_scan_findings.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    status = Column(
        String(20),
        nullable=False,
        default="active",
        server_default="active",
        index=True,
    )
    deactivated_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    deactivated_reason = Column(Text, nullable=True)
    created_at = Column(
        DateTime,
        default=datetime.utcnow,
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        server_default=func.now(),
        onupdate=datetime.utcnow,
        nullable=False,
    )
    deactivated_at = Column(DateTime, nullable=True)
    last_matched_at = Column(DateTime, nullable=True)
    match_count = Column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )

    target = relationship("AgentScanTarget", back_populates="memories")
    skill = relationship("SkillMapping")
    source_task = relationship("AgentScanTask", foreign_keys=[source_task_id])
    source_run = relationship("AgentScanTaskRun", foreign_keys=[source_run_id])
    source_finding = relationship(
        "AgentScanFinding",
        foreign_keys=[source_finding_id],
    )


class AgentScanReportShare(Base):
    __tablename__ = "agent_scan_report_shares"

    id = Column(Integer, primary_key=True, autoincrement=True)
    task_id = Column(
        Integer,
        ForeignKey("agent_scan_tasks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    token_ciphertext = Column(Text, nullable=False)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True, index=True)
    last_accessed_at = Column(DateTime, nullable=True)
    access_count = Column(Integer, default=0, nullable=False)

    task = relationship("AgentScanTask", back_populates="report_shares")
