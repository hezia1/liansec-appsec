"""Chat API — interactive AI analysis of scan reports via Claude Code."""

import asyncio
from contextlib import suppress
import json
import logging
import os
import subprocess
import shutil
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import func, or_

from backend.core.auth import get_current_user, get_user_project_ids
from backend.core.config import get_claude_model_args, get_setting
from backend.core.database import get_db
from backend.core.mcp_config import generate_mcp_config
from backend.db.models import (
    ChatMessage, ChatSession, ChatTurn,
    Project, ScanTask, ScanFinding, User,
    ProjectVulnerability, SBOMComponent, SCAVulnerability,
    VulnTest, VulnTestFinding,
)
from backend.services.chat_context import (
    build_reconstructed_prompt,
    classify_resume_failure,
)
from backend.services.chat_sessions import (
    ChatSessionError,
    archive_session,
    clear_sessions,
    create_session,
    get_messages,
    get_session,
    list_sessions,
    rename_session,
    validate_scope_access,
)
from backend.services.historical_pentest_access import _check_vuln_test_access

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/scans", tags=["chat"])


class ChatRequest(BaseModel):
    message: str
    session_id: Optional[str] = Field(
        default=None,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$",
        description="Validated Claude session identifier (prevents CLI flag injection)",
    )


class ChatResponse(BaseModel):
    reply: str
    session_id: Optional[str] = None
    action_results: Optional[list[dict]] = None  # DEPRECATED
    tool_calls: Optional[list[dict]] = None       # NEW


class ChatSessionCreate(BaseModel):
    scope_type: str
    scope_id: Optional[str] = None
    title: Optional[str] = "New Chat"


class ChatSessionUpdate(BaseModel):
    title: str


class ChatSessionMessageRequest(BaseModel):
    message: str


class ChatSessionMessageResponse(BaseModel):
    reply: str
    session_id: int
    provider_session_id: Optional[str] = None
    tool_calls: Optional[list[dict]] = None
    action_results: Optional[list[dict]] = None


class ChatTurnRequest(BaseModel):
    message: str
    stream: bool = False


class ChatTurnEventDTO(BaseModel):
    id: int
    turn_id: int
    seq: int
    event_type: str
    payload_json: dict | None = None
    created_at: datetime


class ChatTurnEventListResponse(BaseModel):
    items: list[ChatTurnEventDTO]


class ChatSessionDTO(BaseModel):
    id: int
    scope_type: str
    scope_id: Optional[str]
    title: str
    provider_session_id: Optional[str] = None
    summary: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class ChatSessionListResponse(BaseModel):
    items: list[ChatSessionDTO]


class ChatMessageDTO(BaseModel):
    id: int
    role: str
    content: str
    tool_calls: Optional[list[dict]] = None
    action_results: Optional[list[dict]] = None
    created_at: datetime


class ChatMessageListResponse(BaseModel):
    items: list[ChatMessageDTO]


def _build_scan_context(db: Session, scan_id: int) -> str:
    """Build a context string from scan data for the AI."""
    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        return ""

    project = db.query(Project).filter_by(id=task.project_id).first()
    findings = db.query(ScanFinding).filter_by(scan_task_id=scan_id).all()

    # Summary
    summary = json.loads(task.summary) if task.summary else {}
    lines = [
        f"# Scan Report #{scan_id}",
        f"- Project: {project.name if project else 'unknown'}",
        f"- Status: {task.status}",
        f"- Type: {task.scan_type} / {task.scan_mode}",
        f"- Skill: {task.skill_used or 'none'}",
        f"- Branch: {task.branch or '-'}",
        f"- Base Branch: {task.base_branch or '-'}",
        f"- Duration: {task.duration_ms / 1000:.1f}s" if task.duration_ms else "- Duration: -",
        f"- Total Findings: {summary.get('total', len(findings))}",
        f"- Critical: {summary.get('critical', 0)}, "
        f"High: {summary.get('high', 0)}, "
        f"Medium: {summary.get('medium', 0)}, "
        f"Low: {summary.get('low', 0)}",
        "",
    ]

    # Workspace for source code access
    workspace = _get_workspace(project)
    if workspace:
        lines.append(f"- Source Code: {workspace}")
        lines.append("")

    # Findings detail
    lines.append("## Findings\n")
    for i, f in enumerate(findings, 1):
        lines.append(f"### Finding {i}: [{f.severity}] {f.title}")
        lines.append(f"- File: {f.file_path}:{f.line_number or ''}")
        lines.append(f"- Source: {f.source}")
        if f.cwe_id:
            lines.append(f"- CWE: {f.cwe_id}")
        if f.status and f.status != "open":
            lines.append(f"- Status: {f.status}")
        if f.priority:
            lines.append(f"- Priority: {f.priority}")
        lines.append(f"- Description: {f.description}")

        # Extended analysis from raw_json
        if f.raw_json:
            try:
                ext = json.loads(f.raw_json)
                if ext.get("data_flow"):
                    lines.append(f"- Data Flow: {ext['data_flow']}")
                if ext.get("attack_scenario"):
                    lines.append(f"- Attack Scenario: {ext['attack_scenario']}")
                if ext.get("reachability"):
                    lines.append(f"- Reachability: {ext['reachability']}")
                if ext.get("defense_analysis"):
                    lines.append(f"- Defense Analysis: {ext['defense_analysis']}")
            except json.JSONDecodeError:
                pass

        if f.vulnerable_code:
            lines.append(f"- Vulnerable Code:\n```\n{f.vulnerable_code}\n```")
        if f.recommendation:
            lines.append(f"- Recommendation: {f.recommendation}")
        lines.append("")

    return "\n".join(lines)


def _get_workspace(project) -> str:
    """Find the workspace directory for a project (local_path or persistent workspace)."""
    import os
    if project and project.local_path:
        p = os.path.expanduser(project.local_path)
        if os.path.isdir(p):
            return p
    if project:
        from backend.services.git_manager import get_persistent_workspace
        ws = get_persistent_workspace(project.name)
        if os.path.isdir(os.path.join(ws, ".git")):
            return ws
    return ""


def _find_claude_binary() -> str:
    """Find the claude CLI binary."""
    claude_path = shutil.which("claude")
    if claude_path:
        return claude_path
    # Common locations
    for path in ["/usr/local/bin/claude", "/opt/homebrew/bin/claude",
                 "/usr/bin/claude", "~/.local/bin/claude"]:
        expanded = os.path.expanduser(path)
        if os.path.isfile(expanded):
            return expanded
    raise FileNotFoundError("claude CLI not found in PATH")


@router.post("/{scan_id}/chat", response_model=ChatResponse)
async def chat_with_scan(
    scan_id: int,
    req: ChatRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Chat with AI about scan findings using Claude Code."""
    from backend.core.auth import get_user_project_ids

    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan not found")

    accessible = get_user_project_ids(db, user)
    if task.project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")

    # Build context
    context = _build_scan_context(db, scan_id)
    if not context:
        raise HTTPException(status_code=404, detail="No scan data found")

    # Build prompt
    system_prompt = (
        "You are a security analysis assistant. The user is reviewing a security scan report. "
        "Help them understand the findings, assess risk, suggest fixes, and answer questions. "
        "Be concise and actionable. Respond in the same language as the user's message. "
        "If the user asks about specific code, you can read source files from the project workspace."
    )

    # First message includes full context; follow-up uses --resume
    is_first = not req.session_id

    if is_first:
        prompt = f"{system_prompt}\n\n{context}\n\n---\nUser question: {req.message}"
    else:
        prompt = req.message

    try:
        claude_bin = _find_claude_binary()
    except FileNotFoundError:
        raise HTTPException(status_code=503, detail="Claude CLI not available on this server")

    # Build command — use json output to get session_id reliably
    cmd = [claude_bin, "--print", "--output-format", "json"]
    if req.session_id:
        cmd.extend(["--resume", req.session_id])
    cmd.extend(["-p", prompt])

    # Get workspace dir for --add-dir (local_path or persistent workspace)
    project = db.query(Project).filter_by(id=task.project_id).first()
    workspace = _get_workspace(project)
    if workspace:
        cmd.extend(["--add-dir", workspace])
    cmd.extend(get_claude_model_args())

    try:
        result = await asyncio.to_thread(
            subprocess.run,
            cmd,
            capture_output=True,
            text=True,
            timeout=int(get_setting("chat_claude_timeout", "120")),
            env=_get_claude_env(),
        )

        if result.returncode != 0:
            error_msg = result.stderr.strip() or "Claude CLI returned an error"
            logger.error(f"Claude CLI error: {error_msg}")
            raise HTTPException(status_code=502, detail=f"AI service error: {error_msg[:200]}")

        # Parse JSON output for reply and session_id
        reply = ""
        session_id = req.session_id
        try:
            output = json.loads(result.stdout)
            reply = output.get("result", "")
            session_id = output.get("session_id") or session_id
        except json.JSONDecodeError:
            # Fallback to raw text
            reply = result.stdout.strip()

        if not reply:
            reply = "No response from AI. Please try again."

        return ChatResponse(reply=reply, session_id=session_id)

    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="AI response timed out (120s)")
    except FileNotFoundError:
        raise HTTPException(status_code=503, detail="Claude CLI not available")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Chat error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{scan_id}/chat/stream")
async def chat_with_scan_stream(
    scan_id: int,
    req: ChatRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Stream chat response for real-time display."""
    from backend.core.auth import get_user_project_ids

    task = db.query(ScanTask).filter_by(id=scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan not found")

    accessible = get_user_project_ids(db, user)
    if task.project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access to this project")

    context = _build_scan_context(db, scan_id)
    if not context:
        raise HTTPException(status_code=404, detail="No scan data found")

    system_prompt = (
        "You are a security analysis assistant. The user is reviewing a security scan report. "
        "Help them understand the findings, assess risk, suggest fixes, and answer questions. "
        "Be concise and actionable. Respond in the same language as the user's message."
    )

    is_first = not req.session_id
    if is_first:
        prompt = f"{system_prompt}\n\n{context}\n\n---\nUser question: {req.message}"
    else:
        prompt = req.message

    try:
        claude_bin = _find_claude_binary()
    except FileNotFoundError:
        raise HTTPException(status_code=503, detail="Claude CLI not available")

    cmd = [claude_bin, "--print", "--output-format", "stream-json", "--verbose"]
    if req.session_id:
        cmd.extend(["--resume", req.session_id])
    cmd.extend(["-p", prompt])

    project = db.query(Project).filter_by(id=task.project_id).first()
    if project and project.local_path:
        import os
        workspace = os.path.expanduser(project.local_path)
        if os.path.isdir(workspace):
            cmd.extend(["--add-dir", workspace])
    cmd.extend(get_claude_model_args())

    async def generate():
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_get_claude_env(),
            limit=_setting_int(
                "chat_stream_line_byte_limit",
                1024 * 1024,
                minimum=65536,
                maximum=8 * 1024 * 1024,
            ),
        )

        try:
            async for line in proc.stdout:
                decoded = line.decode("utf-8", errors="replace").strip()
                if not decoded:
                    continue
                try:
                    event = json.loads(decoded)
                    # stream-json format: {"type": "assistant", "content": "..."}
                    if event.get("type") == "assistant":
                        content = event.get("content", "")
                        if content:
                            yield f"data: {json.dumps({'text': content})}\n\n"
                    elif event.get("type") == "result":
                        session_id = event.get("session_id", "")
                        yield f"data: {json.dumps({'done': True, 'session_id': session_id})}\n\n"
                except json.JSONDecodeError:
                    # Plain text fallback
                    yield f"data: {json.dumps({'text': decoded})}\n\n"

            await proc.wait()
            yield "data: [DONE]\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'error': str(e)})}\n\n"
        finally:
            if proc.returncode is None:
                proc.kill()

    return StreamingResponse(generate(), media_type="text/event-stream")


def _get_claude_env() -> dict:
    """Build environment for claude subprocess using Claude Max OAuth token."""
    from backend.core.config import get_claude_env
    return get_claude_env()


def _extract_session_id(stderr: str) -> Optional[str]:
    """Try to extract session ID from claude CLI stderr output."""
    if not stderr:
        return None
    # Claude Code outputs session info in stderr
    for line in stderr.split("\n"):
        if "session" in line.lower() and ("id" in line.lower() or ":" in line):
            # Try to find a UUID-like pattern
            import re as _re
            match = _re.search(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', line)
            if match:
                return match.group(0)
    return None


# ====================== Vulnerability Chat ======================

vuln_router = APIRouter(prefix="/api/vulnerabilities", tags=["chat"])


def _build_vuln_context(db: Session, project_id: int, branch: str) -> str:
    """Build context from project vulnerability data."""
    project = db.query(Project).filter_by(id=project_id).first()
    vulns = (
        db.query(ProjectVulnerability)
        .filter_by(project_id=project_id, branch=branch, status="open")
        .order_by(ProjectVulnerability.severity)
        .limit(50)
        .all()
    )

    lines = [
        "# Project Vulnerability Report",
        f"- Project: {project.name if project else 'unknown'}",
        f"- Branch: {branch}",
        f"- Open Vulnerabilities: {len(vulns)}",
        "",
        "## Open Vulnerabilities\n",
    ]

    for i, v in enumerate(vulns, 1):
        lines.append(f"### {i}. [{v.severity}] {v.title}")
        lines.append(f"- File: {v.file_path}")
        lines.append(f"- CWE: {v.cwe_id or '-'}")
        lines.append(f"- Source: {v.source}")
        lines.append(f"- Status: {v.status}")
        lines.append(f"- First seen: {v.first_seen_at}")
        lines.append(f"- Last seen: {v.last_seen_at}")
        lines.append("")

    return "\n".join(lines)


@vuln_router.post("/chat", response_model=ChatResponse)
async def chat_with_vulns(
    req: ChatRequest,
    project_id: int,
    branch: str = "main",
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Chat with AI about project vulnerabilities."""
    from backend.core.auth import get_user_project_ids

    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    context = _build_vuln_context(db, project_id, branch)
    system_prompt = (
        "You are a security analysis assistant. The user is reviewing a project's vulnerability lifecycle data. "
        "Help them understand risk, prioritize fixes, and answer questions about their vulnerabilities. "
        "Be concise and actionable. Respond in the same language as the user's message."
    )

    is_first = not req.session_id
    prompt = f"{system_prompt}\n\n{context}\n\n---\nUser question: {req.message}" if is_first else req.message

    try:
        claude_bin = _find_claude_binary()
    except FileNotFoundError:
        raise HTTPException(status_code=503, detail="Claude CLI not available")

    cmd = [claude_bin, "--print", "--output-format", "json"]
    if req.session_id:
        cmd.extend(["--resume", req.session_id])
    cmd.extend(["-p", prompt])

    project = db.query(Project).filter_by(id=project_id).first()
    workspace = _get_workspace(project)
    if workspace:
        cmd.extend(["--add-dir", workspace])
    cmd.extend(get_claude_model_args())

    try:
        result = await asyncio.to_thread(
            subprocess.run, cmd,
            capture_output=True, text=True,
            timeout=int(get_setting("chat_claude_timeout", "120")),
            env=_get_claude_env(),
        )
        reply, session_id = "", req.session_id
        try:
            output = json.loads(result.stdout)
            reply = output.get("result", "")
            session_id = output.get("session_id") or session_id
        except json.JSONDecodeError:
            reply = result.stdout.strip()
        return ChatResponse(reply=reply or "No response from AI.", session_id=session_id)
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="AI response timed out")
    except Exception as e:
        logger.error(f"Vuln chat error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ====================== SCA Chat ======================

sca_router = APIRouter(prefix="/api/projects", tags=["chat"])


def _build_sca_context(db: Session, project_id: int, branch: str) -> str:
    """Build context from SCA vulnerability data."""
    from backend.services.sbom_service import get_latest_sbom

    project = db.query(Project).filter_by(id=project_id).first()
    sbom = get_latest_sbom(db, project_id, branch=branch)
    if not sbom:
        return f"No SBOM found for project {project.name if project else project_id} on branch {branch}."

    vulns = (
        db.query(SCAVulnerability)
        .join(SBOMComponent)
        .filter(SCAVulnerability.sbom_id == sbom.id)
        .order_by(SCAVulnerability.severity)
        .limit(50)
        .all()
    )

    lines = [
        "# SCA Vulnerability Report",
        f"- Project: {project.name if project else 'unknown'}",
        f"- Branch: {branch}",
        f"- Total Components: {sbom.total_components}",
        f"- Total Vulnerabilities: {sbom.total_vulnerabilities}",
        "",
        "## Vulnerabilities\n",
    ]

    for i, v in enumerate(vulns, 1):
        comp = v.component
        fix_vers = json.loads(v.fix_versions) if v.fix_versions else []
        lines.append(f"### {i}. [{v.severity}] {v.cve_id} in {comp.name}@{comp.version}")
        lines.append(f"- Description: {(v.description or '')[:300]}")
        lines.append(f"- Fix state: {v.fix_state}")
        if fix_vers:
            lines.append(f"- Fix versions: {', '.join(fix_vers)}")
        if v.ai_priority:
            lines.append(f"- AI Priority: {v.ai_priority}")
        if v.ai_reason:
            lines.append(f"- AI Assessment: {v.ai_reason}")
        lines.append("")

    return "\n".join(lines)


@sca_router.post("/{project_id}/sca/chat", response_model=ChatResponse)
async def chat_with_sca(
    project_id: int,
    req: ChatRequest,
    branch: str = "main",
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Chat with AI about SCA vulnerabilities."""
    from backend.core.auth import get_user_project_ids

    accessible = get_user_project_ids(db, user)
    if project_id not in accessible:
        raise HTTPException(status_code=403, detail="No access")

    context = _build_sca_context(db, project_id, branch)
    system_prompt = (
        "You are a supply chain security expert. The user is reviewing SCA (Software Composition Analysis) "
        "vulnerability data from Grype scans. Help them understand which vulnerabilities are most critical, "
        "suggest upgrade paths, assess exploitability, and prioritize remediation. "
        "Be concise and actionable. Respond in the same language as the user's message."
    )

    is_first = not req.session_id
    prompt = f"{system_prompt}\n\n{context}\n\n---\nUser question: {req.message}" if is_first else req.message

    try:
        claude_bin = _find_claude_binary()
    except FileNotFoundError:
        raise HTTPException(status_code=503, detail="Claude CLI not available")

    cmd = [claude_bin, "--print", "--output-format", "json"]
    if req.session_id:
        cmd.extend(["--resume", req.session_id])
    cmd.extend(["-p", prompt])
    cmd.extend(get_claude_model_args())

    try:
        result = await asyncio.to_thread(
            subprocess.run, cmd,
            capture_output=True, text=True,
            timeout=int(get_setting("chat_claude_timeout", "120")),
            env=_get_claude_env(),
        )
        reply, session_id = "", req.session_id
        try:
            output = json.loads(result.stdout)
            reply = output.get("result", "")
            session_id = output.get("session_id") or session_id
        except json.JSONDecodeError:
            reply = result.stdout.strip()
        return ChatResponse(reply=reply or "No response from AI.", session_id=session_id)
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="AI response timed out")
    except Exception as e:
        logger.error(f"SCA chat error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ====================== General AI Chat ======================

general_router = APIRouter(prefix="/api/chat", tags=["chat"])

_GENERAL_SYSTEM_PROMPT = """\
You are an AI assistant for a security scanning platform with MCP tools.

Available capabilities via tools:
- List and query projects, scans, and vulnerabilities
- Trigger new scans and retest vulnerabilities
- Search SBOM components across projects (0-day/supply chain investigation)
- Query system logs, errors, and traces
- Export diagnostic data

Rules:
- Respond in the same language as the user
- Use tools when the user requests data or actions
- Explain what you're doing before taking actions
- Confirm with the user if parameters are ambiguous
- Format answers as valid GitHub-Flavored Markdown
- When using Markdown tables, put the header, separator, and every row on separate lines
- Markdown table separators must have exactly the same number of columns as the header
- If a table would be too wide or long, prefer concise bullet lists grouped by project/task
"""


def _build_mcp_command(
    claude_bin: str, mcp_config_path: str, prompt: str,
    session_id: str | None = None,
    stream: bool = False,
) -> list[str]:
    """Build the Claude CLI command for MCP integration."""
    cmd = [
        claude_bin, "--print",
        "--output-format", "stream-json" if stream else "json",
        "--mcp-config", mcp_config_path,
        "--strict-mcp-config",
        "--dangerously-skip-permissions",
        "--disallowedTools", "Write", "Edit", "Bash",
    ]
    if stream:
        cmd.append("--verbose")
    if session_id:
        cmd.extend(["--resume", session_id])
    cmd.extend(["-p", prompt])
    cmd.extend(get_claude_model_args())
    return cmd


def _redact_message(text: str) -> str:
    """Redact potential secrets from tool results."""
    import re as _re
    text = _re.sub(
        r'(api[_-]?key|token|password|secret)(?:[\s:=]+|(?:\s+is\s+))["\']?([\w\-\.]{6,})',
        r'\1=***', text, flags=_re.IGNORECASE,
    )
    return text


def _build_platform_context(db: Session, user: User) -> str:
    """Build platform summary context for the AI (~1.5K tokens)."""
    from backend.core.auth import get_user_project_ids

    accessible_ids = get_user_project_ids(db, user)
    lines = ["# 平台概览\n"]

    # Projects summary
    projects = db.query(Project).filter(Project.id.in_(accessible_ids)).all() if accessible_ids else []
    lines.append(f"## 项目列表 ({len(projects)} 个)\n")
    for p in projects[:20]:
        open_count = (
            db.query(func.count(ProjectVulnerability.id))
            .filter_by(project_id=p.id, status="open")
            .scalar()
        )
        lines.append(f"- **{p.name}** (语言: {p.language or '-'}) — {open_count} 个 open findings")
    lines.append("")

    # Recent scans
    recent_scans = (
        db.query(ScanTask)
        .filter(ScanTask.project_id.in_(accessible_ids))
        .order_by(ScanTask.created_at.desc())
        .limit(5)
        .all()
    ) if accessible_ids else []
    lines.append("## 最近扫描\n")
    for s in recent_scans:
        proj = db.query(Project).filter_by(id=s.project_id).first()
        summary = json.loads(s.summary) if s.summary else {}
        total = summary.get("total", 0)
        lines.append(
            f"- Scan #{s.id}: {proj.name if proj else '?'} | {s.scan_type}/{s.scan_mode} | "
            f"状态: {s.status} | findings: {total}"
        )
    lines.append("")

    # Open findings summary by severity
    if accessible_ids:
        severity_counts = (
            db.query(ProjectVulnerability.severity, func.count(ProjectVulnerability.id))
            .filter(
                ProjectVulnerability.project_id.in_(accessible_ids),
                ProjectVulnerability.status == "open",
            )
            .group_by(ProjectVulnerability.severity)
            .all()
        )
        lines.append("## Open Findings 汇总\n")
        for sev, cnt in severity_counts:
            lines.append(f"- {sev}: {cnt}")
        lines.append("")

    return "\n".join(lines)


def _chat_error(exc: ChatSessionError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=exc.detail)


def _session_dto(row) -> ChatSessionDTO:
    return ChatSessionDTO(
        id=row.id,
        scope_type=row.scope_type,
        scope_id=row.scope_id,
        title=row.title,
        provider_session_id=row.provider_session_id,
        summary=row.summary,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


_SCAN_SYSTEM_PROMPT = (
    "You are a security analysis assistant. The user is reviewing a "
    "security scan report. Help them understand the findings, assess risk, "
    "suggest fixes, and answer questions. Be concise and actionable. "
    "Respond in the same language as the user's message. If the user asks "
    "about specific code, you can read source files from the project "
    "workspace."
)

_SCA_SYSTEM_PROMPT = (
    "You are a supply chain security expert. The user is reviewing SCA "
    "(Software Composition Analysis) vulnerability data from Grype scans. "
    "Help them understand which vulnerabilities are most critical, suggest "
    "upgrade paths, assess exploitability, and prioritize remediation. "
    "Be concise and actionable. Respond in the same language as the user's message."
)

_VULN_SYSTEM_PROMPT = (
    "You are a security analysis assistant. The user is reviewing a "
    "project's vulnerability lifecycle data. Help them understand risk, "
    "prioritize fixes, and answer questions about their vulnerabilities. "
    "Be concise and actionable. Respond in the same language as the user's message."
)

_VULN_TEST_SYSTEM_PROMPT = (
    "You are a penetration testing and vulnerability analysis expert. "
    "The user is reviewing results from a vulnerability test. Help them "
    "understand the findings, assess exploitability, suggest remediation, "
    "and answer questions. Be concise and actionable. Respond in the same "
    "language as the user's message."
)


def _parse_project_branch_scope(scope_id: str | None) -> tuple[int, str]:
    if not scope_id or ":" not in scope_id:
        raise ChatSessionError(400, "Scope ID must be '<project_id>:<branch>'")
    project_id_raw, branch = scope_id.split(":", 1)
    try:
        return int(project_id_raw), branch or "main"
    except ValueError:
        raise ChatSessionError(400, "Scope project ID must be an integer")


def _scope_prompt_parts(
    db: Session,
    user: User,
    session,
) -> tuple[str, str, str]:
    scope_type = session.scope_type
    scope_id = session.scope_id

    if scope_type == "general":
        return _GENERAL_SYSTEM_PROMPT, _build_platform_context(db, user), ""

    if scope_type == "scan":
        try:
            scan_id = int(scope_id or "")
        except ValueError:
            raise ChatSessionError(400, "Scan scope ID must be an integer")
        context = _build_scan_context(db, scan_id)
        if not context:
            raise ChatSessionError(404, "No scan data found")
        task = db.query(ScanTask).filter_by(id=scan_id).first()
        project = (
            db.query(Project).filter_by(id=task.project_id).first()
            if task else None
        )
        return _SCAN_SYSTEM_PROMPT, context, _get_workspace(project)

    if scope_type == "sca":
        project_id, branch = _parse_project_branch_scope(scope_id)
        project = db.query(Project).filter_by(id=project_id).first()
        return (
            _SCA_SYSTEM_PROMPT,
            _build_sca_context(db, project_id, branch),
            _get_workspace(project),
        )

    if scope_type == "vulnerability":
        project_id, branch = _parse_project_branch_scope(scope_id)
        project = db.query(Project).filter_by(id=project_id).first()
        return (
            _VULN_SYSTEM_PROMPT,
            _build_vuln_context(db, project_id, branch),
            _get_workspace(project),
        )

    if scope_type == "vuln_test":
        try:
            test_id = int(scope_id or "")
        except ValueError:
            raise ChatSessionError(400, "Vuln test scope ID must be an integer")
        test = db.query(VulnTest).filter_by(id=test_id).first()
        if test and test.test_type == "dex" and test.test_mode == "dynamic":
            raise ChatSessionError(404, "No test data found")
        context = _build_vuln_test_context(db, test_id)
        if not context:
            raise ChatSessionError(404, "No test data found")
        project = (
            db.query(Project).filter_by(id=test.project_id).first()
            if test and test.project_id else None
        )
        return _VULN_TEST_SYSTEM_PROMPT, context, _get_workspace(project)

    raise ChatSessionError(400, f"Unsupported chat scope: {scope_type}")


def _build_contextual_command(
    claude_bin: str,
    prompt: str,
    session_id: str | None = None,
    workspace: str | None = None,
    stream: bool = False,
) -> list[str]:
    cmd = [
        claude_bin,
        "--print",
        "--output-format",
        "stream-json" if stream else "json",
    ]
    if stream:
        cmd.append("--verbose")
    if session_id:
        cmd.extend(["--resume", session_id])
    cmd.extend(["-p", prompt])
    if workspace:
        cmd.extend(["--add-dir", workspace])
    cmd.extend(get_claude_model_args())
    return cmd


def _build_command_for_scope(
    session,
    claude_bin: str,
    prompt: str,
    user: User,
    provider_session_id: str | None,
    workspace: str | None,
    stream: bool = False,
) -> tuple[list[str], str | None]:
    if session.scope_type == "general":
        mcp_config_path = generate_mcp_config(user.id, user.role)
        return (
            _build_mcp_command(
                claude_bin,
                mcp_config_path,
                prompt,
                session_id=provider_session_id,
                stream=stream,
            ),
            mcp_config_path,
        )

    return (
        _build_contextual_command(
            claude_bin,
            prompt,
            session_id=provider_session_id,
            workspace=workspace,
            stream=stream,
        ),
        None,
    )


async def _run_chat_cli(cmd: list[str]):
    return await asyncio.to_thread(
        subprocess.run,
        cmd,
        capture_output=True,
        text=True,
        timeout=int(get_setting("chat_claude_timeout", "120")),
        env=_get_claude_env(),
    )


def _cleanup_mcp_config(mcp_config_path: str | None) -> None:
    if not mcp_config_path:
        return
    try:
        os.unlink(mcp_config_path)
    except OSError:
        pass


def _parse_chat_cli_output(stdout: str, provider_session_id: str | None):
    reply = ""
    tool_calls: list[dict] = []
    try:
        output = json.loads(stdout)
        if isinstance(output.get("content"), str):
            reply = output["content"]
        elif isinstance(output.get("message", {}).get("content"), list):
            for block in output["message"]["content"]:
                if block.get("type") == "text":
                    reply += block.get("text", "")
                elif block.get("type") == "tool_use":
                    tool_calls.append({
                        "name": block["name"],
                        "input": block.get("input", {}),
                    })
        else:
            reply = output.get("result", "")
        provider_session_id = output.get("session_id") or provider_session_id
    except json.JSONDecodeError:
        reply = stdout.strip()
    return reply or "No response from AI. Please try again.", provider_session_id, tool_calls


def _sse(event_type: str, payload: dict) -> str:
    return (
        f"event: {event_type}\n"
        f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
    )


def _setting_int(key: str, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
    try:
        value = int(get_setting(key, str(default)))
    except (TypeError, ValueError):
        value = default
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


def _truncate_chat_stream_text(text: object, *, setting_key: str, default_limit: int) -> str:
    value = _redact_message(str(text or ""))
    limit = _setting_int(setting_key, default_limit, minimum=1000, maximum=50000)
    if len(value) <= limit:
        return value
    omitted = len(value) - limit
    return (
        value[:limit]
        + f"\n\n...[truncated {omitted} chars for live display; full tool output remains available to the model]"
    )


def _redact_live_chat_payload(value):
    """Redact live SSE payloads without applying audit-event storage caps."""
    from backend.services.chat_turns import _redact_turn_text

    if isinstance(value, dict):
        return {str(key): _redact_live_chat_payload(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_live_chat_payload(item) for item in value]
    if isinstance(value, str):
        return _redact_turn_text(value)
    return value


def _build_persisted_chat_prompt(
    db: Session,
    user: User,
    session: ChatSession,
    message: str,
) -> tuple[str, str | None]:
    system_prompt, context, workspace = _scope_prompt_parts(db, user, session)
    is_first = not session.provider_session_id
    prompt = (
        f"{system_prompt}\n\n{context}\n\n---\nUser question: {message}"
        if is_first else message
    )
    return prompt, workspace


async def _run_persisted_chat_assistant_reply(
    db: Session,
    user: User,
    session: ChatSession,
    message: str,
) -> dict:
    from backend.services.chat_sessions import (
        ChatMessageDTO as PersistedChatMessageDTO,
        append_message,
    )

    cleaned_message = message.strip()
    prompt, workspace = _build_persisted_chat_prompt(db, user, session, cleaned_message)

    try:
        claude_bin = _find_claude_binary()
    except FileNotFoundError:
        append_message(
            db,
            session=session,
            role="assistant",
            content="Request failed: Claude CLI not available",
        )
        raise HTTPException(status_code=503, detail="Claude CLI not available")

    mcp_config_path = None
    try:
        cmd, mcp_config_path = _build_command_for_scope(
            session,
            claude_bin,
            prompt,
            user,
            session.provider_session_id,
            workspace,
        )
        result = await _run_chat_cli(cmd)
        if result.returncode != 0:
            error_msg = (
                result.stderr.strip()
                or result.stdout.strip()
                or "Claude CLI error"
            )
            is_resume_loss = (
                session.provider_session_id
                and classify_resume_failure(error_msg)
            )
            if is_resume_loss:
                logger.info(
                    "Claude session %s could not be resumed; retrying without resume",
                    session.provider_session_id,
                )
                _cleanup_mcp_config(mcp_config_path)
                mcp_config_path = None
                session.provider_session_id = None
                db.commit()
                system_prompt, context, workspace = _scope_prompt_parts(
                    db,
                    user,
                    session,
                )
                rebuilt_prompt = build_reconstructed_prompt(
                    db,
                    session=session,
                    system_prompt=system_prompt,
                    business_context=context,
                    latest_user_message=cleaned_message,
                    recent_limit=int(get_setting("chat_recent_message_limit", "20")),
                    char_budget=int(get_setting("chat_context_char_budget", "50000")),
                )
                cmd, mcp_config_path = _build_command_for_scope(
                    session,
                    claude_bin,
                    rebuilt_prompt,
                    user,
                    None,
                    workspace,
                )
                result = await _run_chat_cli(cmd)
                error_msg = (
                    result.stderr.strip()
                    or result.stdout.strip()
                    or "Claude CLI error"
                    if result.returncode != 0 else ""
                )

            if error_msg:
                append_message(
                    db,
                    session=session,
                    role="assistant",
                    content=f"Request failed: {error_msg[:200]}",
                )
                raise HTTPException(
                    status_code=502,
                    detail=f"AI service error: {error_msg[:200]}",
                )

        reply, provider_session_id, tool_calls = _parse_chat_cli_output(
            result.stdout,
            session.provider_session_id,
        )
        session.provider_session_id = provider_session_id
        assistant_row = append_message(
            db,
            session=session,
            role="assistant",
            content=reply,
            tool_calls=tool_calls or None,
        )
        assistant_message = PersistedChatMessageDTO(assistant_row)
        db.commit()
        return {
            "reply": reply,
            "session_id": session.id,
            "provider_session_id": provider_session_id,
            "tool_calls": assistant_message.tool_calls,
            "action_results": assistant_message.action_results,
        }
    except subprocess.TimeoutExpired:
        append_message(
            db,
            session=session,
            role="assistant",
            content="Request failed: AI response timed out",
        )
        raise HTTPException(status_code=504, detail="AI response timed out")
    finally:
        _cleanup_mcp_config(mcp_config_path)


async def _send_persisted_chat_message(
    db: Session,
    user: User,
    session: ChatSession,
    message: str,
) -> dict:
    from backend.services.chat_sessions import append_message, auto_title

    cleaned_message = message.strip()
    if not cleaned_message:
        raise ChatSessionError(400, "Message cannot be empty")

    append_message(db, session=session, role="user", content=cleaned_message)
    if session.title == "New Chat":
        session.title = auto_title(cleaned_message)
        db.commit()

    return await _run_persisted_chat_assistant_reply(
        db,
        user,
        session,
        cleaned_message,
    )


async def _run_persisted_chat_assistant_reply_stream(
    db: Session,
    user: User,
    session: ChatSession,
    message: str,
):
    """Stream provider events for an already-persisted user message."""
    from backend.services.chat_sessions import (
        ChatMessageDTO as PersistedChatMessageDTO,
        append_message,
    )

    cleaned_message = message.strip()
    prompt, workspace = _build_persisted_chat_prompt(db, user, session, cleaned_message)

    try:
        claude_bin = _find_claude_binary()
    except FileNotFoundError:
        append_message(
            db,
            session=session,
            role="assistant",
            content="Request failed: Claude CLI not available",
        )
        raise HTTPException(status_code=503, detail="Claude CLI not available")

    mcp_config_path = None
    proc = None
    reply_chunks: list[str] = []
    tool_calls: list[dict] = []
    tool_id_to_name: dict[str, str] = {}
    provider_session_id = session.provider_session_id
    stderr_task = None

    try:
        cmd, mcp_config_path = _build_command_for_scope(
            session,
            claude_bin,
            prompt,
            user,
            session.provider_session_id,
            workspace,
            stream=True,
        )
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_get_claude_env(),
            limit=_setting_int(
                "chat_stream_line_byte_limit",
                1024 * 1024,
                minimum=65536,
                maximum=8 * 1024 * 1024,
            ),
        )
        assert proc.stdout is not None
        if proc.stderr is not None:
            stderr_task = asyncio.create_task(proc.stderr.read())

        async with asyncio.timeout(int(get_setting("chat_claude_timeout", "120"))):
            async for raw_line in proc.stdout:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    reply_chunks.append(line)
                    yield "message.delta", {"text": line}
                    continue

                event_type = event.get("type")
                if event_type == "assistant":
                    message_obj = event.get("message", {})
                    contents = message_obj.get("content", [])
                    if isinstance(event.get("content"), str):
                        text = event["content"]
                        reply_chunks.append(text)
                        yield "message.delta", {"text": text}
                    for block in contents if isinstance(contents, list) else []:
                        if not isinstance(block, dict):
                            continue
                        if block.get("type") == "text" and block.get("text"):
                            text = block["text"]
                            reply_chunks.append(text)
                            yield "message.delta", {"text": text}
                        elif block.get("type") == "tool_use":
                            tool_call = {
                                "name": block.get("name", "tool"),
                                "input": block.get("input", {}),
                            }
                            tool_calls.append(tool_call)
                            tool_id = block.get("id")
                            if tool_id:
                                tool_id_to_name[tool_id] = tool_call["name"]
                            yield "tool.started", tool_call
                elif event_type == "user":
                    message_obj = event.get("message", {})
                    contents = message_obj.get("content", [])
                    for block in contents if isinstance(contents, list) else []:
                        if not isinstance(block, dict) or block.get("type") != "tool_result":
                            continue
                        tool_id = block.get("tool_use_id", "")
                        content = block.get("content", "")
                        if isinstance(content, list):
                            content = " ".join(
                                item.get("text", "")
                                for item in content
                                if isinstance(item, dict)
                            )
                        result = _truncate_chat_stream_text(
                            content,
                            setting_key="chat_stream_tool_result_char_limit",
                            default_limit=8000,
                        )
                        yield "tool.completed", {
                            "name": tool_id_to_name.get(tool_id, "tool"),
                            "result": result,
                        }
                elif event_type == "result":
                    provider_session_id = event.get("session_id") or provider_session_id
                    if event.get("result"):
                        reply_chunks = [event["result"]]

            stderr = ""
            if stderr_task is not None:
                stderr = (await stderr_task).decode("utf-8", errors="replace")
            returncode = await proc.wait()
        if returncode != 0:
            error_msg = stderr.strip() or "Claude CLI error"
            append_message(
                db,
                session=session,
                role="assistant",
                content=f"Request failed: {error_msg[:200]}",
            )
            raise HTTPException(
                status_code=502,
                detail=f"AI service error: {error_msg[:200]}",
            )

        reply = "".join(reply_chunks).strip() or "No response from AI. Please try again."
        session.provider_session_id = provider_session_id
        assistant_row = append_message(
            db,
            session=session,
            role="assistant",
            content=reply,
            tool_calls=tool_calls or None,
        )
        assistant_message = PersistedChatMessageDTO(assistant_row)
        db.commit()
        yield "message.completed", {
            "text": reply,
            "provider_session_id": provider_session_id,
            "tool_calls": assistant_message.tool_calls,
            "action_results": assistant_message.action_results,
        }
    except TimeoutError:
        append_message(
            db,
            session=session,
            role="assistant",
            content="Request failed: AI response timed out",
        )
        raise HTTPException(status_code=504, detail="AI response timed out")
    finally:
        if stderr_task is not None and not stderr_task.done():
            stderr_task.cancel()
            with suppress(asyncio.CancelledError):
                await stderr_task
        if proc and proc.returncode is None:
            proc.kill()
            with suppress(Exception):
                await proc.wait()
        _cleanup_mcp_config(mcp_config_path)


@general_router.get("/context-options")
def chat_context_options(
    scope_type: str = Query(..., pattern="^(scan|sca|vulnerability|vuln_test)$"),
    page: int = Query(1, ge=1), page_size: int = Query(100, ge=1, le=100),
    db: Session = Depends(get_db), user: User = Depends(get_current_user),
):
    from backend.core.module_permissions import has_module_access
    if not has_module_access(db, user, "ai_assistant"):
        raise HTTPException(403, "No access to AI Assistant module")
    accessible = get_user_project_ids(db, user)
    if scope_type in {"sca", "vulnerability"}:
        query = db.query(Project).filter(Project.id.in_(accessible), Project.is_active.is_(True))
        total = query.count()
        choices = query.order_by(Project.name, Project.id).offset((page-1)*page_size).limit(page_size).all()
        records = [{"id": project.id, "name": project.name} for project in choices]
    elif scope_type == "scan":
        query = db.query(ScanTask, Project.name).join(Project, Project.id == ScanTask.project_id).filter(Project.id.in_(accessible), Project.is_active.is_(True))
        total = query.count()
        choices = query.order_by(ScanTask.id.desc()).offset((page-1)*page_size).limit(page_size).all()
        records = [{"id": task.id, "project_name": name, "display_name": task.display_name,
                    "status": task.status, "scan_mode": task.scan_mode} for task, name in choices]
    else:
        query = db.query(VulnTest).filter(or_(VulnTest.project_id.in_(accessible),
            (VulnTest.project_id.is_(None)) & (VulnTest.created_by == user.id)))
        query = query.filter(~((VulnTest.test_type == "dex") & (VulnTest.test_mode == "dynamic")))
        total = query.count()
        choices = query.order_by(VulnTest.id.desc()).offset((page-1)*page_size).limit(page_size).all()
        records = [{"id": task.id, "display_name": task.display_name,
                    "status": task.status, "test_mode": task.test_mode} for task in choices]
    return {"items": records, "total": total, "page": page, "page_size": page_size}


@general_router.get("/sessions", response_model=ChatSessionListResponse)
async def list_chat_sessions(
    scope_type: Optional[str] = None,
    scope_id: Optional[str] = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        rows = list_sessions(
            db,
            user=user,
            scope_type=scope_type,
            scope_id=scope_id,
        )
        return ChatSessionListResponse(items=[_session_dto(row) for row in rows])
    except ChatSessionError as exc:
        raise _chat_error(exc)


@general_router.post("/sessions", response_model=ChatSessionDTO)
async def create_chat_session(
    req: ChatSessionCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        row = create_session(
            db,
            user=user,
            scope_type=req.scope_type,
            scope_id=req.scope_id,
            title=req.title,
        )
        return _session_dto(row)
    except ChatSessionError as exc:
        raise _chat_error(exc)


@general_router.get(
    "/sessions/{session_id}/messages",
    response_model=ChatMessageListResponse,
)
async def get_chat_session_messages(
    session_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        rows = get_messages(db, user=user, session_id=session_id)
        return ChatMessageListResponse(
            items=[
                ChatMessageDTO(
                    id=row.id,
                    role=row.role,
                    content=row.content,
                    tool_calls=row.tool_calls,
                    action_results=row.action_results,
                    created_at=row.created_at,
                )
                for row in rows
            ]
        )
    except ChatSessionError as exc:
        raise _chat_error(exc)


@general_router.post(
    "/sessions/{session_id}/messages",
    response_model=ChatSessionMessageResponse,
)
async def send_chat_session_message(
    session_id: int,
    req: ChatSessionMessageRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        session = get_session(db, user=user, session_id=session_id)
        validate_scope_access(
            db,
            user=user,
            scope_type=session.scope_type,
            scope_id=session.scope_id,
        )
        result = await _send_persisted_chat_message(
            db,
            user,
            session,
            req.message,
        )
        return ChatSessionMessageResponse(**result)
    except ChatSessionError as exc:
        raise _chat_error(exc)


@general_router.post("/sessions/{session_id}/turns")
async def send_chat_turn(
    session_id: int,
    req: ChatTurnRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    from backend.services.chat_sessions import append_message, auto_title
    from backend.services.chat_turns import (
        append_turn_event,
        complete_turn,
        create_turn,
        fail_turn,
    )

    try:
        session = get_session(db, user=user, session_id=session_id)
        validate_scope_access(
            db,
            user=user,
            scope_type=session.scope_type,
            scope_id=session.scope_id,
        )
        cleaned_message = req.message.strip()
        if not cleaned_message:
            raise ChatSessionError(400, "Message cannot be empty")
        user_message = append_message(
            db,
            session=session,
            role="user",
            content=cleaned_message,
        )
        if session.title == "New Chat":
            session.title = auto_title(cleaned_message)
            db.commit()
        turn = create_turn(db, session=session, user_message_id=user_message.id)
        started_event = append_turn_event(
            db,
            turn=turn,
            event_type="turn.started",
            payload={"turn_id": turn.id},
        )
    except ChatSessionError as exc:
        raise _chat_error(exc)

    async def run_turn() -> dict:
        try:
            result = await _run_persisted_chat_assistant_reply(
                db,
                user,
                session,
                cleaned_message,
            )
            append_turn_event(
                db,
                turn=turn,
                event_type="message.completed",
                payload={
                    "text": result.get("reply", ""),
                    "provider_session_id": result.get("provider_session_id"),
                    "tool_calls": result.get("tool_calls"),
                    "action_results": result.get("action_results"),
                },
            )
            assistant = (
                db.query(ChatMessage)
                .filter(
                    ChatMessage.session_id == session.id,
                    ChatMessage.role == "assistant",
                )
                .order_by(ChatMessage.id.desc())
                .first()
            )
            complete_turn(
                db,
                turn=turn,
                assistant_message_id=assistant.id if assistant else None,
                provider_session_id=result.get("provider_session_id"),
            )
            append_turn_event(
                db,
                turn=turn,
                event_type="turn.completed",
                payload={"turn_id": turn.id},
            )
            return {"turn_id": turn.id, **result}
        except Exception as exc:
            append_turn_event(
                db,
                turn=turn,
                event_type="turn.failed",
                payload={"error": str(exc)},
            )
            fail_turn(db, turn=turn, error_message=str(exc))
            raise

    if not req.stream:
        return await run_turn()

    async def event_stream():
        yield _sse("turn.started", started_event.payload_json or {"turn_id": turn.id})
        try:
            final_result: dict | None = None
            async for event_type, payload in _run_persisted_chat_assistant_reply_stream(
                db,
                user,
                session,
                cleaned_message,
            ):
                event = append_turn_event(
                    db,
                    turn=turn,
                    event_type=event_type,
                    payload=payload,
                )
                if event_type in {
                    "message.delta",
                    "message.completed",
                    "tool.started",
                    "tool.completed",
                }:
                    redacted_payload = _redact_live_chat_payload(payload)
                else:
                    redacted_payload = event.payload_json or {}
                yield _sse(event_type, redacted_payload)
                if event_type == "message.completed":
                    final_result = redacted_payload
            assistant = (
                db.query(ChatMessage)
                .filter(
                    ChatMessage.session_id == session.id,
                    ChatMessage.role == "assistant",
                )
                .order_by(ChatMessage.id.desc())
                .first()
            )
            complete_turn(
                db,
                turn=turn,
                assistant_message_id=assistant.id if assistant else None,
                provider_session_id=(final_result or {}).get("provider_session_id"),
            )
            completed_event = append_turn_event(
                db,
                turn=turn,
                event_type="turn.completed",
                payload={"turn_id": turn.id},
            )
            yield _sse("turn.completed", completed_event.payload_json or {"turn_id": turn.id})
        except asyncio.CancelledError:
            append_turn_event(
                db,
                turn=turn,
                event_type="turn.failed",
                payload={"error": "Chat stream cancelled"},
            )
            fail_turn(db, turn=turn, error_message="Chat stream cancelled")
            raise
        except Exception as exc:
            failed_event = append_turn_event(
                db,
                turn=turn,
                event_type="turn.failed",
                payload={"error": str(exc)},
            )
            fail_turn(db, turn=turn, error_message=str(exc))
            yield _sse("turn.failed", failed_event.payload_json or {"error": "failed"})

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@general_router.get(
    "/turns/{turn_id}/events",
    response_model=ChatTurnEventListResponse,
)
def get_chat_turn_events(
    turn_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    from backend.services.chat_turns import list_turn_events

    turn = db.query(ChatTurn).filter_by(id=turn_id).first()
    if not turn:
        raise HTTPException(status_code=404, detail="Chat turn not found")
    try:
        session = get_session(db, user=user, session_id=turn.session_id)
        validate_scope_access(
            db,
            user=user,
            scope_type=session.scope_type,
            scope_id=session.scope_id,
        )
    except ChatSessionError as exc:
        raise _chat_error(exc)

    return ChatTurnEventListResponse(
        items=[
            ChatTurnEventDTO(
                id=event.id,
                turn_id=event.turn_id,
                seq=event.seq,
                event_type=event.event_type,
                payload_json=event.payload_json,
                created_at=event.created_at,
            )
            for event in list_turn_events(db, turn_id=turn_id)
        ]
    )


@general_router.patch("/sessions/{session_id}", response_model=ChatSessionDTO)
async def update_chat_session(
    session_id: int,
    req: ChatSessionUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        row = rename_session(
            db,
            user=user,
            session_id=session_id,
            title=req.title,
        )
        return _session_dto(row)
    except ChatSessionError as exc:
        raise _chat_error(exc)


@general_router.delete("/sessions/{session_id}")
async def delete_chat_session(
    session_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        archive_session(db, user=user, session_id=session_id)
        return {"message": "Deleted"}
    except ChatSessionError as exc:
        raise _chat_error(exc)


@general_router.delete("/sessions")
async def clear_chat_sessions(
    scope_type: Optional[str] = None,
    scope_id: Optional[str] = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        deleted = clear_sessions(
            db,
            user=user,
            scope_type=scope_type,
            scope_id=scope_id,
        )
        return {"deleted": deleted}
    except ChatSessionError as exc:
        raise _chat_error(exc)


@general_router.post("", response_model=ChatResponse)
async def general_chat(
    req: ChatRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """General AI assistant chat with MCP tools."""
    context = _build_platform_context(db, user)
    is_first = not req.session_id
    prompt = f"{_GENERAL_SYSTEM_PROMPT}\n\n{context}\n\n---\n用户: {req.message}" if is_first else req.message

    try:
        claude_bin = _find_claude_binary()
    except FileNotFoundError:
        raise HTTPException(status_code=503, detail="Claude CLI not available")

    mcp_config_path = generate_mcp_config(user.id, user.role)
    cmd = _build_mcp_command(claude_bin, mcp_config_path, prompt, session_id=req.session_id)

    try:
        result = await asyncio.to_thread(
            subprocess.run, cmd,
            capture_output=True, text=True,
            timeout=int(get_setting("chat_claude_timeout", "120")),
            env=_get_claude_env(),
        )
        if result.returncode != 0:
            error_msg = result.stderr.strip() or "Claude CLI error"
            logger.error("General chat CLI error: %s", error_msg)
            raise HTTPException(status_code=502, detail=f"AI service error: {error_msg[:200]}")

        reply, session_id, tool_calls = "", req.session_id, []
        try:
            output = json.loads(result.stdout)
            # Handle both formats
            if isinstance(output.get("content"), str):
                reply = output["content"]
            elif isinstance(output.get("message", {}).get("content"), list):
                for block in output["message"]["content"]:
                    if block.get("type") == "text":
                        reply += block.get("text", "")
                    elif block.get("type") == "tool_use":
                        tool_calls.append({"name": block["name"], "input": block.get("input", {})})
                # Also check for tool_result in subsequent messages
            else:
                reply = output.get("result", "")
            session_id = output.get("session_id") or session_id
        except json.JSONDecodeError:
            reply = result.stdout.strip()

        if not reply:
            reply = "No response from AI. Please try again."

        return ChatResponse(reply=reply, session_id=session_id, tool_calls=tool_calls or None)

    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="AI response timed out")
    except HTTPException:
        raise
    except Exception as e:
        logger.error("General chat error: %s", e)
        raise HTTPException(status_code=500, detail="Internal error")
    finally:
        try:
            os.unlink(mcp_config_path)
        except OSError:
            pass


# ====================== Vuln Test Chat ======================

vuln_test_router = APIRouter(prefix="/api/vuln-tests", tags=["chat"])


def _build_vuln_test_context(db: Session, test_id: int) -> str:
    """Build context from vuln test data for the AI."""
    test = db.query(VulnTest).filter_by(id=test_id).first()
    if not test:
        return ""

    project = db.query(Project).filter_by(id=test.project_id).first() if test.project_id else None
    findings = db.query(VulnTestFinding).filter_by(vuln_test_id=test_id).all()

    summary = json.loads(test.summary) if test.summary else {}
    lines = [
        f"# Vulnerability Test Report #{test_id}",
        f"- Project: {project.name if project else 'N/A'}",
        f"- Type: {test.test_type}",
        f"- Mode: {test.test_mode}",
        f"- Status: {test.status}",
        f"- Target: {test.target_url or test.target_app or '-'}",
        f"- Skill: {test.skill_used or 'none'}",
        f"- Duration: {test.duration_ms / 1000:.1f}s" if test.duration_ms else "- Duration: -",
        f"- Total Findings: {summary.get('total', len(findings))}",
        f"- Critical: {summary.get('critical', 0)}, "
        f"High: {summary.get('high', 0)}, "
        f"Medium: {summary.get('medium', 0)}, "
        f"Low: {summary.get('low', 0)}",
        "",
    ]

    if test.report_markdown:
        # Include the report (truncated if too long)
        report_text = test.report_markdown[:4000]
        lines.append("## Test Report\n")
        lines.append(report_text)
        lines.append("")

    lines.append("## Findings\n")
    for i, f in enumerate(findings, 1):
        lines.append(f"### Finding {i}: [{f.severity}] {f.title}")
        if f.category:
            lines.append(f"- Category: {f.category}")
        if f.cwe_id:
            lines.append(f"- CWE: {f.cwe_id}")
        if f.cvss_score:
            lines.append(f"- CVSS: {f.cvss_score}")
        lines.append(f"- Verified: {'Yes' if f.verified else 'No'}")
        if f.description:
            lines.append(f"- Description: {f.description}")
        if f.evidence:
            lines.append(f"- Evidence/PoC:\n```\n{f.evidence[:1000]}\n```")
        if f.recommendation:
            lines.append(f"- Recommendation: {f.recommendation}")
        lines.append("")

    return "\n".join(lines)


@vuln_test_router.post("/{test_id}/chat", response_model=ChatResponse)
async def chat_with_vuln_test(
    test_id: int,
    req: ChatRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Chat with AI about vuln test findings."""
    test = db.query(VulnTest).filter_by(id=test_id).first()
    if not test:
        raise HTTPException(status_code=404, detail="Vuln test not found")
    _check_vuln_test_access(db, user, test)

    # Build context
    context = _build_vuln_test_context(db, test_id)
    if not context:
        raise HTTPException(status_code=404, detail="No test data found")

    system_prompt = (
        "You are a penetration testing and vulnerability analysis expert. "
        "The user is reviewing results from a vulnerability test (web pentest or mobile security analysis). "
        "Help them understand the findings, assess exploitability, suggest remediation, and answer questions. "
        "Be concise and actionable. Respond in the same language as the user's message."
    )

    is_first = not req.session_id
    if is_first:
        prompt = f"{system_prompt}\n\n{context}\n\n---\nUser question: {req.message}"
    else:
        prompt = req.message

    try:
        claude_bin = _find_claude_binary()
    except FileNotFoundError:
        raise HTTPException(status_code=503, detail="Claude CLI not available")

    cmd = [claude_bin, "--print", "--output-format", "json"]
    if req.session_id:
        cmd.extend(["--resume", req.session_id])
    cmd.extend(["-p", prompt])

    # Add workspace dir if project has one
    if test.project_id:
        project = db.query(Project).filter_by(id=test.project_id).first()
        workspace = _get_workspace(project)
        if workspace:
            cmd.extend(["--add-dir", workspace])
    cmd.extend(get_claude_model_args())

    try:
        result = await asyncio.to_thread(
            subprocess.run, cmd,
            capture_output=True, text=True,
            timeout=int(get_setting("chat_claude_timeout", "120")),
            env=_get_claude_env(),
        )

        if result.returncode != 0:
            error_msg = result.stderr.strip() or "Claude CLI returned an error"
            logger.error(f"Vuln test chat CLI error: {error_msg}")
            raise HTTPException(status_code=502, detail=f"AI service error: {error_msg[:200]}")

        reply, session_id = "", req.session_id
        try:
            output = json.loads(result.stdout)
            reply = output.get("result", "")
            session_id = output.get("session_id") or session_id
        except json.JSONDecodeError:
            reply = result.stdout.strip()

        return ChatResponse(reply=reply or "No response from AI.", session_id=session_id)

    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="AI response timed out")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Vuln test chat error: {e}")
        raise HTTPException(status_code=500, detail=str(e))
