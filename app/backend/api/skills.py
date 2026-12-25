"""Skill management API endpoints."""

import json
import logging
import os
import re
import shutil
import tempfile
import zipfile
from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.api.skill_metadata import validate_skill_metadata as _validate_skill_metadata
from backend.core.auth import get_current_user
from backend.core.audit import audit_logger
from backend.core.config import config
from backend.core.database import get_db
from backend.core.license_entitlements import LicenseBlocked, require_entitlement
from backend.core.license_errors import as_http_exception
from backend.db.models import SkillMapping, User
from backend.services.skill_content import (
    read_editable_skill_content,
    update_editable_skill_content,
)
from backend.services.skill_permissions import (
    apply_skill_visibility,
    check_skill_manage_access,
    check_skill_read_access,
    require_skills_module_access,
    require_skills_write_access,
)
from backend.services.skill_registry import (
    effective_agent_target_types,
    effective_purposes, effective_description,
    get_json_list,
    skill_matches,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/skills", tags=["skills"])

SKILLS_BASE_DIR = config.SKILLS_DIR
_SAFE_SKILL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SUPPORTED_CONTAINER_IAC_DOMAINS = {
    "dockerfile",
    "compose",
    "kubernetes",
    "helm",
    "kustomize",
    "terraform",
    "cloudformation",
    "cicd",
    "generic",
}
CONTAINER_IAC_PURPOSES = {
    "container_iac_review",
    "container_iac_tool_result_review",
}


def _require_sast_entitlement(db: Session, entry_point: str) -> None:
    try:
        require_entitlement(db, "sast", context={"entry_point": entry_point})
    except LicenseBlocked as exc:
        raise as_http_exception(exc)


def _validate_skill_name(skill_name: str, source: str) -> str:
    """Return a safe skill directory name or reject unsafe upload input."""
    if skill_name != os.path.basename(skill_name):
        raise HTTPException(status_code=400, detail=f"Unsafe {source}: {skill_name}")
    if not _SAFE_SKILL_NAME_RE.fullmatch(skill_name):
        raise HTTPException(status_code=400, detail=f"Unsafe {source}: {skill_name}")
    return skill_name


def _skill_name_from_upload_filename(filename: str) -> str:
    basename = os.path.basename(filename)
    if basename != filename:
        raise HTTPException(status_code=400, detail=f"Unsafe upload filename: {filename}")
    return _validate_skill_name(os.path.splitext(basename)[0], "skill name")


def _skill_target_dir(skill_name: str) -> str:
    base_dir = os.path.abspath(SKILLS_BASE_DIR)
    target_dir = os.path.abspath(os.path.join(base_dir, skill_name))
    if os.path.commonpath([base_dir, target_dir]) != base_dir:
        raise HTTPException(status_code=400, detail=f"Unsafe skill name: {skill_name}")
    return target_dir


def _metadata_list(
    field_name: str,
    values: list[str] | None,
    default: list[str] | None = None,
) -> list[str]:
    if values is None:
        return list(default or [])
    if not values:
        raise HTTPException(
            status_code=400,
            detail=f"{field_name} must include at least one value",
        )
    return values


def _existing_categories(skill: SkillMapping) -> list[str]:
    categories = get_json_list(skill, "categories")
    if categories:
        return categories
    fallback_categories = {
        "code_review": ["sast"],
        "web_security": ["web_test"],
        "mobile_security": ["mobile_test"],
    }
    return fallback_categories.get(skill.skill_category, [])


def _default_categories_for_purposes(purposes: list[str]) -> list[str]:
    if any(purpose in CONTAINER_IAC_PURPOSES for purpose in purposes):
        return ["container_iac"]
    return ["sast"]


def _normalize_container_iac_domains(value: list[str] | None) -> list[str] | None:
    if value is None:
        return None
    domains: list[str] = []
    for raw_domain in value:
        domain = raw_domain.strip().lower()
        if not domain:
            continue
        if domain not in SUPPORTED_CONTAINER_IAC_DOMAINS:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported Container/IaC domain: {domain}",
            )
        if domain not in domains:
            domains.append(domain)
    return domains


class SkillRegister(BaseModel):
    skill_name: str
    display_name: str | None = None
    description: str | None = None
    languages: list[str] | None = None
    frameworks: list[str] | None = None
    purposes: list[str] | None = None
    categories: list[str] | None = None
    agent_target_types: list[str] | None = None
    container_iac_domains: list[str] | None = None
    tags: list[str] | None = None
    default_for: list[str] | None = None
    priority: int = 0
    skill_type: str = "generic"
    skill_category: str = "code_review"


class SkillUpdate(BaseModel):
    display_name: str | None = None
    description: str | None = None
    languages: list[str] | None = None
    frameworks: list[str] | None = None
    purposes: list[str] | None = None
    categories: list[str] | None = None
    agent_target_types: list[str] | None = None
    container_iac_domains: list[str] | None = None
    tags: list[str] | None = None
    default_for: list[str] | None = None
    priority: int | None = None
    skill_type: str | None = None
    skill_category: str | None = None
    is_active: bool | None = None


@router.get("")
def list_skills(
    purpose: str | None = Query(None),
    category: str | None = Query(None),
    target_type: str | None = Query(None),
    q: str | None = Query(None),
    active: bool | None = Query(None),
    on_disk: bool | None = Query(None),
    include_legacy: bool = Query(True),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """List all registered skills from DB only."""
    db_skills = apply_skill_visibility(
        db.query(SkillMapping),
        db,
        user,
    ).all()
    skills = [
        s
        for s in db_skills
        if skill_matches(
            s,
            purpose=purpose,
            category=category,
            target_type=target_type,
            q=q,
            active=active,
            include_legacy=include_legacy,
        )
    ]
    if on_disk is not None:
        skills = [
            s
            for s in skills
            if os.path.isdir(os.path.join(SKILLS_BASE_DIR, s.skill_name))
            == on_disk
        ]
    return [_skill_to_dict(s) for s in skills]


@router.post("/register")
def register_skill(req: SkillRegister, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Register a skill into DB."""
    require_skills_write_access(db, user)
    _require_sast_entitlement(db, "skill_register")
    existing = db.query(SkillMapping).filter_by(skill_name=req.skill_name).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"Skill '{req.skill_name}' already registered")

    purposes = _metadata_list("purposes", req.purposes, ["sast_review"])
    categories = _metadata_list(
        "categories",
        req.categories,
        _default_categories_for_purposes(purposes),
    )
    agent_target_types = req.agent_target_types or []
    _validate_skill_metadata(
        purposes=purposes,
        categories=categories,
        agent_target_types=agent_target_types,
    )
    domains = _normalize_container_iac_domains(req.container_iac_domains)

    skill = SkillMapping(
        skill_name=req.skill_name,
        display_name=req.display_name or req.skill_name,
        description=req.description,
        languages=json.dumps(req.languages) if req.languages else None,
        frameworks=json.dumps(req.frameworks) if req.frameworks else None,
        purposes=json.dumps(purposes),
        categories=json.dumps(categories),
        agent_target_types=json.dumps(agent_target_types),
        container_iac_domains=(
            json.dumps(domains) if domains is not None else None
        ),
        tags=json.dumps(req.tags or []),
        default_for=json.dumps(req.default_for or []),
        priority=req.priority,
        skill_type=req.skill_type,
        skill_category=req.skill_category,
        created_by=user.id,
    )
    db.add(skill)
    db.commit()
    db.refresh(skill)

    audit_logger.log(action="skill.register", user=user, resource_type="skill", resource_id=str(skill.id), details={"skill_name": req.skill_name})

    return _skill_to_dict(skill)


def _same_origin(url: str, configured_base: str) -> bool:
    """Return True only if url shares the exact scheme, hostname, and port with configured_base."""
    from urllib.parse import urlsplit
    if not url or not configured_base:
        return False
    a = urlsplit(url)
    b = urlsplit(configured_base)
    if a.scheme.lower() != b.scheme.lower():
        return False
    if (a.hostname or "").lower() != (b.hostname or "").lower():
        return False
    def _port(parsed):
        if parsed.port is not None:
            return parsed.port
        return 443 if parsed.scheme.lower() == "https" else 80
    return _port(a) == _port(b)


def _require_safe_fetch_url(url: str) -> None:
    """Block SSRF against loopback, link-local, metadata, and private IPs unless matching configured Bitbucket origin."""
    import ipaddress
    import socket
    from urllib.parse import urlsplit

    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="URL must be a valid http:// or https:// address")
    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="URL credentials are not allowed")
    # Allow explicitly configured internal Bitbucket origin.
    if config.BITBUCKET_BASE_URL and _same_origin(url, config.BITBUCKET_BASE_URL):
        return
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="Unable to resolve target host")
    for info in infos:
        ip_obj = ipaddress.ip_address(info[4][0])
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise HTTPException(status_code=400, detail="Fetching private or internal network URLs is not allowed")


@router.get("/fetch-url")
async def fetch_url_content(
    url: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Fetch content from a URL for skill creation docs.

    Supports:
    - Bitbucket browse directory URLs (only for configured BITBUCKET_BASE_URL): fetches and concatenates .md files
    - Single file URLs: fetches raw content directly
    """
    require_skills_module_access(db, user)
    import httpx

    _require_safe_fetch_url(url)

    try:
        # Only treat as authenticated Bitbucket browse URL if it matches configured Bitbucket origin.
        bb_parts = _parse_bitbucket_browse_url(url)
        if bb_parts and config.BITBUCKET_BASE_URL and _same_origin(url, config.BITBUCKET_BASE_URL):
            return await _fetch_bitbucket_directory_md(url, bb_parts)

        # Attach Bitbucket credentials ONLY on exact origin match.
        auth = _bitbucket_auth() if (config.BITBUCKET_BASE_URL and _same_origin(url, config.BITBUCKET_BASE_URL)) else None

        async with httpx.AsyncClient(timeout=30, verify=True, follow_redirects=False) as client:
            resp = await client.get(url, auth=auth)
            if 300 <= resp.status_code < 400 and resp.headers.get("location"):
                raise HTTPException(status_code=400, detail="Redirects are not allowed for URL fetch")
            if resp.status_code >= 400:
                raise HTTPException(status_code=resp.status_code, detail=f"Remote returned {resp.status_code}")
            content = resp.text
            if len(content) > 500_000:
                content = content[:500_000] + "\n\n[Truncated — content exceeds 500KB]"
            return {"url": url, "content": content, "length": len(content)}
    except httpx.TimeoutException:
        raise HTTPException(status_code=504, detail="URL fetch timed out")
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to fetch skill URL")
        raise HTTPException(status_code=500, detail="Failed to fetch URL content")


@router.get("/{skill_id}")
def get_skill(skill_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    skill = db.query(SkillMapping).filter_by(id=skill_id).first()
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")
    check_skill_read_access(db, user, skill)
    return _skill_to_dict(skill)


@router.put("/{skill_id}")
def update_skill(skill_id: int, req: SkillUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    skill = db.query(SkillMapping).filter_by(id=skill_id).first()
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")

    check_skill_manage_access(db, user, skill)

    updates = req.model_dump(exclude_unset=True)
    if {
        "purposes",
        "categories",
        "agent_target_types",
    }.intersection(updates):
        purposes = _metadata_list(
            "purposes",
            updates.get("purposes"),
            effective_purposes(skill),
        )
        categories = _metadata_list(
            "categories",
            updates.get("categories"),
            _existing_categories(skill),
        )
        agent_target_types = updates.get(
            "agent_target_types",
            effective_agent_target_types(skill),
        ) or []
        _validate_skill_metadata(
            purposes=purposes,
            categories=categories,
            agent_target_types=agent_target_types,
        )
    if "container_iac_domains" in updates:
        domains = _normalize_container_iac_domains(
            updates.pop("container_iac_domains")
        )
        skill.container_iac_domains = (
            json.dumps(domains) if domains is not None else None
        )

    json_list_fields = (
        "languages",
        "frameworks",
        "purposes",
        "categories",
        "agent_target_types",
        "container_iac_domains",
        "tags",
        "default_for",
    )
    for field, value in updates.items():
        if field in json_list_fields and isinstance(value, list):
            setattr(skill, field, json.dumps(value))
        else:
            setattr(skill, field, value)
    db.commit()
    db.refresh(skill)

    audit_logger.log(action="skill.update", user=user, resource_type="skill", resource_id=str(skill_id), details={"fields": list(req.model_dump(exclude_unset=True).keys())})

    return _skill_to_dict(skill)


@router.delete("/{skill_id}")
def delete_skill(skill_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Delete a skill. Only the creator or admin can delete. Built-in skills cannot be deleted."""
    skill = db.query(SkillMapping).filter_by(id=skill_id).first()
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")

    if getattr(skill, "is_bundled", False):
        raise HTTPException(status_code=403, detail="Built-in skills cannot be deleted")

    check_skill_manage_access(db, user, skill)

    skill_name = skill.skill_name

    # Remove from DB (cascade deletes project_skills)
    db.delete(skill)
    db.commit()

    # Remove from disk if exists
    skill_dir = os.path.join(SKILLS_BASE_DIR, skill_name)
    if os.path.isdir(skill_dir):
        shutil.rmtree(skill_dir, ignore_errors=True)
        logger.info(f"Deleted skill directory: {skill_dir}")

    audit_logger.log(action="skill.delete", user=user, resource_type="skill", resource_id=str(skill_id), details={"skill_name": skill_name})

    return {"status": "deleted", "skill_name": skill_name}


@router.get("/{skill_id}/content")
def get_skill_content(skill_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Read SKILL.md content from disk."""
    snapshot = read_editable_skill_content(db, user, skill_id)
    return {
        "skill_name": snapshot.skill.skill_name,
        "content": snapshot.content,
        "content_hash": snapshot.content_hash,
    }


class SkillContentUpdate(BaseModel):
    content: str
    expected_hash: str | None = None


@router.put("/{skill_id}/content")
def update_skill_content(
    skill_id: int, req: SkillContentUpdate,
    db: Session = Depends(get_db), user: User = Depends(get_current_user),
):
    """Update SKILL.md content on disk."""
    snapshot = update_editable_skill_content(
        db,
        user,
        skill_id,
        req.content,
        expected_hash=req.expected_hash,
    )
    skill = snapshot.skill

    logger.info(f"Skill content updated: {skill.skill_name} by {user.username}")

    audit_logger.log(action="skill.content_update", user=user, resource_type="skill", resource_id=str(skill_id), details={"skill_name": skill.skill_name})

    return {"skill_name": skill.skill_name, "message": "Content updated"}


@router.get("/{skill_id}/download")
def download_skill(skill_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Download skill as a zip package."""
    skill = db.query(SkillMapping).filter_by(id=skill_id).first()
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")
    check_skill_read_access(db, user, skill)

    if getattr(skill, "is_bundled", False):
        raise HTTPException(status_code=403, detail="Built-in skills cannot be downloaded")

    skill_dir = os.path.join(SKILLS_BASE_DIR, skill.skill_name)
    if not os.path.isdir(skill_dir):
        raise HTTPException(status_code=404, detail="Skill directory not found on disk")

    # Create zip in temp dir
    tmp_dir = tempfile.mkdtemp(prefix="skill-download-")
    zip_path = os.path.join(tmp_dir, f"{skill.skill_name}.zip")

    try:
        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            for root, dirs, files in os.walk(skill_dir):
                # Skip hidden dirs
                dirs[:] = [d for d in dirs if not d.startswith('.')]
                for f in files:
                    if f.startswith('.'):
                        continue
                    file_path = os.path.join(root, f)
                    arcname = os.path.join(skill.skill_name, os.path.relpath(file_path, skill_dir))
                    zf.write(file_path, arcname)

        return FileResponse(
            zip_path,
            media_type="application/zip",
            filename=f"{skill.skill_name}.zip",
            background=None,  # Don't clean up immediately — FastAPI handles it
        )
    except Exception as e:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise HTTPException(status_code=500, detail=f"Failed to create zip: {e}")


@router.post("/upload")
def upload_skill(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Upload a skill zip package and extract to skills directory.

    The zip should contain a skill directory with at least SKILL.md.
    Accepted structures:
      1. skill-name/SKILL.md (directory at root)
      2. SKILL.md at root (will use zip filename as skill name)
    """
    require_skills_write_access(db, user)
    _require_sast_entitlement(db, "skill_upload")
    if not file.filename or not file.filename.endswith('.zip'):
        raise HTTPException(status_code=400, detail="Only .zip files are accepted")

    tmp_dir = tempfile.mkdtemp(prefix="skill-upload-")
    try:
        # Save uploaded file
        tmp_zip = os.path.join(tmp_dir, "upload.zip")
        with open(tmp_zip, "wb") as f:
            content = file.file.read()
            if len(content) > 10 * 1024 * 1024:  # 10MB limit
                raise HTTPException(status_code=400, detail="File too large (max 10MB)")
            f.write(content)

        # Validate and extract
        if not zipfile.is_zipfile(tmp_zip):
            raise HTTPException(status_code=400, detail="Invalid zip file")

        extract_dir = os.path.join(tmp_dir, "extracted")
        with zipfile.ZipFile(tmp_zip, 'r') as zf:
            # Security: check for path traversal
            for name in zf.namelist():
                if name.startswith('/') or '..' in name:
                    raise HTTPException(status_code=400, detail=f"Unsafe path in zip: {name}")
            zf.extractall(extract_dir)

        # Determine skill directory
        entries = os.listdir(extract_dir)
        # Skip __MACOSX
        entries = [e for e in entries if not e.startswith('__MACOSX') and not e.startswith('.')]

        skill_src = None
        skill_name = None

        if len(entries) == 1 and os.path.isdir(os.path.join(extract_dir, entries[0])):
            # Case 1: zip contains a single directory
            skill_name = _validate_skill_name(entries[0], "skill directory")
            skill_src = os.path.join(extract_dir, entries[0])
        elif 'SKILL.md' in entries:
            # Case 2: SKILL.md at root — use zip filename
            skill_src = extract_dir
            skill_name = _skill_name_from_upload_filename(file.filename)
        else:
            raise HTTPException(
                status_code=400,
                detail="Zip must contain either a skill directory with SKILL.md, or SKILL.md at root"
            )

        # Verify SKILL.md exists
        if not os.path.isfile(os.path.join(skill_src, "SKILL.md")):
            raise HTTPException(status_code=400, detail="SKILL.md not found in uploaded skill")

        # Check ownership if skill already exists in DB
        existing = db.query(SkillMapping).filter_by(skill_name=skill_name).first()
        if existing:
            if getattr(existing, "is_bundled", False) and user.role != "admin":
                raise HTTPException(
                    status_code=403,
                    detail=(
                        "Built-in skills cannot be edited. "
                        "Create a project-specific skill instead."
                    ),
                )
            check_skill_manage_access(db, user, existing)

        # Copy to skills directory
        target_dir = _skill_target_dir(skill_name)
        if os.path.exists(target_dir):
            # Overwrite existing
            shutil.rmtree(target_dir)
            logger.info(f"Overwriting existing skill: {skill_name}")

        shutil.copytree(skill_src, target_dir)
        logger.info(f"Skill uploaded: {skill_name} by {user.username}")

        # Auto-register in DB if not exists
        if not existing:
            skill = SkillMapping(skill_name=skill_name, display_name=skill_name, created_by=user.id)
            db.add(skill)
            db.commit()
            db.refresh(skill)
            logger.info(f"Auto-registered skill: {skill_name}")

        audit_logger.log(action="skill.upload", user=user, resource_type="skill", details={"skill_name": skill_name})

        return {
            "skill_name": skill_name,
            "message": "Skill uploaded and registered",
            "files": os.listdir(target_dir),
        }

    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


@router.post("/batch-upload")
def batch_upload_skills(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Batch upload a skill patch package.

    The zip should contain one or more skill directories, each with SKILL.md:
        skill-a/SKILL.md
        skill-a/...
        skill-b/SKILL.md
        skill-b/...

    New skills are auto-registered. Existing skills are updated (files overwritten).
    Only admin users can perform batch uploads.
    """
    require_skills_module_access(db, user)
    _require_sast_entitlement(db, "skill_batch_upload")
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin only")

    if not file.filename or not file.filename.endswith('.zip'):
        raise HTTPException(status_code=400, detail="Only .zip files are accepted")

    tmp_dir = tempfile.mkdtemp(prefix="skill-batch-")
    try:
        # Save and validate
        tmp_zip = os.path.join(tmp_dir, "upload.zip")
        with open(tmp_zip, "wb") as f:
            content = file.file.read()
            if len(content) > 50 * 1024 * 1024:  # 50MB limit for batch
                raise HTTPException(status_code=400, detail="File too large (max 50MB)")
            f.write(content)

        if not zipfile.is_zipfile(tmp_zip):
            raise HTTPException(status_code=400, detail="Invalid zip file")

        extract_dir = os.path.join(tmp_dir, "extracted")
        with zipfile.ZipFile(tmp_zip, 'r') as zf:
            for name in zf.namelist():
                if name.startswith('/') or '..' in name:
                    raise HTTPException(status_code=400, detail=f"Unsafe path in zip: {name}")
            zf.extractall(extract_dir)

        # Find all skill directories (have SKILL.md)
        entries = [e for e in os.listdir(extract_dir)
                   if not e.startswith('__MACOSX') and not e.startswith('.')
                   and os.path.isdir(os.path.join(extract_dir, e))]

        results = {"installed": [], "updated": [], "skipped": [], "errors": []}

        for entry in entries:
            skill_name = _validate_skill_name(entry, "skill directory")
            skill_src = os.path.join(extract_dir, entry)
            skill_md = os.path.join(skill_src, "SKILL.md")

            if not os.path.isfile(skill_md):
                results["skipped"].append({"name": skill_name, "reason": "No SKILL.md"})
                continue

            try:
                # Parse metadata from SKILL.md
                from backend.db.seed import _parse_skill_md
                meta = _parse_skill_md(skill_src)
                display_name = meta.get("name", entry)
                description = meta.get("description", "")

                # Copy to skills directory
                target_dir = _skill_target_dir(skill_name)
                is_update = os.path.exists(target_dir)
                if is_update:
                    shutil.rmtree(target_dir)
                shutil.copytree(skill_src, target_dir)

                # Register or update in DB
                existing = db.query(SkillMapping).filter_by(skill_name=skill_name).first()
                if existing:
                    existing.display_name = display_name or existing.display_name
                    if description:
                        existing.description = description
                    existing.is_active = True
                    results["updated"].append(skill_name)
                else:
                    skill = SkillMapping(
                        skill_name=skill_name,
                        display_name=display_name,
                        description=description,
                        is_bundled=True,
                        is_active=True,
                        created_by=None,
                    )
                    db.add(skill)
                    results["installed"].append(skill_name)

                logger.info(f"Batch upload: {'updated' if is_update else 'installed'} skill {skill_name}")

            except Exception as e:
                results["errors"].append({"name": entry, "error": str(e)})
                logger.warning(f"Batch upload failed for {entry}: {e}")

        db.commit()

        total = len(results["installed"]) + len(results["updated"])
        audit_logger.log(
            action="skill.batch_upload",
            user=user,
            resource_type="skill",
            details={
                "filename": file.filename,
                "installed": results["installed"],
                "updated": results["updated"],
            },
        )

        return {
            "message": f"Batch import complete: {total} skills processed",
            **results,
        }

    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _parse_bitbucket_browse_url(url: str) -> dict | None:
    """Parse a Bitbucket Server browse URL into components.

    Matches: {base}/projects/{project}/repos/{repo}/browse/{path}
    Returns dict with base, project, repo, path or None if not a browse URL.
    """
    import re
    m = re.match(
        r'^(https?://.+?)/projects/([^/]+)/repos/([^/]+)/browse(?:/(.+?))?(?:\?.*)?$',
        url,
    )
    if not m:
        return None
    return {
        "base": m.group(1),
        "project": m.group(2),
        "repo": m.group(3),
        "path": m.group(4) or "",
    }


def _bitbucket_auth() -> tuple[str, str] | None:
    """Return Basic auth tuple for Bitbucket, or None if not configured."""
    if config.BITBUCKET_USERNAME and config.BITBUCKET_TOKEN:
        return (config.BITBUCKET_USERNAME, config.BITBUCKET_TOKEN)
    return None


async def _bitbucket_list_files(client, base: str, project: str, repo: str, path: str) -> list[str]:
    """List all files in a Bitbucket directory, handling pagination."""
    files: list[str] = []
    start = 0
    auth = _bitbucket_auth()

    while True:
        api_url = f"{base}/rest/api/1.0/projects/{project}/repos/{repo}/files/{path}"
        params = {"start": start, "limit": 500}
        resp = await client.get(api_url, params=params, auth=auth)
        if resp.status_code >= 400:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Bitbucket files API returned {resp.status_code}: {resp.text[:200]}",
            )
        data = resp.json()
        files.extend(data.get("values", []))
        if data.get("isLastPage", True):
            break
        start = data.get("nextPageStart", start + 500)

    return files


async def _bitbucket_fetch_raw(client, base: str, project: str, repo: str, path: str, filename: str) -> str:
    """Fetch raw content of a single file from Bitbucket."""
    auth = _bitbucket_auth()
    file_path = f"{path}/{filename}" if path else filename
    raw_url = f"{base}/projects/{project}/repos/{repo}/raw/{file_path}"
    resp = await client.get(raw_url, auth=auth, follow_redirects=False)
    if resp.status_code >= 400:
        return f"[Failed to fetch {filename}: HTTP {resp.status_code}]"
    return resp.text


def _prioritize_md_files(md_files: list[str]) -> list[str]:
    """Sort .md files by relevance — important docs first."""
    priority_keywords = ["readme", "prd", "design", "architecture", "api", "overview", "spec", "guide"]

    def sort_key(f: str):
        name = f.lower().rsplit("/", 1)[-1]
        for i, kw in enumerate(priority_keywords):
            if kw in name:
                return (0, i, f)
        return (1, 0, f)

    return sorted(md_files, key=sort_key)


async def _fetch_bitbucket_directory_md(url: str, parts: dict) -> dict:
    """Fetch and concatenate .md files from a Bitbucket browse directory.

    Files are prioritized (README, PRD, design docs first) and total size
    is capped at 100KB to avoid overwhelming Claude CLI.
    """
    import httpx

    MAX_TOTAL_SIZE = 100_000  # 100KB cap for skill creation prompts

    async with httpx.AsyncClient(timeout=60, verify=True, follow_redirects=False) as client:
        files = await _bitbucket_list_files(
            client, parts["base"], parts["project"], parts["repo"], parts["path"],
        )
        md_files = [f for f in files if f.lower().endswith(".md")]
        if not md_files:
            raise HTTPException(status_code=404, detail="No .md files found in directory")

        # Prioritize important docs
        md_files = _prioritize_md_files(md_files)

        contents = []
        total_size = 0
        fetched_files = []
        skipped_files = []

        for filename in md_files:
            text = await _bitbucket_fetch_raw(
                client, parts["base"], parts["project"], parts["repo"],
                parts["path"], filename,
            )
            if total_size + len(text) > MAX_TOTAL_SIZE and contents:
                skipped_files.append(filename)
                continue
            contents.append(f"<!-- {filename} -->\n{text}")
            total_size += len(text)
            fetched_files.append(filename)

        combined = "\n\n---\n\n".join(contents)
        if skipped_files:
            combined += f"\n\n[Skipped {len(skipped_files)} files due to size limit: {', '.join(skipped_files[:5])}{'...' if len(skipped_files) > 5 else ''}]"

        return {
            "url": url,
            "content": combined,
            "length": len(combined),
            "files": fetched_files,
            "skipped": skipped_files,
        }


def _skill_to_dict(s: SkillMapping) -> dict:
    return {
        "id": s.id,
        "skill_name": s.skill_name,
        "display_name": s.display_name,
        "description": effective_description(s),
        "languages": json.loads(s.languages) if s.languages else None,
        "frameworks": json.loads(s.frameworks) if s.frameworks else None,
        "skill_type": s.skill_type,
        "skill_category": s.skill_category or "code_review",
        "purposes": effective_purposes(s),
        "categories": get_json_list(s, "categories"),
        "agent_target_types": effective_agent_target_types(s),
        "container_iac_domains": get_json_list(s, "container_iac_domains"),
        "tags": get_json_list(s, "tags"),
        "default_for": get_json_list(s, "default_for"),
        "priority": s.priority or 0,
        "is_active": s.is_active,
        "is_bundled": getattr(s, "is_bundled", False) or False,
        "created_by": s.created_by,
        "on_disk": os.path.isdir(os.path.join(SKILLS_BASE_DIR, s.skill_name)),
    }
