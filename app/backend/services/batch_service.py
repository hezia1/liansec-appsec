"""Batch operations service: CSV parsing, validation, project creation."""

import csv
import io
import json
import logging
import os
import shutil
import uuid
import zipfile
from datetime import datetime
from typing import IO

from sqlalchemy.orm import Session

from backend.core.config import config, get_setting
from backend.core.license_entitlements import check_platform_project_limit
from backend.db.models import (
    Project,
    ProjectGroup,
    ProjectGroupMapping,
    ProjectMember,
    ScanPolicy,
)
from backend.services.archive_safety import extract_zip_safely
from backend.services.git_manager import get_persistent_workspace

logger = logging.getLogger(__name__)

TEMPLATE_HEADERS = [
    "name", "repo_url", "git_platform", "source_type", "zip_filename",
    "language", "framework", "branch", "severity_threshold",
    "enable_sca", "enable_sca_denoise", "group_name",
    "branch_include", "branch_exclude",
    "auto_comment", "max_findings_before_block",
]

FIELD_DEFAULTS = {
    "git_platform": "bitbucket",
    "source_type": "git",
    "enable_sca": "",
    "enable_sca_denoise": "false",
}

VALID_PLATFORMS = {"github", "gitlab", "bitbucket"}
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


def generate_template_csv() -> str:
    """Generate CSV template with headers and one example row."""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=TEMPLATE_HEADERS)
    writer.writeheader()
    writer.writerow({
        "name": "example-project",
        "repo_url": "https://github.com/org/repo",
        "git_platform": "github",
        "source_type": "git",
        "zip_filename": "",
        "language": "python",
        "framework": "fastapi",
        "branch": "main",
        "severity_threshold": "HIGH",
        "enable_sca": "",
        "enable_sca_denoise": "false",
        "group_name": "",
        "branch_include": "main,release/*",
        "branch_exclude": "docs/*,test/*",
        "auto_comment": "true",
        "max_findings_before_block": "",
    })
    return output.getvalue()


def parse_csv(file: IO[str]) -> list[dict]:
    """Parse CSV file into list of row dicts with defaults applied."""
    reader = csv.DictReader(file)
    if not reader.fieldnames or "name" not in reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError("CSV requires unique headers including name")
    if set(reader.fieldnames) - set(TEMPLATE_HEADERS):
        raise ValueError("CSV contains unsupported headers")
    rows = []
    for row in reader:
        if None in row or any(value is None for value in row.values()):
            raise ValueError("CSV column count does not match headers")
        if len(rows) >= 500:
            raise ValueError("CSV supports at most 500 projects")
        for field, default in FIELD_DEFAULTS.items():
            if not row.get(field, "").strip():
                row[field] = default
        # Strip whitespace from all values
        row = {k: v.strip() if isinstance(v, str) else v for k, v in row.items()}
        rows.append(row)
    return rows


def validate_rows(
    rows: list[dict],
    db: Session,
    zip_filenames: set[str],
) -> list[dict]:
    """Validate parsed CSV rows. Returns list of {row, field, error}."""
    errors = []
    seen_names = set()

    for i, row in enumerate(rows, start=1):
        name = row.get("name", "").strip()

        # Required: name
        if not name:
            errors.append({"row": i, "field": "name", "error": "Name is required"})
            continue

        # Duplicate within CSV
        if name in seen_names:
            errors.append({"row": i, "field": "name", "error": f"Duplicate name '{name}' in CSV"})
        seen_names.add(name)

        # Exists in DB
        existing = db.query(Project).filter(Project.name == name).first()
        if existing:
            errors.append({"row": i, "field": "name", "error": f"Project '{name}' already exists"})

        source_type = row.get("source_type", "git")
        if source_type not in {"git", "local"}:
            errors.append({"row": i, "field": "source_type", "error": "Source must be git or local"})
        for field in ("enable_sca", "enable_sca_denoise", "auto_comment"):
            if row.get(field, "").lower() not in {"", "true", "false", "1", "0", "yes", "no"}:
                errors.append({"row": i, "field": field, "error": "Expected true or false"})
        maximum = row.get("max_findings_before_block", "")
        if maximum and (not maximum.isdigit() or len(maximum) > 9):
            errors.append({"row": i, "field": "max_findings_before_block", "error": "Expected a non-negative integer up to 999999999"})
        if len(name) > 200:
            errors.append({"row": i, "field": "name", "error": "Name exceeds 200 characters"})

        # Git: repo_url required
        if source_type == "git":
            repo_url = row.get("repo_url", "").strip()
            if not repo_url:
                errors.append({"row": i, "field": "repo_url", "error": "repo_url is required for git source type"})

        # Local: zip_filename must match uploaded file
        if source_type == "local":
            zip_fn = row.get("zip_filename", "").strip()
            if "/" in zip_fn or "\\" in zip_fn:
                errors.append({"row": i, "field": "zip_filename", "error": "Expected a plain ZIP filename"})
            if not zip_fn:
                errors.append({"row": i, "field": "zip_filename", "error": "zip_filename is required for local source type"})
            elif zip_fn not in zip_filenames:
                errors.append({"row": i, "field": "zip_filename", "error": f"ZIP file '{zip_fn}' not found in uploaded files"})

        # Platform validation
        platform = row.get("git_platform", "bitbucket")
        if platform not in VALID_PLATFORMS:
            errors.append({"row": i, "field": "git_platform", "error": f"Invalid platform '{platform}'. Must be: {', '.join(VALID_PLATFORMS)}"})

        # Severity validation (empty = no gate)
        severity = row.get("severity_threshold", "").strip()
        if severity and severity not in VALID_SEVERITIES:
            errors.append({"row": i, "field": "severity_threshold", "error": f"Invalid severity '{severity}'. Must be: {', '.join(VALID_SEVERITIES)}"})

    return errors


def get_staging_dir(upload_id: str) -> str:
    """Get staging directory for a batch upload.

    CWE-22: Validates upload_id is a UUID and resolved path stays within staging base.
    """
    # Validate upload_id is a valid UUID to prevent path traversal
    try:
        uuid.UUID(upload_id)
    except ValueError:
        raise ValueError(f"Invalid upload_id format: {upload_id}")

    base = os.path.abspath(config.WORKSPACE_BASE_DIR)
    staging_base = os.path.join(base, "_staging")
    result = os.path.normpath(os.path.join(staging_base, upload_id))
    if not result.startswith(staging_base + os.sep):
        raise ValueError("Invalid staging path")
    return result


def create_staging(zip_files: list) -> str:
    """Save uploaded ZIP files to staging directory. Returns upload_id."""
    upload_id = str(uuid.uuid4())
    staging_dir = get_staging_dir(upload_id)
    os.makedirs(staging_dir, exist_ok=True)

    for zf in zip_files:
        # CWE-22: Sanitize filename to prevent path traversal
        safe_name = os.path.basename(zf.filename) if zf.filename else f"{uuid.uuid4()}.zip"
        dest = os.path.join(staging_dir, safe_name)
        with open(dest, "wb") as f:
            shutil.copyfileobj(zf.file, f)

    # Write timestamp marker for TTL cleanup
    marker = os.path.join(staging_dir, ".staging_created")
    with open(marker, "w") as f:
        f.write(datetime.utcnow().isoformat())

    return upload_id


def execute_batch_import(
    upload_id: str,
    rows: list[dict],
    user,  # User ORM object (for audit_logger + ProjectMember)
    db: Session,
) -> dict:
    """Execute batch project creation from validated CSV rows.

    Returns: {created: [{name, id}], failed: [{row, name, error}]}
    """
    staging_dir = get_staging_dir(upload_id)
    created = []
    failed = []
    requested_names = {
        row.get("name", "").strip()
        for row in rows
        if row.get("name", "").strip()
    }
    existing_names = set()
    if requested_names:
        existing_names = {
            name
            for (name,) in db.query(Project.name)
            .filter(Project.name.in_(requested_names))
            .all()
        }
    new_project_count = len(requested_names - existing_names)
    check_platform_project_limit(
        db,
        requested_new=new_project_count,
        context={"entry_point": "batch_project_import"},
    )

    for i, row in enumerate(rows, start=1):
        name = row.get("name", "").strip()
        workspace = None
        try:
            # 1. Create Project
            project = Project(
                name=name,
                project_type="source",
                repo_url=row.get("repo_url", "").strip() or None,
                language=row.get("language", "").strip() or None,
                framework=row.get("framework", "").strip() or None,
                git_platform=row.get("git_platform", "bitbucket"),
            )

            # 2. Handle local source: extract ZIP
            if row.get("source_type") == "local":
                zip_fn = row.get("zip_filename", "").strip()
                zip_path = os.path.join(staging_dir, zip_fn)
                if os.path.exists(zip_path):
                    workspace = get_persistent_workspace("import-" + upload_id + "-" + str(i))
                    with zipfile.ZipFile(zip_path, "r") as zf:
                        extract_zip_safely(zf, workspace)
                    project.local_path = workspace
                else:
                    raise FileNotFoundError(f"ZIP file not found: {zip_fn}")

            db.add(project)
            db.flush()  # get project.id

            # 3. Create ScanPolicy
            enable_sca_raw = row.get("enable_sca", "").strip()
            enable_sca_val = None  # null = platform default
            if enable_sca_raw.lower() in ("true", "1", "yes"):
                enable_sca_val = True
            elif enable_sca_raw.lower() in ("false", "0", "no"):
                enable_sca_val = False

            branch_include_raw = row.get("branch_include", "").strip() or row.get("branch", "").strip()
            branch_exclude_raw = row.get("branch_exclude", "").strip()
            branch_include_json = json.dumps([b.strip() for b in branch_include_raw.split(",") if b.strip()]) if branch_include_raw else None
            branch_exclude_json = json.dumps([b.strip() for b in branch_exclude_raw.split(",") if b.strip()]) if branch_exclude_raw else None

            severity_raw = row.get("severity_threshold", "").strip()
            severity_val = severity_raw if severity_raw in VALID_SEVERITIES else None

            auto_comment_raw = row.get("auto_comment", "").strip().lower()
            auto_comment_val = auto_comment_raw not in ("false", "0", "no")

            max_findings_raw = row.get("max_findings_before_block", "").strip()
            max_findings_val = int(max_findings_raw) if max_findings_raw.isdigit() else None

            policy = ScanPolicy(
                project_id=project.id,
                severity_threshold=severity_val,
                enable_sca=enable_sca_val,
                enable_sca_denoise=row.get("enable_sca_denoise", "").lower() in ("true", "1", "yes"),
                branch_include=branch_include_json,
                branch_exclude=branch_exclude_json,
                auto_comment=auto_comment_val,
                max_findings_before_block=max_findings_val,
            )
            db.add(policy)

            # 4. Add user as owner
            member = ProjectMember(project_id=project.id, user_id=user.id, role="owner")
            db.add(member)

            # 5. Handle group assignment
            group_name = row.get("group_name", "").strip()
            if group_name:
                group = db.query(ProjectGroup).filter(ProjectGroup.name == group_name).first()
                if not group:
                    group = ProjectGroup(name=group_name)
                    db.add(group)
                    db.flush()
                mapping = ProjectGroupMapping(group_id=group.id, project_id=project.id)
                db.add(mapping)

            db.commit()

            # Audit log
            from backend.core.audit import audit_logger
            audit_logger.log(
                action="project.batch_create",
                user=user,
                resource_type="project",
                resource_id=str(project.id),
                details={"name": name, "source": "csv_import"},
            )

            created.append({"row": i, "name": name, "id": project.id})

        except Exception as e:
            db.rollback()
            if workspace:
                shutil.rmtree(workspace, ignore_errors=True)
            logger.warning(f"Batch import row {i} ({name}) failed: {e}")
            failed.append({"row": i, "name": name, "error": str(e)})

    # Cleanup staging
    cleanup_staging(upload_id)

    return {"created": created, "failed": failed}


def cleanup_staging(upload_id: str):
    """Remove staging directory for an upload."""
    staging_dir = get_staging_dir(upload_id)
    if os.path.isdir(staging_dir):
        shutil.rmtree(staging_dir, ignore_errors=True)
        logger.info(f"Cleaned staging: {upload_id}")


def cleanup_expired_staging():
    """Remove staging directories older than batch_upload_ttl."""
    base = os.path.abspath(config.WORKSPACE_BASE_DIR)
    staging_base = os.path.join(base, "_staging")
    if not os.path.isdir(staging_base):
        return

    ttl = int(get_setting("batch_upload_ttl", "1800"))
    now = datetime.utcnow()
    cleaned = 0

    for name in os.listdir(staging_base):
        path = os.path.join(staging_base, name)
        if not os.path.isdir(path):
            continue
        marker = os.path.join(path, ".staging_created")
        try:
            if os.path.exists(marker):
                with open(marker) as f:
                    created = datetime.fromisoformat(f.read().strip())
                if (now - created).total_seconds() > ttl:
                    shutil.rmtree(path, ignore_errors=True)
                    cleaned += 1
        except Exception as e:
            logger.warning(f"Error checking staging {name}: {e}")

    if cleaned:
        logger.info(f"Cleaned {cleaned} expired staging directories")
