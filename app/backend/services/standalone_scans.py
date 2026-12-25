"""Isolated source storage and access checks for scans without a project."""
from pathlib import Path
from shutil import copytree, rmtree
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import and_

from backend.core.config import config
from backend.core.module_permissions import has_module_access, has_module_admin
from backend.db.models import ScanTask


def _source_root(source_key: str) -> Path:
    workspace_root = Path(config.WORKSPACE_BASE_DIR).resolve()
    return workspace_root.parent / "standalone_scan_sources" / str(UUID(source_key))


def new_source() -> tuple[str, Path]:
    source_key = str(uuid4())
    source = _source_root(source_key) / "source"
    source.mkdir(parents=True)
    return source_key, source


def remove_source(source_key: str) -> None:
    rmtree(_source_root(source_key), ignore_errors=True)


def source_path(source_key: str) -> Path:
    return _source_root(source_key) / "source"


def prepare_workspace(source_key: str, scan_id: int) -> str:
    source = source_path(source_key)
    workspace = _source_root(source_key) / "runs" / str(scan_id)
    copytree(source, workspace, dirs_exist_ok=True)
    return str(workspace)


def remove_scan_workspace(source_key: str, scan_id: int) -> None:
    rmtree(_source_root(source_key) / "runs" / str(scan_id), ignore_errors=True)


def visible_standalone(db, user):
    conditions = [ScanTask.project_id.is_(None), ScanTask.standalone_source.is_not(None)]
    if not has_module_admin(db, user, "scans"):
        conditions.append(ScanTask.standalone_owner_id == user.id)
    return and_(*conditions)


def require_standalone_access(db, user, task: ScanTask) -> None:
    if (
        not task.standalone_source or user is None
        or not has_module_access(db, user, "scans")
        or (task.standalone_owner_id != user.id and not has_module_admin(db, user, "scans"))
    ):
        raise HTTPException(403, "No access to this standalone scan")
