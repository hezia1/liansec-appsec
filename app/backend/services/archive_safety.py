"""Safe archive extraction helpers."""

import os
import shutil
import zipfile
from pathlib import Path


class UnsafeArchivePath(ValueError):
    """Raised when an archive member path is unsafe."""


def reject_null_byte(value: str | None, label: str = "path") -> None:
    if value and "\x00" in value:
        raise UnsafeArchivePath(f"{label} contains embedded null byte")


def safe_join(base_dir: str | Path, relative_path: str) -> str:
    """Join a relative archive path under base_dir with traversal/NUL guards."""
    reject_null_byte(relative_path, "archive path")
    if os.path.isabs(relative_path):
        raise UnsafeArchivePath("Archive contains absolute path")

    base = os.path.abspath(str(base_dir))
    destination = os.path.abspath(os.path.join(base, relative_path))
    if destination == base or not destination.startswith(base + os.sep):
        raise UnsafeArchivePath("Archive contains path traversal entry")
    return destination


def extract_zip_safely(zf: zipfile.ZipFile, destination_dir: str | Path) -> None:
    """Extract a ZIP archive while rejecting traversal and NUL-byte paths."""
    for member in zf.infolist():
        destination = safe_join(destination_dir, member.filename)
        if member.is_dir():
            os.makedirs(destination, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        with zf.open(member, "r") as src, open(destination, "wb") as out:
            shutil.copyfileobj(src, out)
