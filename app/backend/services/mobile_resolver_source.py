"""Source staging helpers for mobile resolver containers."""

from __future__ import annotations

import shutil
from pathlib import Path

_CREDENTIAL_FILENAMES = {
    ".netrc",
    "_netrc",
    ".ohpmrc",
    ".npmrc",
    ".yarnrc",
    ".pypirc",
    ".git-credentials",
    ".gitconfig",
}
_CREDENTIAL_DIRNAMES = {
    ".git",
}

def _ignore_credentials(directory: str, names: list[str]) -> set[str]:
    ignored = set()
    directory_path = Path(directory)
    for name in names:
        if name in _CREDENTIAL_FILENAMES or name in _CREDENTIAL_DIRNAMES:
            ignored.add(name)
            continue
        if len(directory_path.parts) >= 1:
            parent_name = directory_path.parts[-1]
            if parent_name == ".cargo" and name.startswith("credentials"):
                ignored.add(name)
    return ignored


def _paths_overlap(left: Path, right: Path) -> bool:
    return left == right or left in right.parents or right in left.parents


def stage_mobile_resolver_source(
    source_dir: str | Path,
    staging_dir: str | Path,
) -> Path:
    source = Path(source_dir)
    staging = Path(staging_dir)
    if _paths_overlap(source.resolve(), staging.resolve()):
        raise RuntimeError("source and staging directories must not overlap")
    if staging.exists():
        shutil.rmtree(staging)
    shutil.copytree(
        source,
        staging,
        ignore=_ignore_credentials,
        symlinks=True,
        ignore_dangling_symlinks=True,
    )
    return staging
