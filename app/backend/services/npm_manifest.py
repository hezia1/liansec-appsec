"""Read unresolved npm dependency declarations without running a package manager."""

import json
import re
from pathlib import Path
from urllib.parse import quote, unquote


MANIFEST = "package.json"
MANIFEST_RESOLVER = "npm_manifest"
LOCKFILES = ("npm-shrinkwrap.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
DEPENDENCY_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
PACKAGE_NAME = re.compile(r"(?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+", re.IGNORECASE | re.ASCII)
REGISTRY_SELECTOR = re.compile(
    r"[vV]?(?:\d|[xX*])[0-9a-zA-Z .|+<>=~^*\-]*"
    r"|[<>=~^][0-9a-zA-Z .|+<>=~^*\-]+"
    r"|[a-zA-Z][a-zA-Z0-9._-]{0,63}"
)
BOM_REF_PREFIX = "liansec:npm-manifest:"


def collect_npm_declarations(workspace, components):
    root = Path(workspace)
    lockfiles = (root / name for name in LOCKFILES)
    if any(lockfile.is_file() or lockfile.is_symlink() for lockfile in lockfiles):
        return {}
    manifest = root / MANIFEST
    try:
        if manifest.is_symlink() or not manifest.is_file():
            return {}
        with manifest.open("rb") as stream:
            source = stream.read(1024 * 1024 + 1)
        if len(source) > 1024 * 1024:
            return {}
        document = json.loads(source.decode("utf-8-sig"))
    except (OSError, UnicodeError, ValueError, RecursionError):
        return {}
    if not isinstance(document, dict):
        return {}

    # A catalogued npm package already represents this name. Decode after
    # separating its version so a percent-encoded scope is kept intact.
    covered = set()
    for component in components:
        purl = component.purl or ""
        if purl.startswith("pkg:npm/"):
            package = purl.removeprefix("pkg:npm/").split("?", 1)[0].split("#", 1)[0]
            name, _, _ = package.rpartition("@")
            covered.add(unquote(name or package).lower())

    declarations = {}
    for section in DEPENDENCY_SECTIONS:
        dependencies = document.get(section)
        if not isinstance(dependencies, dict):
            continue
        for name, requirement in dependencies.items():
            if len(name) > 214 or not PACKAGE_NAME.fullmatch(name) or name.lower() in covered:
                continue
            if not isinstance(requirement, str):
                continue
            selector = requirement.strip() or "*"
            # Preserve registry ranges and tags. Keep remote URLs, local
            # paths, aliases and credentials out of stored reports.
            is_registry = len(selector) <= 128 and bool(REGISTRY_SELECTOR.fullmatch(selector))
            declaration = declarations.setdefault(name, {"file": MANIFEST, "requirements": {}})
            declaration["requirements"][section] = selector if is_registry else ""
    return declarations


def cyclonedx_declaration(name, declaration):
    requirements = declaration["requirements"]
    properties = [{"name": "liansec:npm_manifest", "value": declaration["file"]}]
    properties.extend(
        {"name": "liansec:npm_manifest:" + section, "value": requirement or "unresolved-source"}
        for section, requirement in requirements.items()
    )
    result = {
        "bom-ref": BOM_REF_PREFIX + name,
        "name": name,
        "type": "library",
        "properties": properties,
    }
    if all(requirements.values()):
        result["purl"] = "pkg:npm/" + quote(name, safe="/")
    return result
