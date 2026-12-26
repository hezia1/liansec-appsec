"""SBOM generation, storage, and query service."""

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import asdict, is_dataclass
from datetime import datetime
import ipaddress
import json
import logging
import os
import re
import subprocess
import tempfile
from typing import Any
from urllib.parse import quote, unquote, urlparse
import xml.etree.ElementTree as ET

from sqlalchemy import and_, case, exists, func, or_, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.core.config import get_bool_setting as _setting_bool
from backend.core.config import get_setting
from backend.services.result_integrity import json_object, package_identity, severity_order
from backend.db.models import (
    DependencyEdge,
    ProjectSBOM,
    SBOMComponent,
    SCAVulnerability,
    SystemSetting,
)
from backend.services.dependency_graph_extractor import (
    extract_dependency_graph,
)
from backend.services.dependency_parser import (
    _dedupe_tree_edges,
    build_dependency_edges,
    serialize_resolver_warnings,
    tree_edges_from_mobile_edges,
)
from backend.services.dependency_relation import (
    build_component_relation_lookup,
    component_relation_for,
    coverage_ratio,
    normalize_purl_for_relation,
    relation_counts_for_components,
)
from backend.services.mobile_dependency_parser import MobileSBOMResult
from backend.services.mobile_resolution_report import (
    InvalidMobileResolutionReport,
    mobile_report_to_result,
)
from backend.services.mobile_resolver_orchestrator import (
    DockerCliMobileResolverClient,
    MobileResolverDockerConfig,
    MobileResolverOrchestrator,
)
from backend.services.mobile_resolver_policy import build_mobile_resolver_policy
from backend.services.npm_manifest import (
    BOM_REF_PREFIX as NPM_MANIFEST_BOM_REF_PREFIX,
    MANIFEST_RESOLVER,
    collect_npm_declarations,
    cyclonedx_declaration,
)
from backend.services.package_credential_resolver import (
    PackageCredentialContext,
    redact_package_secret_payload,
    redact_package_secret_text,
)
from backend.services.sca_license_semantics import (
    cyclonedx_licenses_from_entries,
    get_license_budgets,
    project_cyclonedx_licenses,
    project_license_values,
)
from backend.services.vuln_id_extraction import extract_grype_ids
from backend.services.inventory_evidence import (
    before_reviewed_start, declaration_edges, projected_components,
)

logger = logging.getLogger(__name__)

_MAVEN_CENTRAL = "https://repo1.maven.org/maven2"


def _threshold_float(key: str, default: str) -> float:
    """Read a float setting with a safe fallback."""
    try:
        return float(get_setting(key, default))
    except (TypeError, ValueError):
        return float(default)


def _setting_int(key: str, default: int) -> int:
    """Read an integer setting with a safe fallback."""
    try:
        return int(get_setting(key, str(default)))
    except (TypeError, ValueError):
        return default


def _diagnostics_to_jsonable(diagnostics):
    """Convert extractor diagnostics to JSON-serializable values."""
    if diagnostics is None:
        return []
    if is_dataclass(diagnostics):
        return _diagnostics_to_jsonable(asdict(diagnostics))
    if isinstance(diagnostics, Mapping):
        return {
            str(key): _diagnostics_to_jsonable(value)
            for key, value in diagnostics.items()
        }
    if isinstance(diagnostics, (list, tuple, set)):
        return [_diagnostics_to_jsonable(item) for item in diagnostics]
    if isinstance(diagnostics, (str, int, float, bool)) or diagnostics is None:
        return diagnostics
    if hasattr(diagnostics, "__dict__"):
        return {
            str(key): _diagnostics_to_jsonable(value)
            for key, value in vars(diagnostics).items()
            if not key.startswith("_")
        }
    return str(diagnostics)


def _build_sca_diagnostics(
    syft=None,
    license_enrichment=None,
    dependency_graph=None,
    grype=None,
    package_credentials=None,
    mobile_sbom=None,
    mobile_resolver=None,
    java_references=None,
    npm_references=None,
    python_references=None,
    go_references=None,
    rust_references=None,
    package_install_evidence=None,
    npm_usage=None,
    callsite_evidence=None,
) -> dict:
    """Build the persisted SCA diagnostics envelope."""
    return {
        "java_references": java_references,
        "npm_references": npm_references,
        "npm_declarations": {},
        "npm_usage": npm_usage or {},
        "python_references": python_references,
        "go_references": go_references,
        "rust_references": rust_references,
        "package_install_evidence": package_install_evidence,
        "callsite_evidence": callsite_evidence,
        "syft": _diagnostics_to_jsonable(syft),
        "mobile_sbom": _diagnostics_to_jsonable(mobile_sbom),
        "mobile_resolver": _diagnostics_to_jsonable(mobile_resolver),
        "license_enrichment": _diagnostics_to_jsonable(license_enrichment),
        "dependency_graph": _diagnostics_to_jsonable(dependency_graph),
        "grype": _diagnostics_to_jsonable(grype),
        "grype_ingest": {},
        "package_credentials": _diagnostics_to_jsonable(package_credentials),
    }


def component_references(diagnostics, purl):
    """Select only the source evidence for this component's ecosystem."""
    prefix = (purl or "").partition("/")[0]
    key = {"pkg:npm": "npm_references", "pkg:pypi": "python_references", "pkg:maven": "java_references",
           "pkg:golang": "go_references", "pkg:cargo": "rust_references"}.get(prefix)
    return diagnostics.get(key) or {}


def _load_sca_diagnostics(sbom: ProjectSBOM | None) -> dict:
    """Load persisted SCA diagnostics while preserving the section shape."""
    diagnostics = _build_sca_diagnostics()
    if sbom is None or not sbom.sca_diagnostics:
        return diagnostics
    try:
        existing = json.loads(sbom.sca_diagnostics)
    except (json.JSONDecodeError, TypeError):
        return diagnostics
    if not isinstance(existing, dict):
        return diagnostics
    for key in diagnostics:
        if key in existing:
            diagnostics[key] = _diagnostics_to_jsonable(existing[key])
    return diagnostics


def get_package_install_evidence(sbom: ProjectSBOM) -> dict:
    records = _load_sca_diagnostics(sbom).get("package_install_evidence")
    return records if isinstance(records, dict) else {}


def get_npm_declarations(sbom: ProjectSBOM) -> dict:
    records = _load_sca_diagnostics(sbom).get("npm_declarations")
    return records if isinstance(records, dict) else {}


def get_workspace_source_evidence(sbom: ProjectSBOM) -> dict:
    """Expose member-scoped import evidence for the scanned component version."""
    diagnostics = _load_sca_diagnostics(sbom)
    result = {}
    for ecosystem in ("npm", "python"):
        evidence = diagnostics.get(f"{ecosystem}_references")
        if not isinstance(evidence, dict) or not isinstance(evidence.get("packages"), dict):
            continue
        sites = evidence.get("uses")
        for purl, package in evidence["packages"].items():
            if not isinstance(package, dict) or not package.get("workspaces"):
                continue
            result[purl] = {
                "sbom_id": sbom.id, "status": evidence.get("status", "historical"),
                f"{ecosystem}_lock": package, "uses": sites.get(purl, []) if isinstance(sites, dict) else [],
            }
            if ecosystem == "npm" and "syntaxes" in evidence:
                result[purl]["npm_syntaxes"] = evidence["syntaxes"]
    return result


def _grype_diagnostic_error(diagnostic: Mapping | None) -> str | None:
    """Return an explicit Grype failure message from persisted diagnostics."""
    if not isinstance(diagnostic, Mapping):
        return None
    timeout = diagnostic.get("timeout")
    if diagnostic.get("timed_out"):
        return f"Grype timed out after {timeout}s"
    if diagnostic.get("failed"):
        tail = str(diagnostic.get("stderr_tail") or "").strip()
        if tail:
            return f"Grype scan failed: {tail[:300]}"
        return "Grype scan failed"
    return_code = diagnostic.get("return_code")
    if return_code not in (None, 0):
        tail = str(diagnostic.get("stderr_tail") or "").strip()
        if tail:
            return f"Grype exited {return_code}: {tail[:300]}"
        return f"Grype exited {return_code}"
    return None


def _component_ecosystem_counts(components: list[dict]) -> dict[str, int]:
    """Count components by package-url ecosystem."""
    counts: dict[str, int] = {}
    for component in components:
        purl = component.get("purl") or ""
        ecosystem = "unknown"
        if purl.startswith("pkg:"):
            ecosystem = purl[4:].split("/", 1)[0] or "unknown"
        counts[ecosystem] = counts.get(ecosystem, 0) + 1
    return counts


def _is_mobile_component(component: Mapping) -> bool:
    """Return whether a CycloneDX component came from mobile augmentation."""
    mobile_ecosystems = {"swiftpm", "cocoapods", "carthage", "ohpm"}
    properties = component.get("properties")
    if isinstance(properties, list):
        for prop in properties:
            if not isinstance(prop, Mapping):
                continue
            if prop.get("name") != "liansec:mobile_ecosystem":
                continue
            if str(prop.get("value") or "") in mobile_ecosystems:
                return True

    purl = str(component.get("purl") or "")
    return purl.startswith((
        "pkg:swift/",
        "pkg:cocoapods/",
        "pkg:generic/ohpm/",
        "pkg:generic/ohpm-local/",
        "pkg:generic/carthage/",
    ))


def _component_value(component, key: str, default=None):
    """Read a field from CycloneDX dicts or graph component objects."""
    if isinstance(component, Mapping):
        return component.get(key, default)
    return getattr(component, key, default)


def _parse_maven_purl(purl: str) -> tuple[str, str, str] | None:
    """Return group, artifact, version from a Maven package-url."""
    if not purl:
        return None
    stripped = str(purl).split("?", 1)[0].split("#", 1)[0]
    if not stripped.startswith("pkg:maven/"):
        return None
    rest = unquote(stripped[len("pkg:maven/"):])
    if "/" not in rest:
        return None
    if "@" in rest:
        name, _, version = rest.rpartition("@")
    else:
        name = rest
        version = ""
    group, artifact = name.rsplit("/", 1)
    if not group or not artifact:
        return None
    return group, artifact, version


def _strip_purl_reference(purl: str | None) -> str:
    if not purl:
        return ""
    return str(purl).split("?", 1)[0].split("#", 1)[0]


def _lower_version(version: str | None) -> str:
    return str(version or "").strip().lower()


def _component_name_variants(name: str | None, purl: str | None) -> set[str]:
    """Return package-name aliases used by Syft/Grype for the same component."""
    raw = str(name or "").strip()
    variants = {raw}
    if raw and (not purl or str(purl).startswith("pkg:pypi/")):
        variants.add(re.sub(r"[-_.]+", "-", raw).lower())
    parsed = _parse_maven_purl(purl or "")
    if parsed:
        group, artifact, _version = parsed
        variants.update({f"{group}/{artifact}", f"{group}:{artifact}", artifact})
    return {v for v in variants if v}


def _maven_version_lookup_candidates(version: str) -> list[str]:
    """Return exact Maven version plus narrowly scoped case fallbacks."""
    exact = str(version or "").strip()
    if not exact:
        return []

    candidates = [exact]
    lowered = exact.lower()
    if lowered.endswith(".final") and not exact.endswith(".Final"):
        candidates.append(f"{exact[:-6]}.Final")
    return candidates


def _is_dynamic_java_version(version: str) -> bool:
    """Return True for Maven versions that cannot form a stable POM URL."""
    text = str(version or "").strip()
    if not text:
        return True
    lowered = text.lower()
    if lowered in {
        "latest",
        "release",
        "latest.integration",
        "latest.release",
    }:
        return True
    if text == "+" or text.endswith(".+") or text.endswith(":+"):
        return True
    dynamic_tokens = ("[", "]", "(", ")", "{", "}", "$")
    return any(token in text for token in dynamic_tokens)


def _has_concrete_java_version(component) -> bool:
    """Return whether a Maven component has a stable version for POM lookup."""
    purl = _component_value(component, "purl", "") or ""
    parsed = _parse_maven_purl(purl)
    if parsed is None:
        return False
    _group, _artifact, version = parsed
    if bool(_component_value(component, "version_is_dynamic", False)):
        return False
    component_version = _component_value(component, "version", None)
    if component_version:
        version = str(component_version)
    return not _is_dynamic_java_version(version)


def _java_license_skip_summary(components) -> dict:
    """Count Maven license lookups skipped because version evidence is weak."""
    summary = {
        "skipped_missing_version_count": 0,
        "skipped_dynamic_version_count": 0,
    }
    for component in components or []:
        if (
            _component_value(component, "licenses")
            or _component_value(component, "license")
        ):
            continue
        purl = _component_value(component, "purl", "") or ""
        parsed = _parse_maven_purl(purl)
        if parsed is None:
            continue
        _group, _artifact, purl_version = parsed
        version = _component_value(component, "version", None) or purl_version
        if not str(version or "").strip():
            summary["skipped_missing_version_count"] += 1
        else:
            version_is_dynamic = bool(
                _component_value(component, "version_is_dynamic", False)
            )
            if version_is_dynamic or _is_dynamic_java_version(str(version)):
                summary["skipped_dynamic_version_count"] += 1
    return summary


def _merge_java_license_resolver_diagnostics(
    license_enrichment: Mapping | None,
    skip_summary: Mapping | None,
) -> dict:
    """Merge Java license diagnostics into the license enrichment section."""
    merged = dict(_diagnostics_to_jsonable(license_enrichment) or {})
    counts = dict(_diagnostics_to_jsonable(skip_summary) or {})
    if not counts:
        return merged
    if all(
        isinstance(value, int) and value == 0
        for value in counts.values()
    ):
        return merged
    java_resolver = dict(merged.get("java_resolver") or {})
    for key, value in counts.items():
        if isinstance(value, int):
            java_resolver[key] = int(java_resolver.get(key, 0) or 0) + value
        else:
            java_resolver[key] = value
    if java_resolver:
        merged["java_resolver"] = java_resolver
    return merged


def _safe_maven_repo_base(url: str) -> str | None:
    """Return a credential-free Maven repository base URL when safe to try."""
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    if parsed.username or parsed.password:
        return None
    host = parsed.hostname or ""
    if host.lower() in {"localhost", "127.0.0.1", "::1"}:
        return None
    try:
        host_ip = ipaddress.ip_address(host)
    except ValueError:
        host_ip = None
    if host_ip and (
        host_ip.is_private
        or host_ip.is_loopback
        or host_ip.is_link_local
        or host_ip.is_reserved
    ):
        return None
    path = parsed.path.rstrip("/")
    suffixes = (
        "/maven2",
        "/repository/maven-public",
        "/repository/maven-releases",
    )
    for suffix in suffixes:
        marker = path.find(suffix)
        if marker >= 0:
            path = path[: marker + len(suffix)]
            break
    return (
        parsed._replace(path=path, params="", query="", fragment="")
        .geturl()
        .rstrip("/")
    )


def _component_maven_repo_candidates(component) -> list[str]:
    """Extract customer repo URLs from resolver/source metadata."""
    urls = []
    keys = (
        "repository_url",
        "repo_url",
        "maven_repo_url",
        "source_url",
    )
    for key in keys:
        value = _component_value(component, key)
        if isinstance(value, str):
            urls.append(value)

    for container_key in (
        "resolver_diagnostics",
        "resolver_metadata",
        "metadata",
    ):
        container = _component_value(component, container_key)
        if not isinstance(container, Mapping):
            continue
        for key in (*keys, "repositories", "repo_urls", "source_urls"):
            value = container.get(key)
            if isinstance(value, str):
                urls.append(value)
            elif isinstance(value, list):
                urls.extend(item for item in value if isinstance(item, str))

    candidates = []
    seen = set()
    for url in urls:
        candidate = _safe_maven_repo_base(url)
        if candidate and candidate not in seen:
            seen.add(candidate)
            candidates.append(candidate)
    return candidates


def _maven_credentials_from_context(
    package_credentials: PackageCredentialContext,
) -> list[dict]:
    """Convert package credential context into maven_credentials shape."""
    creds: list[dict] = []
    for credential in package_credentials.credentials:
        if credential.ecosystem != "maven":
            continue
        creds.append({
            "url": credential.registry_url,
            "username": credential.username or "",
            "password": credential.secret,
            "source": credential.source,
            "source_file": credential.source_file,
            "label": credential.scope or "",
            "auth_type": credential.auth_type,
        })
    return creds


def _fetch_maven_pom_with_resolver(
    component_or_purl,
    package_credentials: PackageCredentialContext | None = None,
) -> bytes | None:
    """Fetch a Maven POM using resolver/source repos before Maven Central."""
    if isinstance(component_or_purl, str):
        component = {"purl": component_or_purl}
        purl = component_or_purl
    else:
        component = component_or_purl
        purl = _component_value(component_or_purl, "purl", "") or ""
    if not _has_concrete_java_version(component):
        return None
    parsed = _parse_maven_purl(purl)
    if parsed is None:
        return None
    group, artifact, version = parsed
    component_version = _component_value(component, "version", None)
    if component_version:
        version = str(component_version)

    repos = _component_maven_repo_candidates(component)
    if _MAVEN_CENTRAL not in repos:
        repos.append(_MAVEN_CENTRAL)

    from backend.services.maven_credentials import (
        get_maven_credentials,
        urlopen_with_auth,
    )

    creds = (
        _maven_credentials_from_context(package_credentials)
        if package_credentials is not None
        else get_maven_credentials()
    )
    timeout = _threshold_float("sca_license_lookup_timeout", "5")
    group_path = "/".join(quote(part, safe="") for part in group.split("."))
    artifact_quoted = quote(artifact, safe="")
    for repo in repos:
        for version_candidate in _maven_version_lookup_candidates(version):
            version_quoted = quote(version_candidate, safe="")
            url = (
                f"{repo}/{group_path}/{artifact_quoted}/{version_quoted}/"
                f"{artifact_quoted}-{version_quoted}.pom"
            )
            body = urlopen_with_auth(url, timeout=timeout, creds=creds)
            if body:
                return body
    return None


def _maven_pom_findtext(root, ns: str, path: str) -> str:
    value = root.findtext(path.format(ns=ns), "")
    return value.strip() if value else ""


def _extract_maven_license_from_pom(
    pom_xml: bytes,
    package_credentials: PackageCredentialContext | None = None,
    depth: int = 0,
) -> str | None:
    """Extract and normalize Maven POM license, following parent POMs."""
    if depth > 3:
        return None
    from backend.services.license_classifier import normalize_license

    try:
        root = ET.fromstring(pom_xml)
    except ET.ParseError:
        return None

    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}", 1)[0] + "}"

    licenses_el = root.find(f"{ns}licenses")
    if licenses_el is not None:
        for license_el in licenses_el.findall(f"{ns}license"):
            name = license_el.findtext(f"{ns}name", "")
            if name and name.strip():
                return normalize_license(name.strip())

    parent_el = root.find(f"{ns}parent")
    if parent_el is None:
        return None

    group = _maven_pom_findtext(parent_el, ns, "{ns}groupId")
    artifact = _maven_pom_findtext(parent_el, ns, "{ns}artifactId")
    version = _maven_pom_findtext(parent_el, ns, "{ns}version")
    if not group or not artifact or not version:
        return None

    parent_purl = f"pkg:maven/{group}/{artifact}@{version}"
    parent_xml = _fetch_maven_pom_with_resolver(
        parent_purl,
        package_credentials=package_credentials,
    )
    if not parent_xml:
        return None
    return _extract_maven_license_from_pom(
        parent_xml,
        package_credentials=package_credentials,
        depth=depth + 1,
    )


def _diagnostic_bool(value) -> bool:
    """Coerce bool-like diagnostic values after bounded sanitization."""
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    return text in {"1", "true", "yes", "on"}


def _diagnostic_int(value):
    """Coerce int-like diagnostic values after bounded sanitization."""
    if isinstance(value, bool) or value is None:
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


def _normalize_java_resolver_stage(stage: Mapping) -> dict:
    """Return a stable Java resolver stage summary."""
    normalized = _diagnostics_to_jsonable(stage)
    if not isinstance(normalized, dict):
        return {}
    if "success" in normalized:
        normalized["success"] = _diagnostic_bool(normalized["success"])
    if "duration_ms" in normalized:
        normalized["duration_ms"] = _diagnostic_int(normalized["duration_ms"])
    return normalized


def _java_resolver_stage_key(stage: Mapping) -> tuple:
    """Return the stable semantic identity for a Java resolver stage."""
    return tuple(
        (field, stage.get(field))
        for field in (
            "resolver",
            "stage",
            "task",
            "module",
            "configuration",
            "partial_reason",
            "success",
        )
    )


def _java_resolver_summary_from_extractors(extractors: list) -> dict | None:
    """Build a compact Java resolver summary from extractor details."""
    summary: dict = {
        "enabled": None,
        "project_type": None,
        "profile": {},
        "stages": [],
        "degraded_to_static": False,
    }
    seen = False
    seen_stages: set[tuple] = set()

    for extractor in extractors:
        if not isinstance(extractor, Mapping):
            continue
        details = extractor.get("details")
        if not isinstance(details, Mapping):
            continue
        java_resolver = details.get("java_resolver")
        if not isinstance(java_resolver, Mapping):
            continue
        seen = True
        if summary["enabled"] is None:
            summary["enabled"] = bool(java_resolver.get("enabled"))
        if not summary["project_type"] and java_resolver.get("project_type"):
            summary["project_type"] = java_resolver.get("project_type")
        profile = java_resolver.get("profile")
        if isinstance(profile, Mapping) and not summary["profile"]:
            summary["profile"] = _diagnostics_to_jsonable(profile)
        stages = java_resolver.get("stages")
        if isinstance(stages, list):
            for stage in stages:
                if not isinstance(stage, Mapping):
                    continue
                normalized_stage = _normalize_java_resolver_stage(stage)
                stage_key = _java_resolver_stage_key(normalized_stage)
                if stage_key in seen_stages:
                    continue
                seen_stages.add(stage_key)
                summary["stages"].append(normalized_stage)
        summary["degraded_to_static"] = (
            summary["degraded_to_static"]
            or bool(java_resolver.get("degraded_to_static"))
        )

    if not seen:
        return None
    if summary["enabled"] is None:
        summary["enabled"] = False
    if summary["project_type"] is None:
        summary["project_type"] = "unknown"
    return summary


def _resolver_metadata_for_component(component) -> dict:
    """Return conservative resolver metadata for a stored SBOM component."""
    version = _component_value(component, "version", "") or ""
    return {
        "resolved_by": _component_value(component, "resolved_by") or "syft",
        "metadata_confidence": (
            _component_value(component, "metadata_confidence")
            or ("high" if version else "low")
        ),
        "version_source": (
            _component_value(component, "version_source")
            or ("literal" if version else "unknown")
        ),
        "version_is_dynamic": bool(
            _component_value(component, "version_is_dynamic", False)
        ),
        "resolver_warnings": serialize_resolver_warnings(
            _component_value(component, "resolver_warnings")
        ),
    }


def _internal_override_keys(name: str | None, purl: str | None) -> list[str]:
    """Stable package identity keys used to carry manual internal overrides."""
    keys: list[str] = []
    normalized_purl = normalize_purl_for_relation(purl)
    if normalized_purl:
        keys.append(f"purl:{normalized_purl}")
        keys.append(f"package:{normalized_purl.split('@', 1)[0]}")

    normalized_name = (name or "").strip().lower()
    if normalized_name:
        keys.append(f"name:{normalized_name}")

    return keys


def _load_manual_internal_overrides(
    db: Session,
    project_id: int,
    branch: str,
) -> dict[str, bool]:
    """Load manual internal overrides from the latest previous SBOM."""
    previous_sbom_id = (
        db.query(ProjectSBOM.id)
        .filter(ProjectSBOM.project_id == project_id, ProjectSBOM.branch == branch)
        .order_by(ProjectSBOM.generated_at.desc(), ProjectSBOM.id.desc())
        .limit(1)
        .scalar()
    )
    if previous_sbom_id is None:
        return {}

    overrides: dict[str, bool] = {}
    previous_components = (
        db.query(SBOMComponent)
        .filter(
            SBOMComponent.sbom_id == previous_sbom_id,
            SBOMComponent.is_internal.isnot(None),
        )
        .order_by(SBOMComponent.id.asc())
        .all()
    )
    for component in previous_components:
        for key in _internal_override_keys(component.name, component.purl):
            overrides[key] = bool(component.is_internal)

    return overrides


def _safe_load_manual_internal_overrides(
    db: Session,
    project_id: int,
    branch: str,
) -> dict[str, bool]:
    """Best-effort wrapper for carrying manual internal overrides forward."""
    try:
        return _load_manual_internal_overrides(db, project_id, branch)
    except SQLAlchemyError:
        db.rollback()
        logger.warning(
            "Skipping manual internal overrides for project=%s branch=%s",
            project_id,
            branch,
            exc_info=True,
        )
        return {}


def _refresh_db_session(db: Session, *, reason: str) -> None:
    """Refresh a possibly stale DB connection after long external commands."""
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        try:
            db.rollback()
        except Exception:
            pass
        try:
            db.expire_all()
        except Exception:
            pass
        logger.warning(
            "Refreshed stale DB session before %s",
            reason,
            exc_info=True,
        )


def _match_manual_internal_override(
    overrides: dict[str, bool],
    *,
    name: str | None,
    purl: str | None,
) -> bool | None:
    for key in _internal_override_keys(name, purl):
        if key in overrides:
            return overrides[key]
    return None


def _component_version_from_purl(purl: str | None) -> str:
    """Extract package version from purl when component metadata omits it."""
    if not purl:
        return ""
    stripped = str(purl).split("?", 1)[0].split("#", 1)[0]
    if "@" not in stripped.rsplit("/", 1)[-1]:
        return ""
    _, _, version = stripped.rpartition("@")
    return unquote(version.strip())


def _is_missing_component_version(version: str | None) -> bool:
    """Return True for empty and placeholder component versions."""
    return str(version or "").strip().lower() in {"", "unknown", "?"}


def _component_display_version(version: str | None, purl: str | None) -> str:
    """Return stored version, falling back to purl @version for placeholders."""
    if not _is_missing_component_version(version):
        return str(version).strip()
    return _component_version_from_purl(purl) or ""


def _build_dependency_graph_summary(
    *,
    graph_enabled: bool,
    components: list,
    edges: list,
    warn_threshold: float,
    fail_threshold: float,
    graph_result=None,
) -> dict:
    """Build persisted dependency graph summary for an SBOM inventory."""
    component_ids = [component.id for component in components]
    lookup = build_component_relation_lookup(edges, components)
    counts = relation_counts_for_components(components, lookup)
    coverage = coverage_ratio(counts)
    partial_reasons: list[str] = []

    def add_partial_reason(reason: str | None) -> None:
        if reason and reason not in partial_reasons:
            partial_reasons.append(reason)

    if not graph_enabled:
        status = "skipped"
        add_partial_reason(
            "dependency graph extraction disabled by setting"
        )
    elif not edges:
        status = "unavailable"
        if components:
            add_partial_reason("no dependency graph edges extracted")
    elif coverage >= warn_threshold:
        status = "complete"
    else:
        status = "partial"

    if counts["unknown"] > 0:
        add_partial_reason(
            f"{counts['unknown']} inventory components have no dependency "
            "edge evidence"
        )
    if edges and coverage < fail_threshold:
        add_partial_reason(
            f"dependency graph coverage {coverage:.1%} is below low "
            "coverage threshold"
        )

    extractors = []
    graph_component_count = 0
    if graph_result is not None:
        extractors = _diagnostics_to_jsonable(
            getattr(graph_result, "diagnostics", [])
        )
        graph_component_count = len(
            getattr(graph_result, "components", []) or []
        )
        for diagnostic in getattr(graph_result, "diagnostics", []) or []:
            add_partial_reason(getattr(diagnostic, "partial_reason", None))

    direct_count = counts["direct"]
    transitive_count = counts["transitive"]
    unknown_count = counts["unknown"]

    return {
        "components_total": len(component_ids),
        "edge_components": direct_count + transitive_count,
        "direct_count": direct_count,
        "transitive_count": transitive_count,
        "unknown_count": unknown_count,
        "coverage_ratio": coverage,
        "status": status,
        "partial_reasons": partial_reasons,
        "extractors": extractors,
        "total_components": len(component_ids),
        "coverage": coverage,
        "relation_counts": counts,
        "edge_count": len(edges),
        "graph_component_candidates": graph_component_count,
        "diagnostics": extractors,
        "java_resolver": _java_resolver_summary_from_extractors(extractors),
    }


def _apply_dependency_relations(
    db: Session,
    sbom_id: int,
    components: list[SBOMComponent],
    edges: list[DependencyEdge],
) -> None:
    """Persist conservative directness from dependency edge evidence."""
    lookup = build_component_relation_lookup(edges, components)
    direct_count = 0

    for component in components:
        is_direct = component_relation_for(component, lookup).value == "direct"
        component.is_direct = is_direct
        if is_direct:
            direct_count += 1

    logger.info(
        "is_direct updated: sbom=%d direct=%d non_direct_or_unknown=%d",
        sbom_id,
        direct_count,
        len(components) - direct_count,
    )
    db.flush()


def _component_identity_keys(
    name: str | None,
    version: str | None,
    purl: str | None,
) -> set[str]:
    """Stable identity keys for deduping SBOM components."""
    keys: set[str] = set()
    stripped_purl = _strip_purl_reference(purl)
    if stripped_purl:
        keys.add(f"purl:{stripped_purl.lower()}")
    normalized_name = str(name or "").strip().lower()
    normalized_version = str(version or "").strip().lower()
    if normalized_name:
        keys.add(f"namever:{normalized_name}@{normalized_version}")
    return keys


def _ensure_graph_components_for_grype(
    db: Session,
    sbom_id: int,
    graph_components: list,
) -> int:
    """Persist dependency-graph-only components before Grype runs."""
    if not graph_components:
        return 0

    existing_components = (
        db.query(SBOMComponent)
        .filter(SBOMComponent.sbom_id == sbom_id)
        .all()
    )
    existing_keys: set[str] = set()
    for component in existing_components:
        existing_keys.update(_component_identity_keys(
            component.name,
            component.version,
            component.purl,
        ))

    created = 0
    for component in graph_components:
        purl = _component_value(component, "purl")
        name = _component_value(component, "name") or ""
        version = _component_display_version(
            _component_value(component, "version"),
            purl,
        )
        keys = _component_identity_keys(name, version, purl)
        if not keys or existing_keys.intersection(keys):
            continue

        db.add(SBOMComponent(
            sbom_id=sbom_id,
            name=str(name),
            version=str(version) if version is not None else "",
            type=_component_value(component, "type", "library") or "library",
            purl=str(purl) if purl else None,
            is_direct=False,
            resolved_by=_component_value(component, "resolved_by"),
            metadata_confidence=_component_value(
                component,
                "metadata_confidence",
            ),
            version_source=_component_value(component, "version_source"),
            version_is_dynamic=bool(
                _component_value(component, "version_is_dynamic", False)
            ),
            resolver_warnings=serialize_resolver_warnings(
                _component_value(component, "resolver_warnings")
            ),
        ))
        existing_keys.update(keys)
        created += 1

    if created:
        db.flush()
        logger.info(
            "Ensured %d dependency graph components for Grype input sbom=%d",
            created,
            sbom_id,
        )
    return created


def _enrich_auto_created_licenses(
    components: list,
    db: Session,
    package_credentials: PackageCredentialContext | None = None,
) -> dict:
    """Enrich license for auto-created components via registry API.

    These components were created by build_dependency_edges (dep-tree-only)
    and missed the initial license enrichment pass in syft_plugin.
    Covers all ecosystems: npm, pypi, golang, cargo, maven.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    import requests

    license_lookup_timeout = _threshold_float(
        "sca_license_lookup_timeout",
        "5",
    )
    license_budgets = get_license_budgets()
    skip_summary = _java_license_skip_summary(components)

    def _fetch(comp) -> tuple:
        purl = comp.purl or ""
        try:
            stripped = purl.split("?")[0]
            remainder = stripped[4:]  # after "pkg:"
            eco_raw, rest = remainder.split("/", 1)
            rest = unquote(rest)
            if "@" in rest:
                name, _, version = rest.rpartition("@")
            else:
                name, version = rest, ""

            timeout = license_lookup_timeout
            license_values: object = []

            if eco_raw == "npm":
                enc = name.replace("/", "%2f") if "/" in name else name
                url = (
                    f"https://registry.npmjs.org/{enc}/{version}"
                    if version
                    else f"https://registry.npmjs.org/{enc}"
                )
                resp = requests.get(
                    url,
                    timeout=timeout,
                    headers={"Accept": "application/json"},
                )
                if resp.status_code == 200:
                    lic = resp.json().get("license")
                    if isinstance(lic, dict):
                        lic = lic.get("type")
                    if isinstance(lic, str):
                        license_values = [lic]

            elif eco_raw == "pypi":
                url = (
                    f"https://pypi.org/pypi/{name}/{version}/json"
                    if version
                    else f"https://pypi.org/pypi/{name}/json"
                )
                resp = requests.get(url, timeout=timeout)
                if resp.status_code == 200:
                    data = resp.json()
                    lic = data.get("info", {}).get("license")
                    if (
                        not isinstance(lic, str)
                        or not lic.strip()
                        or lic.upper() == "UNKNOWN"
                    ):
                        lic = None
                        for cls in data.get("info", {}).get("classifiers", []):
                            if cls.startswith("License :: OSI Approved :: "):
                                lic = cls.split(" :: ")[-1]
                                break
                    if isinstance(lic, str):
                        license_values = [lic]

            elif eco_raw == "golang":
                url = (
                    f"https://api.deps.dev/v3alpha/systems/go/packages/"
                    f"{requests.utils.quote(name, safe='')}/versions/"
                    f"{requests.utils.quote(version, safe='')}"
                )
                resp = requests.get(url, timeout=timeout)
                if resp.status_code == 200:
                    licenses = resp.json().get("licenses", [])
                    if isinstance(licenses, list):
                        license_values = licenses

            elif eco_raw == "cargo":
                url = (
                    f"https://crates.io/api/v1/crates/{name}/{version}"
                    if version
                    else f"https://crates.io/api/v1/crates/{name}"
                )
                resp = requests.get(
                    url,
                    timeout=timeout,
                    headers={"User-Agent": "liansec-sca/1.0"},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    lic = (
                        data.get("version", {}).get("license")
                        or data.get("crate", {}).get("license")
                    )
                    if isinstance(lic, str):
                        license_values = [lic]

            elif eco_raw == "maven":
                if _has_concrete_java_version(comp):
                    pom_xml = _fetch_maven_pom_with_resolver(
                        comp,
                        package_credentials=package_credentials,
                    )
                    if pom_xml:
                        lic = _extract_maven_license_from_pom(
                            pom_xml,
                            package_credentials=package_credentials,
                        )
                        if isinstance(lic, str):
                            license_values = [lic]

            if license_values:
                return comp, license_values
        except Exception:
            pass
        return comp, []

    enriched = 0
    failed = 0
    with ThreadPoolExecutor(max_workers=15) as executor:
        futures = {executor.submit(_fetch, c): c for c in components}
        for future in as_completed(futures):
            try:
                comp, license_values = future.result()
                projection = project_license_values(
                    license_values,
                    budgets=license_budgets,
                )
                if projection.entries:
                    comp.license = projection.display
                    comp.licenses_json = projection.entries
                    enriched += 1
                else:
                    failed += 1
            except Exception:
                failed += 1

    if enriched:
        db.commit()
    logger.info(
        "Post-dep-tree license enrichment: %d/%d enriched, %d failed",
        enriched, len(components), failed,
    )
    return {
        "enriched_count": enriched,
        "failed_count": failed,
        "total_components": len(components),
        "java_resolver": skip_summary,
    }


def _unique_reasons(reasons: list[str | None]) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []
    for reason in reasons:
        if not reason or reason in seen:
            continue
        seen.add(reason)
        unique.append(reason)
    return unique


def _mobile_result_partial_reasons(result: MobileSBOMResult) -> list[str]:
    reasons: list[str | None] = []
    for diagnostic in result.diagnostics:
        reasons.append(getattr(diagnostic, "partial_reason", None))
        details = getattr(diagnostic, "details", None)
        if isinstance(details, Mapping):
            raw_reasons = details.get("partial_reasons")
            if isinstance(raw_reasons, list):
                reasons.extend(str(reason) for reason in raw_reasons if reason)
    return _unique_reasons(reasons)


def _mobile_result_status(
    result: MobileSBOMResult,
    *,
    resolver: bool,
) -> str:
    for diagnostic in result.diagnostics:
        details = getattr(diagnostic, "details", None)
        if isinstance(details, Mapping) and details.get("status"):
            return str(details["status"])
    if not result.components and not result.edges:
        return "static_partial"
    if resolver:
        return "resolver_partial"
    return "partial" if _mobile_result_partial_reasons(result) else "complete"


def _mobile_resolver_diagnostic_from_result(
    result: MobileSBOMResult,
    *,
    status: str | None = None,
    partial_reasons: list[str] | None = None,
    validation_errors: list[str] | None = None,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    reasons = (
        _unique_reasons(partial_reasons)
        if partial_reasons is not None
        else _mobile_result_partial_reasons(result)
    )
    ecosystems: dict[str, int] = {}
    for component in result.components:
        ecosystems[component.ecosystem] = (
            ecosystems.get(component.ecosystem, 0) + 1
        )

    diagnostic: dict[str, Any] = {
        "status": status or _mobile_result_status(result, resolver=True),
        "component_count": len(result.components),
        "edge_count": len(result.edges),
        "ecosystems": ecosystems,
        "partial_reasons": reasons,
    }
    for extractor in result.diagnostics:
        details = getattr(extractor, "details", None)
        if not isinstance(details, Mapping):
            continue
        for key in (
            "resolver_runtime",
            "commands",
            "generated_files",
            "cleanup",
            "exit_code",
        ):
            if key in details and key not in diagnostic:
                diagnostic[key] = _diagnostics_to_jsonable(details[key])
    if validation_errors:
        diagnostic["validation_errors"] = validation_errors
    if warnings:
        diagnostic["warnings"] = _unique_reasons(warnings)
    return diagnostic


def _mobile_resolution_report_to_result_or_fallback(
    report: Any,
    *,
    workspace_dir: str,
) -> tuple[MobileSBOMResult, dict[str, Any]]:
    """Validate and convert a raw resolver report or return static fallback."""
    try:
        result = mobile_report_to_result(report)
    except (InvalidMobileResolutionReport, TypeError, ValueError) as exc:
        diagnostics = {
            "status": "static_partial",
            "component_count": 0,
            "edge_count": 0,
            "ecosystems": {},
            "partial_reasons": [
                "resolver_report_invalid_static_fallback_used"
            ],
            "validation_errors": [str(exc)],
            "workspace_dir": workspace_dir,
        }
        return MobileSBOMResult(), diagnostics
    return result, _mobile_resolver_diagnostic_from_result(result)


def _combine_mobile_resolver_and_static_results(
    resolver: MobileSBOMResult,
    static: MobileSBOMResult,
) -> tuple[MobileSBOMResult, dict[str, Any]]:
    """Merge resolver evidence over static mobile parsing with diagnostics."""
    from backend.services.mobile_sbom_builder import (  # noqa: PLC0415
        merge_mobile_results,
    )

    merged = merge_mobile_results([static, resolver])
    edges_by_key: dict[tuple[str | None, str, int], Any] = {}
    edge_order: list[tuple[str | None, str, int]] = []
    for edge in merged.edges:
        key = (edge.parent_purl, edge.child_purl, edge.depth)
        existing = edges_by_key.get(key)
        if existing is None:
            edge_order.append(key)
            edges_by_key[key] = edge
            continue
        if (
            "resolver" in edge.relation_source.lower()
            or "resolver" in edge.child_resolved_by.lower()
        ):
            edges_by_key[key] = edge
    combined = MobileSBOMResult(
        components=merged.components,
        edges=[edges_by_key[key] for key in edge_order],
        diagnostics=merged.diagnostics,
    )
    resolver_reasons = _mobile_result_partial_reasons(resolver)
    static_reasons = _mobile_result_partial_reasons(static)
    status = _mobile_result_status(resolver, resolver=True)
    if not resolver.components and not resolver.edges:
        status = "static_partial"
    diagnostic = _mobile_resolver_diagnostic_from_result(
        resolver,
        status=status,
        partial_reasons=[*resolver_reasons, *static_reasons],
    )
    diagnostic.update({
        "component_count_before": len(static.components),
        "component_count_after": len(combined.components),
        "edge_count_before": len(static.edges),
        "edge_count_after": len(combined.edges),
        "static_component_count": len(static.components),
        "resolver_component_count": len(resolver.components),
        "static_edge_count": len(static.edges),
        "resolver_edge_count": len(resolver.edges),
    })
    return combined, diagnostic


def _settings_hosts() -> tuple[str, list[str]]:
    allowed_hosts = str(
        get_setting("mobile_sca_resolver_allowed_hosts", "") or ""
    )
    default_hosts = [
        item.strip()
        for item in str(
            get_setting("mobile_sca_resolver_default_hosts", "") or ""
        ).split(",")
        if item.strip()
    ]
    return allowed_hosts, default_hosts


def _destination_from_url(url: str | None) -> tuple[str, int] | None:
    if not url:
        return None
    try:
        parsed = urlparse(str(url))
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https", "ssh", "git"}:
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 80 if parsed.scheme == "http" else 443
    return host, int(port)


def _mobile_registry_destinations(
    candidates: list[Any],
    credential_entries: list[dict[str, Any]],
) -> dict[str, set[int]]:
    destinations: dict[str, set[int]] = {}
    urls: list[str | None] = []
    for candidate in candidates:
        urls.append(getattr(candidate, "url", None))
    for entry in credential_entries:
        urls.append(entry.get("url") or entry.get("registry_url"))
    for url in urls:
        destination = _destination_from_url(url)
        if destination is None:
            continue
        host, port = destination
        destinations.setdefault(host, set()).add(port)
    return destinations


def _merge_destinations(
    first: dict[str, set[int]],
    second: dict[str, set[int]],
) -> dict[str, set[int]]:
    merged = {host: set(ports) for host, ports in first.items()}
    for host, ports in second.items():
        merged.setdefault(host, set()).update(ports)
    return merged


def _mobile_resolver_static_fallback_diagnostic(
    reason: str,
    *,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    diagnostic = _mobile_resolver_diagnostic_from_result(
        MobileSBOMResult(),
        status="static_partial",
        partial_reasons=[reason],
        warnings=warnings,
    )
    diagnostic["component_count_before"] = 0
    diagnostic["component_count_after"] = 0
    diagnostic["edge_count_before"] = 0
    diagnostic["edge_count_after"] = 0
    return diagnostic


def _run_mobile_resolver(
    *,
    workspace_dir: str,
    scan_id: int,
    package_credentials: PackageCredentialContext | None,
    candidates: list[Any],
    credential_entries: list[dict[str, Any]],
) -> tuple[MobileSBOMResult, dict[str, Any]]:
    if not candidates:
        return MobileSBOMResult(), {"status": "not_applicable", "reason": "no_mobile_manifests"}
    enabled = _setting_bool("mobile_sca_resolver_enabled", False)
    failure_policy = str(
        get_setting("mobile_sca_resolver_failure_policy", "partial")
        or "partial"
    ).strip().lower()
    network_enabled = _setting_bool("mobile_sca_resolver_network_enabled", True)
    macos_runner_enabled = _setting_bool(
        "mobile_sca_macos_runner_enabled",
        False,
    )
    warnings: list[str] = []

    if failure_policy != "partial":
        warnings.append("invalid_failure_policy_static_fallback_to_partial")
        failure_policy = "partial"

    if not enabled:
        return MobileSBOMResult(), {}

    if not network_enabled:
        diagnostic = _mobile_resolver_static_fallback_diagnostic(
            "resolver_network_disabled_static_fallback_used",
            warnings=warnings,
        )
        diagnostic["network_enabled"] = False
        diagnostic["failure_policy"] = failure_policy
        diagnostic["macos_runner_enabled"] = macos_runner_enabled
        return MobileSBOMResult(), diagnostic

    from backend.services.mobile_registry_resolver import (  # noqa: PLC0415
        augment_mobile_credential_context,
    )

    credential_context = augment_mobile_credential_context(
        package_credentials,
        candidates,
        credential_entries=credential_entries,
    )
    settings_allowed_hosts, ecosystem_default_hosts = _settings_hosts()
    policy = build_mobile_resolver_policy(
        credential_context,
        settings_allowed_hosts=settings_allowed_hosts,
        ecosystem_default_hosts=ecosystem_default_hosts,
    )
    mobile_destinations = _mobile_registry_destinations(
        candidates,
        credential_entries,
    )
    allowed_destinations = _merge_destinations(
        policy.allowed_destinations,
        mobile_destinations,
    )
    if not allowed_destinations:
        diagnostic = _mobile_resolver_static_fallback_diagnostic(
            "resolver_allowlist_empty_static_fallback_used",
            warnings=warnings,
        )
        diagnostic["network_enabled"] = True
        diagnostic["failure_policy"] = failure_policy
        diagnostic["macos_runner_enabled"] = macos_runner_enabled
        return MobileSBOMResult(), diagnostic

    config = MobileResolverDockerConfig(
        resolver_image=str(
            get_setting(
                "mobile_sca_resolver_image",
                "local-security-mobile-resolver:2026.10.16-tools1-amd64",
            )
        ),
        egress_proxy_image=str(
            get_setting(
                "mobile_sca_resolver_egress_proxy_image",
                "local-security-mobile-egress-proxy:2026.10.16-tools1-amd64",
            )
        ),
        helper_image=str(
            get_setting(
                "mobile_sca_resolver_helper_image",
                "local-security-mobile-helper:2026.10.16-tools1-amd64",
            )
        ),
        resource_prefix=str(
            get_setting("mobile_sca_resolver_volume_prefix", "mobile-resolver")
        ),
        cache_volume_prefix=str(
            get_setting(
                "mobile_sca_resolver_cache_volume_prefix",
                "mobile-resolver-cache",
            )
        ),
        timeout_seconds=_setting_int("mobile_sca_resolver_timeout", 600),
        total_timeout_seconds=_setting_int(
            "mobile_sca_resolver_total_timeout",
            1800,
        ),
    )
    orchestrator = MobileResolverOrchestrator(
        DockerCliMobileResolverClient(helper_image=config.helper_image),
        config,
    )
    try:
        raw = orchestrator.resolve(
            workspace_dir,
            scan_id=scan_id,
            package_credentials=credential_context,
            allowed_destinations=allowed_destinations,
        )
    except Exception as exc:
        logger.warning("Mobile resolver failed", exc_info=True)
        reason = "resolver_command_failed_static_fallback_used"
        if isinstance(exc, subprocess.TimeoutExpired):
            reason = "resolver_timeout_static_fallback_used"
        diagnostic = _mobile_resolver_static_fallback_diagnostic(
            reason,
            warnings=warnings,
        )
        diagnostic["error"] = redact_package_secret_text(str(exc))[:300]
        return MobileSBOMResult(), diagnostic

    report = raw.get("report") if isinstance(raw, Mapping) else None
    result, diagnostic = _mobile_resolution_report_to_result_or_fallback(
        report,
        workspace_dir=workspace_dir,
    )
    if isinstance(raw, Mapping):
        diagnostic["exit_code"] = raw.get("exit_code")
        if raw.get("cleanup") is not None:
            diagnostic["cleanup"] = _diagnostics_to_jsonable(raw.get("cleanup"))
    diagnostic["network_enabled"] = True
    diagnostic["failure_policy"] = failure_policy
    diagnostic["macos_runner_enabled"] = macos_runner_enabled
    diagnostic["allowed_destination_count"] = sum(
        len(ports) for ports in allowed_destinations.values()
    )
    if warnings:
        diagnostic["warnings"] = _unique_reasons([
            *diagnostic.get("warnings", []),
            *warnings,
        ])
        diagnostic["partial_reasons"] = _unique_reasons([
            *diagnostic.get("partial_reasons", []),
            *warnings,
        ])
    return result, diagnostic


def _augment_mobile_sbom_with_registry_probe(
    sbom_json: dict,
    workspace_dir: str,
    package_credentials,
    resolver_scan_id: int = 0,
) -> tuple[dict, dict] | tuple[dict, dict, MobileSBOMResult, dict]:
    from backend.services.mobile_registry_resolver import (  # noqa: PLC0415
        discover_mobile_registry_candidates,
        discover_mobile_registry_credential_entries,
        probe_mobile_registries,
    )
    from backend.services.mobile_sbom_builder import (  # noqa: PLC0415
        merge_mobile_sbom,
        parse_mobile_dependency_projects,
    )

    static_mobile_result = parse_mobile_dependency_projects(workspace_dir)
    candidates = []
    credential_entries = []
    try:
        candidates = discover_mobile_registry_candidates(workspace_dir)
        credential_entries = discover_mobile_registry_credential_entries(
            workspace_dir
        )
        probe = probe_mobile_registries(
            candidates,
            package_credentials,
            credential_entries=credential_entries,
        )
    except Exception:
        logger.warning(
            "Failed to probe mobile registries for workspace %s",
            workspace_dir,
            exc_info=True,
        )
        probe = {
            "enabled": True,
            "candidate_count": 0,
            "probed_count": 0,
            "blocked_count": 0,
            "failed_count": 1,
            "authenticated_count": 0,
            "results": [],
            "partial_reasons": ["probe_error"],
        }

    resolver_result, resolver_diag = _run_mobile_resolver(
        workspace_dir=workspace_dir,
        scan_id=resolver_scan_id,
        package_credentials=package_credentials,
        candidates=candidates,
        credential_entries=credential_entries,
    )
    mobile_result = static_mobile_result
    if resolver_diag:
        run_resolver_diag = dict(resolver_diag)
        mobile_result, combined_diag = (
            _combine_mobile_resolver_and_static_results(
                resolver_result,
                static_mobile_result,
            )
        )
        resolver_diag = {**combined_diag, **run_resolver_diag}
        resolver_diag["partial_reasons"] = _unique_reasons([
            *combined_diag.get("partial_reasons", []),
            *run_resolver_diag.get("partial_reasons", []),
        ])
        resolver_diag["component_count_before"] = len(
            static_mobile_result.components
        )
        resolver_diag["component_count_after"] = len(mobile_result.components)
        resolver_diag["edge_count_before"] = len(static_mobile_result.edges)
        resolver_diag["edge_count_after"] = len(mobile_result.edges)

    merged, mobile_diag = merge_mobile_sbom(
        sbom_json,
        mobile_result,
        registry_probe=probe,
    )
    if resolver_diag:
        return merged, mobile_diag, resolver_result, resolver_diag
    return merged, mobile_diag


async def generate_and_store_sbom(
    db: Session,
    project_id: int | None,
    workspace_dir: str,
    branch: str = "main",
    scan_task_id: int | None = None,
) -> ProjectSBOM | None:
    """Generate SBOM using syft and store in DB.

    Automatically detects artifact projects and uses file-based scanning
    (syft file:xxx.jar) which provides full transitive deps and license info.
    """
    from backend.tools import tool_registry, register_default_plugins
    from backend.db.models import Project
    register_default_plugins()

    syft = tool_registry.get("syft")
    if not syft or not syft.is_available():
        logger.warning("Syft not available, skipping SBOM generation")
        return None

    _refresh_db_session(db, reason="generate_sbom_start")

    # Check if this project has an artifact_path (binary artifact scanning)
    config: dict = {}
    project = db.query(Project).filter_by(id=project_id).first()
    if project:
        config["project_name"] = project.name
        if project.artifact_path:
            config["artifact_path"] = project.artifact_path
            logger.info(
                "SBOM: artifact mode for %s: %s",
                project.name,
                project.artifact_path,
            )

    sbom_json = await syft.generate_sbom(workspace_dir, config=config)
    if not sbom_json:
        logger.error("Syft returned no SBOM")
        return None
    package_credentials = getattr(syft, "_last_package_credentials", None)

    mobile_sbom_diag = None
    mobile_resolver_result = None
    mobile_resolver_diag = None
    try:
        mobile_augment_result = _augment_mobile_sbom_with_registry_probe(
            sbom_json,
            workspace_dir,
            package_credentials,
            resolver_scan_id=scan_task_id or project_id,
        )
        if len(mobile_augment_result) == 4:
            (
                sbom_json,
                mobile_sbom_diag,
                mobile_resolver_result,
                mobile_resolver_diag,
            ) = mobile_augment_result
        elif len(mobile_augment_result) == 3:
            sbom_json, mobile_sbom_diag, mobile_resolver_result = (
                mobile_augment_result
            )
        else:
            sbom_json, mobile_sbom_diag = mobile_augment_result
            mobile_resolver_result = (
                getattr(syft, "last_mobile_resolver_result", None)
                or getattr(syft, "_last_mobile_resolver_result", None)
            )
    except Exception:
        logger.warning(
            "Failed to augment SBOM with mobile dependencies for project %s",
            project_id,
            exc_info=True,
        )
        mobile_sbom_diag = {
            "status": "partial",
            "component_count": 0,
            "edge_count": 0,
            "ecosystems": {},
            "merged_component_count": 0,
            "partial_reasons": ["parse_error"],
        }

    _refresh_db_session(db, reason="store_sbom")
    components_data = sbom_json.get("components", [])
    sbom = store_sbom(
        db,
        project_id,
        sbom_json,
        branch=branch,
        scan_task_id=scan_task_id,
    )
    sbom_id = sbom.id
    ecosystems_by_purl = _component_ecosystem_counts(components_data)
    syft_diag = dict(getattr(syft, "last_diagnostic", {}) or {})
    syft_diag.update({
        "component_count": len(components_data),
        "ecosystems_by_purl": ecosystems_by_purl,
        "versionless_count": sum(
            1 for component in components_data if not component.get("version")
        ),
    })
    from backend.services.npm_source_evidence import collect_npm_evidence
    from backend.services.python_source_evidence import collect_python_evidence
    from backend.services.go_source_evidence import collect_go_evidence
    from backend.services.rust_source_evidence import collect_rust_evidence
    from backend.services.package_install_evidence import collect_package_install_evidence
    from backend.services.sca_callsite_evidence import collect_callsite_evidence
    go_references = collect_go_evidence(workspace_dir, components_data)
    install_evidence = collect_package_install_evidence(workspace_dir, components_data)
    install_evidence.update(go_references.pop("startup_files", {}))
    callsite_evidence = {"status": "skipped", "uses": {}, "files_scanned": 0}
    if not config.get("artifact_path"):
        try:
            callsite_evidence = collect_callsite_evidence(workspace_dir, components_data)
        except Exception:
            logger.warning("Multi-language AST call-site evidence unavailable for SBOM %s", sbom.id)
    from backend.services.result_scope import npm_snapshot
    npm_usage = {}
    if not config.get("artifact_path"):
        try:
            npm_usage = npm_snapshot(workspace_dir, components_data)
        except (ValueError, TypeError, OSError, RuntimeError, AttributeError):
            logger.warning("Dependency scope unavailable for SBOM %s", sbom.id)
    sbom.sca_diagnostics = json.dumps(
        _build_sca_diagnostics(
            syft=syft_diag,
            npm_usage=npm_usage,
            npm_references=collect_npm_evidence(workspace_dir, components_data),
            python_references=collect_python_evidence(workspace_dir, components_data),
            go_references=go_references,
            rust_references=collect_rust_evidence(workspace_dir, components_data),
            package_install_evidence=install_evidence,
            callsite_evidence=callsite_evidence,
            mobile_sbom=mobile_sbom_diag,
            mobile_resolver=mobile_resolver_diag,
            license_enrichment=_merge_java_license_resolver_diagnostics(
                getattr(syft, "last_license_enrichment", {}) or {},
                _java_license_skip_summary(components_data),
            ),
        )
    )
    db.commit()

    # Extract dependency graph edges (meta-fail — never blocks main flow).
    try:
        graph_enabled = _setting_bool("dependency_graph_enabled", True)
        graph_result = None
        tree_edges = []
        auto_created_component_ids: set[int] = set()

        try:
            if graph_enabled:
                graph_result = extract_dependency_graph(workspace_dir)
                _refresh_db_session(
                    db,
                    reason="dependency_graph_persistence",
                )
                tree_edges = _dedupe_tree_edges([
                    *graph_result.edges, *declaration_edges(workspace_dir, components_data),
                ])
                mobile_tree_edges = tree_edges_from_mobile_edges(
                    getattr(mobile_resolver_result, "edges", [])
                    if mobile_resolver_result
                    else []
                )
                if mobile_tree_edges:
                    tree_edges = _dedupe_tree_edges([
                        *mobile_tree_edges,
                        *tree_edges,
                    ])

            # Debug: dependency graph parsing result
            try:
                from backend.tools.syft_plugin import _write_sca_debug
                _pname = config.get(
                    "project_name",
                    os.path.basename(workspace_dir),
                )
                _dep_debug = [
                    f"graph_enabled: {graph_enabled}",
                    "tree_edges_count: "
                    f"{len(tree_edges) if tree_edges else 0}",
                ]
                if graph_result is not None:
                    _dep_debug.append(
                        "graph_component_candidates: "
                        f"{len(graph_result.components)}"
                    )
                if tree_edges:
                    _dep_debug.append("sample_edges (first 15):")
                    for e in tree_edges[:15]:
                        _dep_debug.append(f"  {e}")
                else:
                    _dep_debug.append("no dependency tree edges parsed")
                if graph_result is not None and graph_result.diagnostics:
                    _dep_debug.append("diagnostics:")
                    _dep_debug.append(json.dumps(
                        _diagnostics_to_jsonable(graph_result.diagnostics),
                        ensure_ascii=True,
                        default=str,
                    ))
                _write_sca_debug(
                    _pname,
                    "DEPENDENCY_TREE",
                    "\n".join(_dep_debug),
                )
            except Exception:
                pass

            if tree_edges:
                component_ids_before = {
                    component_id
                    for (component_id,) in db.query(SBOMComponent.id)
                    .filter(SBOMComponent.sbom_id == sbom_id)
                    .all()
                }
                edges_written = build_dependency_edges(sbom_id, tree_edges, db)
                ensured_graph_components = 0
                if graph_result is not None:
                    ensured_graph_components = _ensure_graph_components_for_grype(
                        db,
                        sbom_id,
                        graph_result.components,
                    )
                component_ids_after = {
                    component_id
                    for (component_id,) in db.query(SBOMComponent.id)
                    .filter(SBOMComponent.sbom_id == sbom_id)
                    .all()
                }
                if edges_written or ensured_graph_components:
                    auto_created_component_ids = (
                        component_ids_after - component_ids_before
                    )
                if graph_result is not None:
                    logger.info(
                        "Dependency graph candidates for sbom %d: "
                        "%d components",
                        sbom_id,
                        len(graph_result.components),
                    )
                if ensured_graph_components:
                    logger.info(
                        "Dependency graph ensured %d Grype components for "
                        "sbom %d",
                        ensured_graph_components,
                        sbom_id,
                    )
                logger.info("Dependency edges stored for sbom %d", sbom_id)

                try:
                    from backend.tools.syft_plugin import _write_sca_debug
                    _pname = config.get(
                        "project_name",
                        os.path.basename(workspace_dir),
                    )
                    _write_sca_debug(
                        _pname,
                        "DEPENDENCY_GRAPH_PERSISTENCE",
                        "\n".join([
                            f"sbom_id: {sbom_id}",
                            "components_before_edges: "
                            f"{len(component_ids_before)}",
                            f"edges_written: {edges_written}",
                            "graph_components_ensured: "
                            f"{ensured_graph_components}",
                            "components_after_edges: "
                            f"{len(component_ids_after)}",
                            "auto_created_component_ids_count: "
                            f"{len(auto_created_component_ids)}",
                        ]),
                    )
                except Exception:
                    pass
        except Exception:
            db.rollback()
            logger.warning(
                "Failed to build dependency edges for sbom %d",
                sbom_id,
                exc_info=True,
            )
            try:
                from backend.tools.syft_plugin import _write_sca_debug
                _pname = config.get(
                    "project_name",
                    os.path.basename(workspace_dir),
                )
                _write_sca_debug(
                    _pname,
                    "DEPENDENCY_GRAPH_PERSISTENCE",
                    "\n".join([
                        f"sbom_id: {sbom_id}",
                        "status: failed",
                        "error: dependency graph persistence raised",
                    ]),
                )
            except Exception:
                pass

        sbom = db.query(ProjectSBOM).filter_by(id=sbom_id).first()
        components = db.query(SBOMComponent).filter_by(sbom_id=sbom_id).all()
        declarations = {}
        if sbom is not None and not config.get("artifact_path"):
            declarations = collect_npm_declarations(workspace_dir, components)
        if declarations:
            # Wait for the normal resolver so installed/versioned npm rows
            # take precedence over the manifest-only fallback.
            entries = [
                cyclonedx_declaration(name, declaration)
                for name, declaration in declarations.items()
            ]
            raw = json.loads(sbom.raw_sbom)
            raw.setdefault("components", []).extend(entries)
            sbom.raw_sbom = json.dumps(raw)
            internal_overrides = (
                _load_manual_internal_overrides(db, project_id, branch)
                if project_id is not None else {}
            )
            for entry in entries:
                component = SBOMComponent(
                    sbom_id=sbom_id, name=entry["name"], version="", type=entry["type"],
                    purl=entry.get("purl"), resolved_by=MANIFEST_RESOLVER,
                    metadata_confidence="low", version_source="unresolved",
                    is_internal=_match_manual_internal_override(
                        internal_overrides,
                        name=entry["name"], purl=entry.get("purl"),
                    ),
                )
                db.add(component)
                components.append(component)
            db.flush()
        edges = db.query(DependencyEdge).filter_by(sbom_id=sbom_id).all()
        _apply_dependency_relations(db, sbom_id, components, edges)
        warn_threshold = _threshold_float(
            "dependency_graph_coverage_warn_threshold",
            "0.70",
        )
        fail_threshold = _threshold_float(
            "dependency_graph_coverage_fail_threshold",
            "0.30",
        )
        summary = _build_dependency_graph_summary(
            graph_enabled=graph_enabled,
            components=components,
            edges=edges,
            graph_result=graph_result,
            warn_threshold=warn_threshold,
            fail_threshold=fail_threshold,
        )
        if sbom is not None:
            sbom.total_components = len(components)
            sbom.dependency_graph_status = summary["status"]
            sbom.dependency_graph_coverage = summary["coverage_ratio"]
            sbom.dependency_graph_summary = json.dumps(summary)
            sca_diagnostics = _load_sca_diagnostics(sbom)
            sca_diagnostics["npm_declarations"] = declarations
            sca_diagnostics["dependency_graph"] = _diagnostics_to_jsonable(
                summary
            )
            sbom.sca_diagnostics = json.dumps(sca_diagnostics)
            db.commit()
            if declarations:
                sbom._unredacted_sbom_json.setdefault("components", []).extend(entries)

        # Enrich license for auto-created components (dep-tree-only packages).
        if auto_created_component_ids:
            no_lic = db.query(SBOMComponent).filter(
                SBOMComponent.sbom_id == sbom_id,
                SBOMComponent.id.in_(auto_created_component_ids),
                SBOMComponent.license.is_(None),
                SBOMComponent.purl.isnot(None),
            ).all()
            if no_lic:
                enrichment_summary = _enrich_auto_created_licenses(
                    no_lic,
                    db,
                    package_credentials=package_credentials,
                )
                if isinstance(enrichment_summary, Mapping):
                    sbom = db.query(ProjectSBOM).filter_by(id=sbom_id).first()
                    if sbom is not None:
                        sca_diagnostics = _load_sca_diagnostics(sbom)
                        sca_diagnostics["license_enrichment"] = (
                            _merge_java_license_resolver_diagnostics(
                                sca_diagnostics.get("license_enrichment"),
                                enrichment_summary.get("java_resolver"),
                            )
                        )
                        sbom.sca_diagnostics = json.dumps(sca_diagnostics)
                        db.commit()

    except Exception:
        db.rollback()
        logger.warning(
            "Failed to persist dependency graph summary for sbom %d",
            sbom_id,
            exc_info=True,
        )

    try:
        _refresh_db_session(db, reason="runtime_sbom_refresh")
        resolved = db.query(SBOMComponent).filter_by(sbom_id=sbom_id).all()
        from backend.services.java_source_evidence import collect_java_evidence
        try:
            java_references = collect_java_evidence(
                workspace_dir,
                [
                    {
                        "purl": c.purl,
                        "name": c.name,
                        "version": c.version,
                        "is_direct": bool(c.is_direct),
                    }
                    for c in resolved
                ],
            )
        except Exception:
            logger.warning("Java source reference analysis incomplete", exc_info=True)
            java_references = {"status": "analysis_failed", "uses": {}}
        diagnostics = _load_sca_diagnostics(sbom)
        diagnostics["java_references"] = java_references
        sbom.sca_diagnostics = json.dumps(diagnostics)
        if any(c.resolved_by == "maven_tree" for c in resolved):
            # Publish the resolved inventory on the same SBOM consumed by the
            # project API, both export formats and Grype.
            sbom.raw_sbom = _build_augmented_sbom_json(db, sbom_id) or sbom.raw_sbom
        db.commit()
        augmented_json = _build_augmented_sbom_json(
            db,
            sbom_id,
            raw_sbom_json=getattr(sbom, "_unredacted_sbom_json", None),
        )
        if augmented_json:
            sbom._unredacted_sbom_json = json.loads(augmented_json)
    except Exception:
        db.rollback()
        logger.warning(
            "Failed to refresh runtime SBOM for Grype input sbom %d",
            sbom_id,
            exc_info=True,
        )

    return sbom


def store_sbom(
    db: Session,
    project_id: int | None,
    sbom_json: dict,
    branch: str = "main",
    scan_task_id: int | None = None,
) -> ProjectSBOM:
    """Parse and store a CycloneDX SBOM."""
    components_data = list(projected_components(sbom_json.get("components", [])))
    license_budgets = get_license_budgets()
    persisted_sbom_json = redact_package_secret_payload(sbom_json)
    internal_overrides = (
        _safe_load_manual_internal_overrides(db, project_id, branch)
        if project_id is not None else {}
    )

    sbom = ProjectSBOM(
        project_id=project_id,
        scan_task_id=scan_task_id,
        branch=branch,
        format="cyclonedx",
        spec_version=sbom_json.get("specVersion", "1.5"),
        raw_sbom=json.dumps(persisted_sbom_json),
        total_components=len(components_data),
        total_vulnerabilities=len(sbom_json.get("vulnerabilities", [])),
        generated_at=datetime.utcnow(),
    )
    db.add(sbom)
    db.flush()  # Get sbom.id
    sbom._unredacted_sbom_json = json.loads(json.dumps(sbom_json))

    for comp in components_data:
        projection = project_cyclonedx_licenses(
            comp.get("licenses"),
            budgets=license_budgets,
        )

        # Extract source_url from externalReferences
        source_url = None
        for ref in comp.get("externalReferences", []):
            ref_type = ref.get("type", "").lower()
            if ref_type in ("vcs", "distribution", "website"):
                source_url = ref.get("url")
                if source_url:
                    source_url = redact_package_secret_text(source_url)
                    break

        version = _component_display_version(
            comp.get("version", ""),
            comp.get("purl"),
        )

        db_comp = SBOMComponent(
            sbom_id=sbom.id,
            name=comp.get("name", ""),
            version=version,
            type=comp.get("type", "library"),
            purl=comp.get("purl"),
            license=projection.display,
            licenses_json=projection.entries or None,
            # Syft emits a flat component inventory. CycloneDX `scope` is not
            # dependency depth, so treating `required`/missing scope as direct
            # turns transitive packages direct. Directness is assigned later
            # from dependency_edges root entries.
            is_direct=False,
            is_internal=_match_manual_internal_override(
                internal_overrides,
                name=comp.get("name", ""),
                purl=comp.get("purl"),
            ),
            source_url=source_url,
            **_resolver_metadata_for_component(comp),
        )
        db.add(db_comp)

    db.commit()
    db.refresh(
        sbom,
        attribute_names=[
            "id",
            "project_id",
            "scan_task_id",
            "branch",
            "format",
            "spec_version",
            "total_components",
            "total_vulnerabilities",
            "dependency_graph_status",
            "dependency_graph_coverage",
            "dependency_graph_summary",
            "sca_diagnostics",
            "generated_at",
            "created_at",
        ],
    )

    # Cleanup old SBOMs beyond retention limit
    if project_id is not None:
        _cleanup_old_sboms(db, project_id, branch)

    return sbom


def _cleanup_old_sboms(
    db: Session,
    project_id: int,
    branch: str,
    default_keep: int = 5,
):
    """Delete old SBOMs beyond retention limit (per project per branch).

    Cascades: SBOM → components → vulns → dependency_edges.
    """
    setting = (
        db.query(SystemSetting)
        .filter_by(key="sbom_retention_count")
        .first()
    )
    keep = int(setting.value) if setting and setting.value else default_keep

    sbom_ids = [
        row[0]
        for row in (
            db.query(ProjectSBOM.id)
            .filter_by(project_id=project_id, branch=branch)
            .order_by(ProjectSBOM.created_at.desc())
            .all()
        )
    ]
    if len(sbom_ids) <= keep:
        return

    to_delete_ids = sbom_ids[keep:]
    for old_id in to_delete_ids:
        db.query(DependencyEdge).filter_by(sbom_id=old_id).delete()
        db.query(SCAVulnerability).filter_by(sbom_id=old_id).delete()
        db.query(SBOMComponent).filter_by(sbom_id=old_id).delete()
        db.query(ProjectSBOM).filter_by(id=old_id).delete()
    db.commit()
    logger.info(
        "SBOM cleanup: project=%d branch=%s deleted %d old SBOMs (kept %d)",
        project_id, branch, len(to_delete_ids), keep,
    )


def get_latest_sbom(
    db: Session,
    project_id: int,
    branch: str | None = None,
) -> ProjectSBOM | None:
    """Get the most recent SBOM for a project."""
    query = db.query(ProjectSBOM).filter_by(project_id=project_id)
    if branch:
        query = query.filter_by(branch=branch)
    return query.order_by(ProjectSBOM.created_at.desc(), ProjectSBOM.id.desc()).first()


def direct_version_gaps(db, sbom_id):
    """Check persisted direct dependencies, including snapshots predating this check."""
    rows = db.query(SBOMComponent.version, SBOMComponent.purl, SBOMComponent.version_is_dynamic,
                    SBOMComponent.type).filter_by(sbom_id=sbom_id, is_direct=True)
    return sum(direct_gap(*row) for row in rows)


def direct_gap(version, purl, dynamic, kind):
    import re
    if (kind or "").lower() == "file":
        return False
    values = {_lower_version(v) for v in (version, _component_version_from_purl(purl))
              if not _is_missing_component_version(v)}
    if dynamic or len(values) != 1:
        return True
    v = next(iter(values))
    if "${" in v:
        return True
    # A manifest constraint can survive legacy imports without the dynamic flag.
    if (kind or "").lower() in {"npm", "yarn", "pnpm"} or (purl or "").lower().startswith("pkg:npm/"):
        return bool(v.startswith(("^", "~", ">", "<")) or "||" in v or " - " in v
                    or re.fullmatch(r"(?:v?\d+\.){0,2}[x*](?:\.[x*])?", v))
    return False


def coverage_warning(unresolved, version_gaps):
    reasons = []
    if unresolved:
        reasons.append(f"{unresolved} 条记录缺少组件或公告关联")
    if version_gaps:
        reasons.append(f"{version_gaps} 个直接依赖的版本无法确认")
    return "部分完成，" + "，".join(reasons) + "，需复核"


def sbom_status(db, sbom):
    """Inventory creation alone is not a successful vulnerability match."""
    from backend.services.result_integrity import import_gaps
    from backend.db.models import ScanTask

    task = db.get(ScanTask, sbom.scan_task_id) if sbom.scan_task_id else None
    if task and task.project_id != sbom.project_id:
        task = None
    summary = json_object(task.summary) if task else {}
    diagnostics = json_object(sbom.sca_diagnostics)
    gaps = import_gaps(sbom)
    status = task.status if task else "completed"
    failed = summary.get("grype_error") or _grype_diagnostic_error(diagnostics.get("grype"))
    if task and status in {"running", "pending", "queued", "cancelling"}:
        return status, "尚未完成", "结果不可用"
    from backend.services.result_quality import positive
    versions = max(direct_version_gaps(db, sbom.id), positive(summary.get("sca_version_gaps")))
    gaps = max(gaps, positive(summary.get("sca_unresolved")))
    if not failed and (gaps or versions):
        message = coverage_warning(gaps, versions)
        return ("completed_partial" if status == "completed" else status,
                message, sbom.total_vulnerabilities or "未确认")
    if failed or (task and task.grype_scan_succeeded is False):
        message = "匹配失败，组件清单可用，漏洞结果不可用"
    elif task and task.grype_scan_succeeded is True:
        if sbom.total_components == 0 and not sbom.total_vulnerabilities:
            return ("completed_partial" if status == "completed" else status,
                    "覆盖未知，未识别到组件，无法判断是否存在依赖风险", "未确认")
        return status, "已完成", sbom.total_vulnerabilities
    else:
        return status, "无完整匹配记录", sbom.total_vulnerabilities or "未确认"
    if status == "completed":
        status = "completed_partial"
    return status, message, "结果不可用"


def get_latest_sbom_with_edges(
    db: Session,
    project_id: int,
    branch: str | None = None,
) -> ProjectSBOM | None:
    """Get the most recent SBOM that has dependency edges.

    Falls back through recent SBOMs if the latest has no edges.
    Returns the latest SBOM if none have edges.
    """
    query = db.query(ProjectSBOM).filter_by(project_id=project_id)
    if branch:
        query = query.filter_by(branch=branch)
    sboms = query.order_by(ProjectSBOM.created_at.desc()).limit(5).all()
    if not sboms:
        return None
    for s in sboms:
        has_edges = (
            db.query(DependencyEdge)
            .filter_by(sbom_id=s.id)
            .limit(1)
            .first()
        )
        if has_edges:
            return s
    return sboms[0]


def get_sbom_components(
    db: Session, sbom_id: int, page: int = 1, page_size: int = 50,
    name_filter: str | None = None, type_filter: str | None = None,
    license_filter: str | None = None, is_direct_filter: bool | None = None,
    recommended_fix_filter: str | None = None, fix_threshold: str = "P1",
) -> tuple[list[SBOMComponent], int]:
    """Get components for an SBOM with pagination and filters."""
    query = db.query(SBOMComponent).filter_by(sbom_id=sbom_id)
    if name_filter:
        query = query.filter(SBOMComponent.name.ilike(f"%{name_filter}%"))
    if type_filter:
        vals = [t.strip() for t in type_filter.split(",") if t.strip()]
        if len(vals) == 1:
            query = query.filter(SBOMComponent.type == vals[0])
        else:
            query = query.filter(SBOMComponent.type.in_(vals))
    if license_filter:
        vals = [
            item.strip()
            for item in license_filter.split(",")
            if item.strip()
        ]
        if len(vals) == 1:
            query = query.filter(SBOMComponent.license == vals[0])
        else:
            query = query.filter(SBOMComponent.license.in_(vals))
    if is_direct_filter is not None:
        query = query.filter(SBOMComponent.is_direct == is_direct_filter)

    _PRIORITY_ORDER = ["P0", "P1", "P2", "P3"]
    if recommended_fix_filter in ("fix", "evaluate", "none"):
        thr_idx = (
            _PRIORITY_ORDER.index(fix_threshold)
            if fix_threshold in _PRIORITY_ORDER else 1
        )
        fix_pris = _PRIORITY_ORDER[:thr_idx + 1]
        eval_pri = (
            _PRIORITY_ORDER[thr_idx + 1]
            if thr_idx + 1 < len(_PRIORITY_ORDER) else None
        )
        has_ai_data = exists(
            select(SCAVulnerability.id).where(
                SCAVulnerability.sbom_component_id == SBOMComponent.id,
                SCAVulnerability.sbom_id == sbom_id,
                SCAVulnerability.ai_priority.isnot(None),
            )
        )
        min_ai_subq = (
            select(func.min(SCAVulnerability.ai_priority))
            .where(
                SCAVulnerability.sbom_component_id == SBOMComponent.id,
                SCAVulnerability.sbom_id == sbom_id,
                SCAVulnerability.ai_priority.isnot(None),
            )
            .correlate(SBOMComponent)
            .scalar_subquery()
        )
        severity_fix = and_(
            SBOMComponent.highest_severity.isnot(None),
            SBOMComponent.highest_severity.in_(["CRITICAL", "HIGH"]),
        )
        severity_eval = and_(
            SBOMComponent.highest_severity.isnot(None),
            SBOMComponent.highest_severity == "MEDIUM",
        )
        fix_cond = or_(
            and_(has_ai_data, min_ai_subq.in_(fix_pris)),
            and_(~has_ai_data, severity_fix),
        )
        eval_parts: list = [and_(~has_ai_data, severity_eval)]
        if eval_pri:
            eval_parts.append(and_(has_ai_data, min_ai_subq == eval_pri))
        eval_cond = or_(*eval_parts)
        if recommended_fix_filter == "fix":
            query = query.filter(fix_cond)
        elif recommended_fix_filter == "evaluate":
            query = query.filter(eval_cond)
        elif recommended_fix_filter == "none":
            query = query.filter(~fix_cond, ~eval_cond)

    total = query.count()
    # Sort vulnerable components first (coalesce null to 0 for SQLite compat)
    vuln_order = case(
        (SBOMComponent.vuln_count.is_(None), 0),
        else_=SBOMComponent.vuln_count,
    )
    items = (
        query.order_by(vuln_order.desc(), SBOMComponent.name)
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return items, total


def _build_augmented_sbom_json(
    db: Session,
    sbom_id: int,
    raw_sbom_json: dict | None = None,
) -> str | None:
    """Rebuild SBOM JSON including dep-tree-only components.

    Syft's raw SBOM misses components discovered by the dependency tree parser.
    This function merges dep-tree-only components into the SBOM JSON so Grype
    can scan the full component list.
    """
    sbom = db.query(ProjectSBOM).filter_by(id=sbom_id).first()
    if not sbom or not sbom.raw_sbom:
        return None

    if raw_sbom_json is not None:
        sbom_data = json.loads(json.dumps(raw_sbom_json))
    else:
        try:
            sbom_data = json.loads(sbom.raw_sbom)
        except (json.JSONDecodeError, TypeError):
            return sbom.raw_sbom

    # Get all components from DB (includes dep-tree-discovered ones)
    db_components = db.query(SBOMComponent).filter_by(sbom_id=sbom_id).all()
    license_budgets = get_license_budgets()

    # CycloneDX JSON uses "components" key, not Syft-native "artifacts".
    existing = set()
    components = sbom_data.get("components", [])
    maven_coordinates = defaultdict(list)
    for component in db_components:
        if component.resolved_by == "maven_tree" and component.version and component.purl:
            maven_coordinates[component.purl.split("@", 1)[0]].append(component)
    versionless_coordinates = {_strip_purl_reference(c.purl) for c in db_components if not c.version}
    replaced_coordinates = maven_coordinates.keys() - versionless_coordinates
    if replaced_coordinates:
        # A previously versionless Syft entry may have been upgraded in place
        # by the graph. Preserve its bom-ref if the upgrade is unambiguous.
        updated = []
        removed_refs = set()
        for entry in components:
            coordinate = _strip_purl_reference(entry.get("purl"))
            if _is_missing_component_version(entry.get("version")) and coordinate in replaced_coordinates:
                matches = maven_coordinates[coordinate]
                if len(matches) != 1:
                    if entry.get("bom-ref"):
                        removed_refs.add(entry["bom-ref"])
                    continue
                match, = matches
                entry.update(version=match.version, purl=match.purl)
            updated.append(entry)
        if removed_refs:
            sbom_data["dependencies"] = [
                {**entry, "dependsOn": [ref for ref in entry.get("dependsOn", []) if ref not in removed_refs]}
                for entry in sbom_data.get("dependencies", []) if entry.get("ref") not in removed_refs
            ]
        components = updated
        sbom_data["components"] = components
    for comp_entry in components:
        existing.update(_component_identity_keys(
            comp_entry.get("name", ""),
            comp_entry.get("version", ""),
            comp_entry.get("purl"),
        ))

    # Add dep-tree-only components as synthetic CycloneDX entries
    added = 0
    for comp in db_components:
        keys = _component_identity_keys(comp.name, comp.version, comp.purl)
        if existing.intersection(keys):
            continue
        entry = {
            "name": comp.name,
            "version": comp.version or "",
            "type": comp.type or "library",
            "purl": comp.purl or "",
        }
        licenses = cyclonedx_licenses_from_entries(
            comp.licenses_json,
            comp.license,
            budgets=license_budgets,
        )
        if licenses:
            entry["licenses"] = licenses
        components.append(entry)
        existing.update(keys)
        added += 1

    if added > 0:
        sbom_data["components"] = components
        logger.info(
            "Augmented SBOM #%s: +%s dep-tree components (total: %s)",
            sbom_id,
            added,
            len(components),
        )

    return json.dumps(sbom_data)


async def run_grype_on_sbom(
    db: Session,
    sbom_id: int,
    raw_sbom_json: dict | None = None,
) -> dict:
    """Run Grype vulnerability scan against an augmented SBOM.

    Uses augmented SBOM (Syft + dep-tree components) so Grype scans the
    full component list, not just what Syft originally discovered.
    """
    # Build augmented SBOM (falls back to raw if augmentation fails).
    augmented_json = _build_augmented_sbom_json(
        db,
        sbom_id,
        raw_sbom_json=raw_sbom_json,
    )
    if not augmented_json:
        sbom = db.query(ProjectSBOM).filter_by(id=sbom_id).first()
        if not sbom or not sbom.raw_sbom:
            return {"error": "SBOM not found or empty", "total": 0}
        augmented_json = sbom.raw_sbom

    from backend.tools import tool_registry, register_default_plugins
    register_default_plugins()

    grype = tool_registry.get("grype")
    if not grype or not grype.is_available():
        return {"error": "Grype not available", "total": 0}

    _aug_comps = []
    declaration_only_count = 0
    try:
        _aug = json.loads(augmented_json)
        if isinstance(_aug, Mapping):
            components = _aug.get("components", [])
            if isinstance(components, list):
                _aug_comps = [component for component in components if not (
                    isinstance(component, Mapping)
                    and str(component.get("bom-ref", "")).startswith(NPM_MANIFEST_BOM_REF_PREFIX)
                    and not component.get("version")
                )]
                declaration_only_count = len(components) - len(_aug_comps)
                if declaration_only_count:
                    _aug["components"] = _aug_comps
                    augmented_json = json.dumps(_aug)
    except (json.JSONDecodeError, TypeError):
        _aug_comps = []

    # Resolve project name for debug output
    sbom_obj = db.query(ProjectSBOM).filter_by(id=sbom_id).first()
    _project_name = "unknown"
    if sbom_obj:
        from backend.db.models import Project
        proj = db.query(Project).filter_by(id=sbom_obj.project_id).first()
        if proj:
            _project_name = proj.name

    # Debug: augmented SBOM stats fed to Grype
    try:
        from backend.tools.syft_plugin import _write_sca_debug
        _write_sca_debug(_project_name, "GRYPE_INPUT_SBOM", "\n".join([
            f"augmented_sbom_size: {len(augmented_json)} bytes",
            f"total_components: {len(_aug_comps)}",
        ]))
    except Exception:
        pass

    tmp_fd, tmp_path = tempfile.mkstemp(suffix=".json", prefix="sbom_")
    try:
        with os.fdopen(tmp_fd, "w") as f:
            f.write(augmented_json)
        raw_findings = await grype.scan(
            "",
            config={"sbom_path": tmp_path, "project_name": _project_name},
        )
        _refresh_db_session(db, reason="grype_diagnostics_persist")
        sbom_obj = db.query(ProjectSBOM).filter_by(id=sbom_id).first()
        if sbom_obj is not None:
            grype_diag = dict(getattr(grype, "last_diagnostic", {}) or {})
            grype_diag.update({
                "findings_count": len(raw_findings or []),
                "sbom_id": sbom_id,
                "input_component_count": len(_aug_comps),
                "excluded_npm_declarations": declaration_only_count,
                "input_mobile_component_count": sum(
                    1
                    for component in _aug_comps
                    if isinstance(component, Mapping)
                    and _is_mobile_component(component)
                ),
            })
            sca_diagnostics = _load_sca_diagnostics(sbom_obj)
            sca_diagnostics["grype"] = _diagnostics_to_jsonable(grype_diag)
            sbom_obj.sca_diagnostics = json.dumps(sca_diagnostics)
            db.commit()
            grype_error = _grype_diagnostic_error(grype_diag)
            if grype_error:
                return {"error": grype_error, "total": 0}
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    return ingest_grype_findings_into_sbom(db, sbom_id, raw_findings)


def ingest_grype_findings_into_sbom(
    db: Session,
    sbom_id: int,
    raw_findings: list[dict],
) -> dict:
    """Populate SCAVulnerability rows for a given SBOM from grype raw findings.

    Extracted from run_grype_on_sbom so both the "sbom-initiated SCA" path and
    the "full scan initiated SBOM" path can share the same ingestion logic.
    The caller supplies findings (either from running grype directly on the
    SBOM, or from a tool-pipeline scan that already produced grype output).

    The SBOM page reads from `sca_vulnerabilities` (joined to
    `sbom_components`), so both paths MUST call this to surface SCA results
    on the SBOM UI.
    """
    sbom = db.query(ProjectSBOM).filter_by(id=sbom_id).first()
    if not sbom:
        return {"error": "SBOM not found", "total": 0}

    if raw_findings is None:
        return {"error": "未收到匹配结果", "total": 0}
    if not raw_findings:
        # Clear any stale vulns for this SBOM and zero the counter.
        db.query(SCAVulnerability).filter_by(sbom_id=sbom_id).delete()
        db.query(SBOMComponent).filter_by(sbom_id=sbom_id).update(
            {"vuln_count": 0, "highest_severity": None}, synchronize_session="fetch"
        )
        sbom.total_vulnerabilities = 0
        sca_diagnostics = _load_sca_diagnostics(sbom)
        sca_diagnostics["grype_ingest"] = {
            "raw_findings": 0,
            "component_count": db.query(SBOMComponent).filter_by(sbom_id=sbom_id).count(),
            "inserted": 0,
            "skipped_duplicate": 0,
            "skipped_no_component": 0,
            "skipped_no_id": 0,
        }
        sbom.sca_diagnostics = json.dumps(sca_diagnostics)
        db.commit()
        return {"total": 0, "new": 0}

    # Build lookup indexes. Grype and Syft disagree on Maven names in the
    # wild: one may use artifact-only names while the other stores
    # group/artifact purls, and Maven versions are sometimes case-normalized.
    components = db.query(SBOMComponent).filter_by(sbom_id=sbom_id).all()
    by_name = defaultdict(dict)
    by_package = defaultdict(dict)
    for component in components:
        for name in _component_name_variants(component.name, component.purl):
            by_name[name.lower()][component.id] = component
        identity = package_identity(component.purl)
        if identity:
            by_package[identity][component.id] = component

    # Clear old SCA vulns for this SBOM
    db.query(SCAVulnerability).filter_by(sbom_id=sbom_id).delete()

    ingest_diag: dict[str, Any] = {
        "raw_findings": len(raw_findings),
        "component_count": len(components),
        "inserted": 0,
        "skipped_duplicate": 0,
        "skipped_no_component": 0,
        "skipped_no_id": 0,
        "no_component_examples": [],
        "duplicate_examples": [],
    }

    def _find_component(
        pkg_name: str,
        pkg_version: str,
        pkg_purl: str,
        reported_version: str | None,
    ) -> SBOMComponent | None:
        identity = package_identity(pkg_purl)
        versions = {_lower_version(value) for value in
                    (pkg_version, reported_version, _component_version_from_purl(pkg_purl))
                    if not _is_missing_component_version(value)}
        # A unique name alone cannot establish which release the observation concerns.
        if len(versions) != 1:
            return None
        candidates = (
            by_package.get(identity)
            or by_name.get(pkg_name.lower())
            or by_name.get(re.sub(r"[-_.]+", "-", pkg_name).lower())
            or {}
        )
        matches = []
        for component in candidates.values():
            actual = package_identity(component.purl)
            if identity and actual and identity != actual:
                continue
            inventory_versions = {_lower_version(value) for value in
                                  (component.version, _component_version_from_purl(component.purl))
                                  if not _is_missing_component_version(value)}
            if inventory_versions != versions:
                continue
            matches.append(component)
        if len(matches) > 1 and pkg_purl:
            exact = [c for c in matches if c.purl == pkg_purl]
            if not exact and identity:
                exact = [c for c in matches if package_identity(c.purl) == identity]
            if len(exact) == 1:
                return exact[0]
            # A lockfile can list the same npm release at many install paths.
            # Attribute the advisory once, retaining every source row in the SBOM.
            if len(exact) > 1 and pkg_purl.startswith("pkg:npm/"):
                version = _component_version_from_purl(pkg_purl)
                name = identity.removeprefix("pkg:npm/")
                if (version and name and pkg_name == name
                        and all(_is_missing_component_version(v) or v == version
                                for v in (pkg_version, reported_version))
                        and all(c.name == name and c.version == version and not c.version_is_dynamic
                                for c in exact)
                        and len({(c.type, c.is_internal) for c in exact}) == 1):
                    owner = min(exact, key=lambda c: (not c.is_direct, c.id))
                    ingest_diag["npm_repeat_matches"] = ingest_diag.get("npm_repeat_matches", 0) + 1
                    return owner
            # Maven and Gradle may describe the identical artifact twice.
            # Preserve source rows and use one stable owner for duplicate observations.
            if (exact and pkg_purl.startswith("pkg:maven/") and "@" in pkg_purl
                    and len({(c.name, c.version, c.type) for c in exact}) == 1):
                return min(exact, key=lambda c: (not c.is_direct, c.id))
            # Multi-manifest repos (e.g. multiple requirements.txt / go.mod / Cargo.toml)
            # legitimately produce multiple SBOMComponent rows for the exact same package
            # version. Attribute the CVE to one deterministic owner (preferring direct).
            if (len(exact) > 1
                    and pkg_purl.startswith(("pkg:pypi/", "pkg:golang/", "pkg:cargo/", "pkg:gem/", "pkg:nuget/", "pkg:composer/"))
                    and len({(package_identity(c.purl), _lower_version(c.version), c.type, c.is_internal) for c in exact}) == 1):
                owner = min(exact, key=lambda c: (not c.is_direct, c.id))
                ingest_diag["multi_manifest_repeat_matches"] = ingest_diag.get("multi_manifest_repeat_matches", 0) + 1
                return owner
        if len(matches) > 1 and len({(package_identity(c.purl), _lower_version(c.version), c.type, c.is_internal) for c in matches}) == 1:
            owner = min(matches, key=lambda c: (not c.is_direct, c.id))
            ingest_diag["multi_manifest_repeat_matches"] = ingest_diag.get("multi_manifest_repeat_matches", 0) + 1
            return owner
        return matches[0] if len(matches) == 1 else None

    def _append_diag_example(key: str, item: dict) -> None:
        examples = ingest_diag.setdefault(key, [])
        if isinstance(examples, list) and len(examples) < 5:
            examples.append(item)

    new_count = 0
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    seen = {}
    ingest_diag["severity_conflicts"] = 0
    ingest_diag["filtered_nvd_version_mismatches"] = 0

    from backend.services.grype_intel import is_nvd_advisory_version_false_positive

    def _source_priority(row: dict) -> int:
        """Prefer ecosystem-specific GHSA/OSV advisories over generic NVD CPE matches."""
        raw_m = json_object(row.get("raw_json"))
        v_obj = raw_m.get("vulnerability") if isinstance(raw_m.get("vulnerability"), dict) else {}
        ns = str(v_obj.get("namespace") or "").lower()
        ds = str(v_obj.get("dataSource") or "").lower()
        adv = str(row.get("advisory_id") or v_obj.get("id") or "").upper()
        if ns.startswith("github:") or "github.com/advisories" in ds or adv.startswith("GHSA-"):
            return 0
        if not (ns.startswith("nvd:") or "nvd.nist.gov" in ds):
            return 1
        return 2

    def _source_label(match_obj: dict, adv_id: str | None) -> str:
        v_obj = match_obj.get("vulnerability") if isinstance(match_obj.get("vulnerability"), dict) else {}
        ns = str(v_obj.get("namespace") or "").lower()
        ds = str(v_obj.get("dataSource") or "").lower()
        if ns.startswith("github:") or "github.com/advisories" in ds or str(adv_id or "").upper().startswith("GHSA-"):
            return "GHSA"
        if ns.startswith("nvd:") or "nvd.nist.gov" in ds:
            return "NVD"
        return ns or "other"

    def _component_family_key(comp_obj) -> tuple:
        """Group sibling Maven artifacts sharing the same (groupId, version) so one CVE
        does not double-count across e.g. tomcat-embed-core + tomcat-embed-websocket
        or spring-security-core + spring-security-web."""
        purl_str = str(getattr(comp_obj, "purl", "") or "")
        ver = str(getattr(comp_obj, "version", "") or "").strip().lower()
        if purl_str.startswith("pkg:maven/"):
            body = purl_str[len("pkg:maven/"):].split("@", 1)[0].split("?", 1)[0]
            if "/" in body:
                group_id = body.split("/", 1)[0].strip().lower()
                if group_id:
                    return ("maven", group_id, ver)
        return ("comp", getattr(comp_obj, "id", None))

    # Ecosystem-specific GHSA advisories first, then highest reported severity.
    # Ties are stable across plugin output order.
    for finding in sorted(raw_findings, key=lambda row: (
        _source_priority(row), severity_order(row.get("severity")), json.dumps(row, sort_keys=True, default=str)
    )):
        match_data = json_object(finding.get("raw_json"))
        raw_json_str = json.dumps(match_data)
        artifact = match_data.get("artifact", {})
        vuln = match_data.get("vulnerability", {})

        # Match to component by purl first, then name+version
        pkg_name = artifact.get("name") or finding.get("package_name") or ""
        pkg_version = artifact.get("version") or finding.get("package_version") or ""
        pkg_purl = artifact.get("purl", "")

        comp = _find_component(pkg_name, pkg_version, pkg_purl, finding.get("package_version"))

        if not comp:
            ingest_diag["skipped_no_component"] += 1
            _append_diag_example(
                "no_component_examples",
                {"package": pkg_name, "version": pkg_version, "purl": pkg_purl},
            )
            logger.warning(
                "No component match for %s@%s, skipping",
                pkg_name,
                pkg_version,
            )
            continue

        # PR-AB: prefer CVE alias from ``relatedVulnerabilities`` over the
        # primary grype id (which may be ``GHSA-*``/``OSV-*``/``RUSTSEC-*``).
        # Preserves the prior ``finding.get('cve_id')`` precedence so any
        # upstream-populated CVE still wins over raw JSON parsing.
        # PR-AB-fix: pass the full match_data because grype places
        # `relatedVulnerabilities` at the match level, not nested inside vuln.
        extracted_cve, extracted_advisory = extract_grype_ids(match_data)
        cve_id = str(finding.get("cve_id") or extracted_cve or vuln.get("id") or "").strip()
        advisory_id = finding.get("advisory_id") or extracted_advisory
        if not cve_id:
            ingest_diag["skipped_no_id"] += 1
            continue

        if before_reviewed_start(comp, advisory_id, cve_id, match_data):
            _append_diag_example("reviewed_exclusions", {
                "purl": comp.purl, "advisory": advisory_id, "id": cve_id,
                "reason": "before_reviewed_start",
            })
            continue
        nvd_fp, nvd_fp_reason = is_nvd_advisory_version_false_positive(comp.version or pkg_version, match_data)
        if nvd_fp:
            ingest_diag["filtered_nvd_version_mismatches"] += 1
            _append_diag_example("nvd_version_mismatch_examples", {
                "purl": comp.purl,
                "package": comp.name,
                "version": comp.version or pkg_version,
                "cve_id": cve_id,
                "reason": nvd_fp_reason,
            })
            continue
        if (comp.version_is_dynamic and comp.version_source == "csproj"
                and (comp.purl or "").startswith("pkg:nuget/")):
            pending = ingest_diag.setdefault("pending_restore", {})
            pending.setdefault(comp.purl, {})[cve_id] = advisory_id
            continue

        # Deduplicate across both exact component AND sibling Maven artifacts in the
        # same (groupId, version) family for the same CVE (preferring GHSA rating as
        # primary while preserving cross-source ratings, affected sibling artifacts,
        # and NVD threat intel such as EPSS/KEV/CVSS).
        family_key = _component_family_key(comp)
        dedup_key = (sbom_id, family_key, cve_id)
        severity = (finding.get("severity") or "UNKNOWN").upper()
        src_tag = _source_label(match_data, advisory_id)
        comp_label = f"{comp.name}@{comp.version}" if comp.version else comp.name
        if dedup_key in seen:
            primary = seen[dedup_key]
            raw = json_object(primary.raw_match)
            affected = raw.setdefault("liansec_affected_components", [])
            if comp_label and comp_label not in affected:
                affected.append(comp_label)
            src_ratings = raw.setdefault("liansec_source_ratings", [])
            rating_entry = {"source": src_tag, "severity": severity, "component": comp_label}
            if rating_entry not in src_ratings:
                src_ratings.append(rating_entry)
            if primary.severity != severity:
                if "liansec_severities" not in raw:
                    ingest_diag["severity_conflicts"] += 1
                ratings = raw.setdefault("liansec_severities", [primary.severity])
                if severity not in ratings:
                    ratings.append(severity)
            # Preserve EPSS / KEV / CVSS from merged duplicate (e.g. NVD merged into GHSA)
            if isinstance(vuln, dict) and (vuln.get("epss") or vuln.get("knownExploited") or vuln.get("cvss")):
                rel_list = raw.setdefault("relatedVulnerabilities", [])
                if isinstance(rel_list, list):
                    rel_list.append({
                        k: vuln[k] for k in ("id", "dataSource", "namespace", "severity", "cvss", "epss", "knownExploited", "cwes")
                        if k in vuln
                    })
            if not primary.fix_versions and vuln.get("fix", {}).get("versions"):
                primary.fix_versions = json.dumps(vuln["fix"]["versions"])
                primary.fix_state = "fixed"
            primary.raw_match = json.dumps(raw)
            ingest_diag["skipped_duplicate"] += 1
            _append_diag_example(
                "duplicate_examples",
                {
                    "component_id": comp.id,
                    "package": comp.name,
                    "version": comp.version or "",
                    "cve_id": cve_id,
                    "source": src_tag,
                },
            )
            continue
        # Seed initial source rating & affected component metadata on primary match
        match_data.setdefault("liansec_affected_components", [comp_label])
        match_data.setdefault("liansec_source_ratings", [{"source": src_tag, "severity": severity, "component": comp_label}])
        raw_json_str = json.dumps(match_data)
        fix_versions = vuln.get("fix", {}).get("versions", [])
        fix_state = "fixed" if fix_versions else "not-fixed"

        # Propagate AI denoise priority if the upstream finding already has it
        # (full-scan path runs SCA denoise on findings before calling us).
        ai_priority = finding.get("priority") or finding.get("ai_priority")
        ai_reason = None
        finding_desc = (
            finding.get("description") or vuln.get("description", "")
        )
        # SCA denoise appends "\n\n[AI Denoise] <reason>" to the description;
        # split it out so ai_reason is available as a structured field.
        if finding_desc and "[AI Denoise]" in finding_desc:
            base, _, tail = finding_desc.partition("[AI Denoise]")
            ai_reason = tail.strip()
            finding_desc = base.strip()

        sca_vuln = SCAVulnerability(
            sbom_id=sbom_id,
            sbom_component_id=comp.id,
            cve_id=cve_id,
            advisory_id=advisory_id,
            severity=severity,
            description=finding_desc,
            fix_versions=json.dumps(fix_versions) if fix_versions else None,
            fix_state=fix_state,
            data_source=vuln.get("dataSource", ""),
            raw_match=raw_json_str,
            ai_priority=ai_priority,
            ai_reason=ai_reason,
        )
        seen[dedup_key] = sca_vuln
        db.add(sca_vuln)
        new_count += 1
        ingest_diag["inserted"] = new_count
        if severity in severity_counts:
            severity_counts[severity] += 1

    db.flush()

    # Refresh from the same rows used by the summary, including zero matches.
    ratings_by_component = defaultdict(list)
    for row in seen.values():
        ratings_by_component[row.sbom_component_id].append(row.severity)
    for component in components:
        ratings = ratings_by_component[component.id]
        component.vuln_count = len(ratings)
        component.highest_severity = min(ratings, key=severity_order, default=None)

    sbom.total_vulnerabilities = new_count
    sca_diagnostics = _load_sca_diagnostics(sbom)
    sca_diagnostics["grype_ingest"] = _diagnostics_to_jsonable(ingest_diag)
    sbom.sca_diagnostics = json.dumps(sca_diagnostics)
    db.commit()

    return {
        "total": new_count,
        "new": new_count,
        "unresolved": ingest_diag["skipped_no_component"] + ingest_diag["skipped_no_id"],
        "severity_conflicts": ingest_diag["severity_conflicts"],
        **severity_counts,
    }


def get_sca_vulnerabilities(
    db: Session,
    sbom_id: int,
    page: int = 1,
    page_size: int = 50,
    severity: str | None = None,
    package_name: str | None = None,
    fix_state: str | None = None,
    search: str | None = None,
) -> tuple[list[dict], int]:
    """Get SCA vulnerabilities for an SBOM with pagination and filters."""
    query = (
        db.query(SCAVulnerability)
        .join(
            SBOMComponent,
            SCAVulnerability.sbom_component_id == SBOMComponent.id,
        )
        .filter(SCAVulnerability.sbom_id == sbom_id)
    )

    if severity:
        vals = [s.strip().upper() for s in severity.split(",") if s.strip()]
        if len(vals) == 1:
            query = query.filter(SCAVulnerability.severity == vals[0])
        else:
            query = query.filter(SCAVulnerability.severity.in_(vals))

    if package_name:
        query = query.filter(SBOMComponent.name.ilike(f"%{package_name}%"))

    if fix_state:
        query = query.filter(SCAVulnerability.fix_state == fix_state)

    if search:
        query = query.filter(
            SCAVulnerability.cve_id.ilike(f"%{search}%")
            | SCAVulnerability.description.ilike(f"%{search}%")
            | SBOMComponent.name.ilike(f"%{search}%")
        )

    total = query.count()

    severity_order = case(
        (SCAVulnerability.severity == "CRITICAL", 0),
        (SCAVulnerability.severity == "HIGH", 1),
        (SCAVulnerability.severity == "MEDIUM", 2),
        (SCAVulnerability.severity == "LOW", 3),
        else_=4,
    )
    items = (
        query.order_by(severity_order, SCAVulnerability.cve_id)
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    snapshot = db.get(ProjectSBOM, sbom_id)
    diagnostics = _load_sca_diagnostics(snapshot)
    from backend.services.advisory_symbol_cache import (
        assess_callsite_reachability,
        load_symbol_cache,
        resolve_advisory_symbols,
    )
    from backend.services.grype_intel import extract_grype_intel
    from backend.services.java_source_evidence import java_advisory_assessment
    from backend.services.result_scope import usage
    symbol_cache = load_symbol_cache()
    callsite_uses_map = (diagnostics.get("callsite_evidence") or {}).get("uses") or {}
    result = []
    for v in items:
        comp = v.component
        npm = comp and (comp.purl or "").startswith("pkg:npm/")
        python = comp and (comp.purl or "").startswith("pkg:pypi/")
        evidence = component_references(diagnostics, comp.purl if comp else None)
        locked = evidence.get("packages", {}).get(comp.purl) if npm else None
        comp_callsites = (callsite_uses_map.get(comp.purl) or [])[:5] if comp and comp.purl else []
        advisory_rec = resolve_advisory_symbols(
            v.cve_id,
            comp.name if comp else "",
            v.description,
            cache=symbol_cache,
        )
        callsite_reach = assess_callsite_reachability(comp_callsites, advisory_rec)
        result.append({
            "id": v.id,
            "result_scope": usage(v.raw_match, diagnostics.get("npm_usage") or {}),
            "cve_id": v.cve_id,
            "severity": v.severity,
            "description": v.description,
            "fix_versions": (
                json.loads(v.fix_versions) if v.fix_versions else []
            ),
            "fix_state": v.fix_state,
            "data_source": v.data_source,
            "package_name": comp.name if comp else "",
            "package_version": (
                _component_display_version(comp.version, comp.purl)
                if comp else ""
            ),
            "package_purl": comp.purl if comp else None,
            "component_id": v.sbom_component_id,
            "source_evidence": {"sbom_id": sbom_id, "status": evidence.get("status", "historical"),
                                "rust_lock": evidence.get("packages", {}).get(comp.purl)
                                if comp and (comp.purl or "").startswith("pkg:cargo/") else None,
                                "npm_lock": locked,
                                **({"npm_syntaxes": evidence["syntaxes"]} if npm and "syntaxes" in evidence else {}),
                                "python_lock": evidence.get("packages", {}).get(comp.purl) if python else None,
                                "go_lock": evidence.get("packages", {}).get(comp.purl)
                                if comp and (comp.purl or "").startswith("pkg:golang/") else None,
                                "java_advisory": java_advisory_assessment(evidence, comp.purl, v.cve_id)
                                if comp and (comp.purl or "").startswith("pkg:maven/") else None,
                                "uses": evidence.get("uses", {}).get(comp.purl, []) if comp else [],
                                "callsites": comp_callsites,
                                "callsite_reachability": callsite_reach},
            "ai_priority": v.ai_priority,
            "ai_reason": v.ai_reason,
            "threat_intel": extract_grype_intel(v.raw_match),
            "created_at": v.created_at.isoformat() if v.created_at else None,
        })

    return result, total


def get_sca_stats(
    db: Session,
    project_id: int,
    branch: str | None = None,
    *,
    snapshot: ProjectSBOM | None = None,
) -> dict:
    """Get aggregated SCA vulnerability stats for dashboard."""
    sbom = snapshot or get_latest_sbom(db, project_id, branch=branch)
    if not sbom:
        return {
            "sbom_id": None,
            "total_components": 0,
            "total_vulnerabilities": 0,
            "severity_distribution": {},
            "fix_state_distribution": {},
            "top_vulnerable_components": [],
        }

    # Severity distribution
    sev_rows = (
        db.query(SCAVulnerability.severity, func.count(SCAVulnerability.id))
        .filter(SCAVulnerability.sbom_id == sbom.id)
        .group_by(SCAVulnerability.severity)
        .all()
    )
    severity_dist = {sev: cnt for sev, cnt in sev_rows}

    # Fix state distribution
    fix_rows = (
        db.query(SCAVulnerability.fix_state, func.count(SCAVulnerability.id))
        .filter(SCAVulnerability.sbom_id == sbom.id)
        .group_by(SCAVulnerability.fix_state)
        .all()
    )
    fix_dist = {state: cnt for state, cnt in fix_rows}

    # Top vulnerable components
    top_comps = (
        db.query(SBOMComponent)
        .filter(SBOMComponent.sbom_id == sbom.id, SBOMComponent.vuln_count > 0)
        .order_by(SBOMComponent.vuln_count.desc())
        .limit(10)
        .all()
    )

    return {
        "sbom_id": sbom.id,
        "total_components": sbom.total_components,
        "matching_status": sbom_status(db, sbom)[1],
        "total_vulnerabilities": sbom.total_vulnerabilities,
        "severity_distribution": severity_dist,
        "fix_state_distribution": fix_dist,
        "top_vulnerable_components": [
            {
                "id": c.id,
                "name": c.name,
                "version": c.version,
                "vuln_count": c.vuln_count,
                "highest_severity": c.highest_severity,
            }
            for c in top_comps
        ],
    }
