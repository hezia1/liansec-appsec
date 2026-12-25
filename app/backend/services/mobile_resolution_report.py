"""Validation and conversion for container-produced mobile resolver reports."""

from __future__ import annotations

from typing import Any, Mapping

from backend.services.dependency_graph_types import ExtractorDiagnostic
from backend.services.mobile_dependency_parser import (
    MobileDependencyEdge,
    MobileSBOMComponent,
    MobileSBOMResult,
)


class InvalidMobileResolutionReport(ValueError):
    """Raised when a mobile resolver report violates the contract."""


_REQUIRED_REPORT_KEYS = {
    "schema_version",
    "status",
    "resolver_runtime",
    "ecosystems",
    "components",
    "edges",
    "generated_files",
    "commands",
    "partial_reasons",
}
_VALID_STATUSES = {
    "resolver_full",
    "resolver_partial",
    "static_partial",
    "unavailable",
    "macos_runner_required",
}
_SUCCESS_STATUSES = {"resolver_full", "resolver_partial"}
_REQUIRED_COMPONENT_KEYS = {
    "name",
    "version",
    "purl",
    "ecosystem",
    "scope",
    "licenses",
    "resolved_by",
    "metadata_confidence",
    "version_source",
}
_REQUIRED_EDGE_KEYS = {
    "parent_purl",
    "child_purl",
    "depth",
    "relation_source",
    "child_resolved_by",
}
_LIST_FIELDS = {
    "ecosystems",
    "components",
    "edges",
    "generated_files",
    "commands",
    "partial_reasons",
}


def validate_mobile_resolution_report(raw: Mapping[str, Any]) -> Mapping[str, Any]:
    """Validate a schema v1 mobile resolver report."""

    if not isinstance(raw, Mapping):
        raise InvalidMobileResolutionReport("report must be an object")

    missing = sorted(_REQUIRED_REPORT_KEYS.difference(raw))
    if missing:
        raise InvalidMobileResolutionReport(
            f"missing required report keys: {', '.join(missing)}"
        )

    if raw.get("schema_version") != 1:
        raise InvalidMobileResolutionReport("schema_version must be 1")

    status = raw.get("status")
    if status not in _VALID_STATUSES:
        raise InvalidMobileResolutionReport(f"invalid status: {status!r}")

    for field in _LIST_FIELDS:
        if not isinstance(raw.get(field), list):
            raise InvalidMobileResolutionReport(f"{field} must be a list")

    for index, component in enumerate(raw["components"]):
        _validate_mapping(
            component,
            _REQUIRED_COMPONENT_KEYS,
            f"components[{index}]",
        )
        if not isinstance(component.get("licenses"), list):
            raise InvalidMobileResolutionReport(
                f"components[{index}].licenses must be a list"
            )

    for index, edge in enumerate(raw["edges"]):
        _validate_mapping(edge, _REQUIRED_EDGE_KEYS, f"edges[{index}]")
        if not isinstance(edge.get("depth"), int):
            raise InvalidMobileResolutionReport(
                f"edges[{index}].depth must be an integer"
            )
        if (
            "child_version_is_dynamic" in edge
            and not isinstance(edge["child_version_is_dynamic"], bool)
        ):
            raise InvalidMobileResolutionReport(
                f"edges[{index}].child_version_is_dynamic must be a boolean"
            )
        if (
            "child_resolver_warnings" in edge
            and not isinstance(edge["child_resolver_warnings"], list)
        ):
            raise InvalidMobileResolutionReport(
                f"edges[{index}].child_resolver_warnings must be a list"
            )

    return raw


def mobile_report_to_result(raw: Mapping[str, Any]) -> MobileSBOMResult:
    """Convert a validated resolver report into the mobile SBOM result model."""

    report = validate_mobile_resolution_report(raw)
    components = [_component_from_report(item) for item in report["components"]]
    component_by_purl = {
        component.purl: component
        for component in components
        if component.purl
    }
    edges = [
        _edge_from_report(item, component_by_purl)
        for item in report["edges"]
    ]
    diagnostics = _diagnostics_from_report(report, len(components), len(edges))

    return MobileSBOMResult(
        components=components,
        edges=edges,
        diagnostics=diagnostics,
    )


def _validate_mapping(
    value: Any,
    required_keys: set[str],
    field_name: str,
) -> None:
    if not isinstance(value, Mapping):
        raise InvalidMobileResolutionReport(f"{field_name} must be an object")
    missing = sorted(required_keys.difference(value))
    if missing:
        raise InvalidMobileResolutionReport(
            f"{field_name} missing required keys: {', '.join(missing)}"
        )


def _component_from_report(component: Mapping[str, Any]) -> MobileSBOMComponent:
    properties = _component_properties(component)
    return MobileSBOMComponent(
        name=str(component["name"]),
        version=_optional_str(component.get("version")),
        purl=_optional_str(component.get("purl")),
        ecosystem=str(component["ecosystem"]),
        package_type=str(component.get("package_type") or "library"),
        scope=str(component["scope"]),
        licenses=[str(license_name) for license_name in component["licenses"]],
        bom_ref=_optional_str(component.get("bom_ref")),
        properties=properties,
    )


def _component_properties(component: Mapping[str, Any]) -> dict[str, str]:
    property_fields = {
        "resolved_by": component.get("resolved_by"),
        "metadata_confidence": component.get("metadata_confidence"),
        "version_source": component.get("version_source"),
        "license_source": component.get("license_source"),
        "license_confidence": component.get("license_confidence"),
    }
    properties = {
        f"liansec:{key}": str(value)
        for key, value in property_fields.items()
        if value is not None
    }
    warnings = component.get("resolver_warnings")
    if isinstance(warnings, list) and warnings:
        properties["liansec:resolver_warnings"] = ",".join(
            str(warning) for warning in warnings
        )
    return properties


def _edge_from_report(
    edge: Mapping[str, Any],
    component_by_purl: Mapping[str, MobileSBOMComponent],
) -> MobileDependencyEdge:
    child_purl = str(edge["child_purl"])
    child = component_by_purl.get(child_purl)
    return MobileDependencyEdge(
        parent_purl=_optional_str(edge.get("parent_purl")),
        child_purl=child_purl,
        depth=edge["depth"],
        relation_source=str(edge["relation_source"]),
        child_resolved_by=str(edge["child_resolved_by"]),
        child_metadata_confidence=str(
            edge.get("child_metadata_confidence")
            or _property_value(child, "metadata_confidence")
            or "unknown"
        ),
        child_version_source=str(
            edge.get("child_version_source")
            or _property_value(child, "version_source")
            or "unknown"
        ),
        child_version_is_dynamic=edge.get("child_version_is_dynamic", False),
        child_resolver_warnings=[
            str(warning)
            for warning in edge.get("child_resolver_warnings", [])
            if warning is not None
        ],
    )


def _diagnostics_from_report(
    report: Mapping[str, Any],
    component_count: int,
    edge_count: int,
) -> list[ExtractorDiagnostic]:
    partial_reasons = report["partial_reasons"] or [None]
    success = report["status"] in _SUCCESS_STATUSES
    ecosystems = report["ecosystems"] or ["mobile"]
    details = {
        "status": report["status"],
        "resolver_runtime": report["resolver_runtime"],
        "ecosystems": report["ecosystems"],
        "generated_files": report["generated_files"],
        "commands": report["commands"],
        "partial_reasons": report["partial_reasons"],
    }

    return [
        ExtractorDiagnostic(
            language="mobile",
            ecosystem=str(ecosystems[0]),
            project_dir="",
            strategy="mobile_resolver_report",
            success=success,
            edge_count=edge_count,
            component_count=component_count,
            partial_reason=_optional_str(reason),
            details=details,
        )
        for reason in partial_reasons
    ]


def _property_value(
    component: MobileSBOMComponent | None,
    key: str,
) -> str | None:
    if component is None:
        return None
    return component.properties.get(f"liansec:{key}")


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)
