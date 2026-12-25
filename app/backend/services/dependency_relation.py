"""Shared SCA dependency relation semantics."""

from dataclasses import dataclass
from enum import StrEnum
import re
from typing import Any, Iterable, Mapping


class DependencyRelation(StrEnum):
    """How an inventory component relates to the project root."""

    DIRECT = "direct"
    TRANSITIVE = "transitive"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class RelationEvidence:
    """Evidence used to classify a dependency relation."""

    relation: DependencyRelation
    parent_id: Any | None
    depth: int
    has_direct_evidence: bool
    has_transitive_evidence: bool
    min_depth: int
    max_depth: int


RelationIndex = dict[Any, RelationEvidence]
_PYPI_NAME_RE = re.compile(r"[-_.]+")


@dataclass(frozen=True)
class ComponentRelationLookup:
    """Relation lookup by component id with normalized purl fallback."""

    by_id: RelationIndex
    by_purl: RelationIndex
    by_package: RelationIndex


def normalize_purl_for_relation(purl: str | None) -> str | None:
    """Normalize purls for dependency relation fallback matching."""
    if not purl:
        return None
    normalized = str(purl).strip()
    if not normalized:
        return None
    normalized = normalized.split("?", 1)[0].split("#", 1)[0]
    if not normalized.startswith("pkg:"):
        return normalized.lower()

    prefix = "pkg:pypi/"
    if normalized.lower().startswith(prefix):
        name_version = normalized[len(prefix):]
        if "@" in name_version:
            name, version = name_version.split("@", 1)
            canonical_name = _PYPI_NAME_RE.sub("-", name).lower()
            return f"{prefix}{canonical_name}@{version}".lower()

    return normalized.lower()


def normalize_purl_package_for_relation(purl: str | None) -> str | None:
    """Return a versionless package identity key for relation fallback."""
    normalized = normalize_purl_for_relation(purl)
    if normalized is None:
        return None
    return normalized.split("@", 1)[0]


def _merge_evidence(
    current: RelationEvidence | None,
    evidence: RelationEvidence,
) -> RelationEvidence:
    has_direct_evidence = (
        evidence.has_direct_evidence
        or (current.has_direct_evidence if current else False)
    )
    has_transitive_evidence = (
        evidence.has_transitive_evidence
        or (current.has_transitive_evidence if current else False)
    )
    min_depth = (
        min(current.min_depth, evidence.min_depth)
        if current
        else evidence.min_depth
    )
    max_depth = (
        max(current.max_depth, evidence.max_depth)
        if current
        else evidence.max_depth
    )
    canonical_relation = (
        DependencyRelation.DIRECT
        if has_direct_evidence
        else DependencyRelation.TRANSITIVE
    )

    parent_id = evidence.parent_id
    depth = evidence.depth
    if current is not None and current.relation == canonical_relation:
        parent_id = current.parent_id
        depth = current.depth

    return RelationEvidence(
        relation=canonical_relation,
        parent_id=parent_id,
        depth=depth,
        has_direct_evidence=has_direct_evidence,
        has_transitive_evidence=has_transitive_evidence,
        min_depth=min_depth,
        max_depth=max_depth,
    )


def build_relation_index(edges: Iterable[Any]) -> RelationIndex:
    """Build a component relation index from dependency edge records."""
    index: RelationIndex = {}

    for edge in edges:
        parent_id = edge.parent_id
        child_id = edge.child_id
        depth = int(getattr(edge, "depth", 0) or 0)

        if parent_id is None and depth == 0:
            relation = DependencyRelation.DIRECT
        else:
            relation = DependencyRelation.TRANSITIVE

        evidence = RelationEvidence(
            relation=relation,
            parent_id=parent_id,
            depth=depth,
            has_direct_evidence=relation == DependencyRelation.DIRECT,
            has_transitive_evidence=relation == DependencyRelation.TRANSITIVE,
            min_depth=depth,
            max_depth=depth,
        )
        index[child_id] = _merge_evidence(index.get(child_id), evidence)

    return index


def build_component_relation_lookup(
    edges: Iterable[Any],
    components: Iterable[Any],
) -> ComponentRelationLookup:
    """Build relation lookup by component id plus normalized purl aliases."""
    edges_list = list(edges)
    by_id = build_relation_index(edges_list)
    components_by_id = {
        getattr(component, "id", None): component
        for component in components
        if getattr(component, "id", None) is not None
    }
    by_purl: RelationIndex = {}
    by_package: RelationIndex = {}

    for component_id, evidence in by_id.items():
        component = components_by_id.get(component_id)
        purl_key = normalize_purl_for_relation(getattr(component, "purl", None))
        if purl_key is None:
            continue
        by_purl[purl_key] = _merge_evidence(by_purl.get(purl_key), evidence)
        if "@" not in purl_key:
            package_key = normalize_purl_package_for_relation(purl_key)
            if package_key is not None:
                by_package[package_key] = _merge_evidence(
                    by_package.get(package_key),
                    evidence,
                )

    return ComponentRelationLookup(
        by_id=by_id,
        by_purl=by_purl,
        by_package=by_package,
    )


def component_relation(
    component_id: Any,
    index: Mapping[Any, RelationEvidence],
) -> DependencyRelation:
    """Return the dependency relation for a component id."""
    evidence = index.get(component_id)
    if evidence is None:
        return DependencyRelation.UNKNOWN
    return evidence.relation


def component_relation_for(
    component: Any,
    lookup: ComponentRelationLookup | Mapping[Any, RelationEvidence],
) -> DependencyRelation:
    """Return relation for a component using id first, then normalized purl."""
    if isinstance(lookup, Mapping):
        component_id = getattr(component, "id", component)
        return component_relation(component_id, lookup)

    component_id = getattr(component, "id", None)
    evidence = lookup.by_id.get(component_id)
    if evidence is None:
        purl_key = normalize_purl_for_relation(getattr(component, "purl", None))
        if purl_key is not None:
            evidence = lookup.by_purl.get(purl_key)
            if evidence is None:
                package_key = normalize_purl_package_for_relation(purl_key)
                if package_key is not None:
                    evidence = lookup.by_package.get(package_key)
    if evidence is None:
        return DependencyRelation.UNKNOWN
    return evidence.relation


def relation_counts_for_components(
    components: Iterable[Any],
    lookup: ComponentRelationLookup,
) -> dict[str, int]:
    """Count dependency relations for inventory components with purl fallback."""
    counts = {
        DependencyRelation.DIRECT.value: 0,
        DependencyRelation.TRANSITIVE.value: 0,
        DependencyRelation.UNKNOWN.value: 0,
    }

    for component in components:
        relation = component_relation_for(component, lookup)
        counts[relation.value] += 1

    return counts


def relation_counts(
    component_ids: Iterable[Any],
    index: Mapping[Any, RelationEvidence],
) -> dict[str, int]:
    """Count dependency relations for inventory component ids."""
    counts = {
        DependencyRelation.DIRECT.value: 0,
        DependencyRelation.TRANSITIVE.value: 0,
        DependencyRelation.UNKNOWN.value: 0,
    }

    for component_id in component_ids:
        relation = component_relation(component_id, index)
        counts[relation.value] += 1

    return counts


def coverage_ratio(counts: Mapping[str, int]) -> float:
    """Return the ratio of inventory components with known relations."""
    total = sum(counts.values())
    if total == 0:
        return 0.0

    unknown = counts.get(DependencyRelation.UNKNOWN.value, 0)
    return (total - unknown) / total


def evidence_label(relation: DependencyRelation) -> str:
    """Return a stable evidence label for a dependency relation."""
    if relation == DependencyRelation.DIRECT:
        return "root_edge"
    if relation == DependencyRelation.TRANSITIVE:
        return "dependency_edge"
    return "inventory_only"
