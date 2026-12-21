"""Bounded relationship-graph analysis using only explicit evidence-backed edges."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AssetRelationship:
    source_asset: str
    target_asset: str
    relationship_type: str
    observation_id: str
    evidence_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        for field in ("source_asset", "target_asset", "relationship_type", "observation_id"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} must be a non-empty string.")
        if self.source_asset == self.target_asset:
            raise ValueError("Self-referential relationships are not supported.")
        if len(self.source_asset) > 512 or len(self.target_asset) > 512:
            raise ValueError("Asset identifiers exceed the 512-character limit.")
        if len(self.relationship_type) > 100:
            raise ValueError("relationship_type exceeds the 100-character limit.")
        if not self.evidence_ids:
            raise ValueError("Relationships require at least one evidence reference.")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("Relationship evidence IDs must be unique.")


@dataclass(frozen=True, slots=True)
class RelationshipPath:
    assets: tuple[str, ...]
    relationship_types: tuple[str, ...]
    observation_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]


def enumerate_explicit_paths(
    relationships: Iterable[AssetRelationship],
    *,
    start_assets: Iterable[str],
    target_assets: Iterable[str],
    max_depth: int = 4,
    max_paths: int = 50,
) -> tuple[RelationshipPath, ...]:
    """Enumerate simple directed paths; never infer a missing relationship."""
    if type(max_depth) is not int or not 1 <= max_depth <= 8:
        raise ValueError("max_depth must be an integer from 1 to 8.")
    if type(max_paths) is not int or not 1 <= max_paths <= 100:
        raise ValueError("max_paths must be an integer from 1 to 100.")
    starts = tuple(sorted(set(start_assets)))
    targets = frozenset(target_assets)
    if not starts or not targets:
        raise ValueError("At least one start and target asset are required.")
    if any(not isinstance(x, str) or not x.strip() for x in (*starts, *targets)):
        raise ValueError("Start and target asset identifiers must be non-empty strings.")

    adjacency: dict[str, list[AssetRelationship]] = {}
    edge_keys: set[tuple[str, str, str, str]] = set()
    for edge in relationships:
        if not isinstance(edge, AssetRelationship):
            raise TypeError("All relationships must be AssetRelationship instances.")
        key = (edge.source_asset, edge.target_asset, edge.relationship_type, edge.observation_id)
        if key in edge_keys:
            raise ValueError("Duplicate relationship edge.")
        edge_keys.add(key)
        adjacency.setdefault(edge.source_asset, []).append(edge)
    for edges in adjacency.values():
        edges.sort(key=lambda e: (e.target_asset, e.relationship_type, e.observation_id))

    results: list[RelationshipPath] = []

    def walk(
        current: str,
        assets: tuple[str, ...],
        types: tuple[str, ...],
        observations: tuple[str, ...],
        evidence: tuple[str, ...],
    ) -> None:
        if len(results) >= max_paths:
            return
        if current in targets and len(assets) > 1:
            results.append(RelationshipPath(
                assets=assets,
                relationship_types=types,
                observation_ids=observations,
                evidence_ids=tuple(sorted(set(evidence))),
            ))
            return
        if len(types) >= max_depth:
            return
        for edge in adjacency.get(current, ()):
            if edge.target_asset in assets:
                continue
            walk(
                edge.target_asset,
                assets + (edge.target_asset,),
                types + (edge.relationship_type,),
                observations + (edge.observation_id,),
                evidence + edge.evidence_ids,
            )
            if len(results) >= max_paths:
                return

    for start in starts:
        walk(start, (start,), (), (), ())
        if len(results) >= max_paths:
            break
    return tuple(results)
