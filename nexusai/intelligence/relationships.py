"""Bounded relationship-graph analysis using only explicit evidence-backed edges."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

MAX_RELATIONSHIPS = 10_000
MAX_START_TARGETS = 10_000
MAX_PATH_EXPANSIONS = 100_000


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
        if len(self.relationship_type) > 100 or len(self.observation_id) > 128:
            raise ValueError("Relationship type or observation ID exceeds its size limit.")
        if any(ord(char) < 32 for value in (
            self.source_asset, self.target_asset, self.relationship_type, self.observation_id,
        ) for char in value):
            raise ValueError("Relationship identifiers must not contain control characters.")
        if not isinstance(self.evidence_ids, tuple) or not 1 <= len(self.evidence_ids) <= 64:
            raise ValueError("Relationships require 1 to 64 bounded evidence references.")
        if any(
            not isinstance(item, str) or not item.strip() or len(item) > 128
            for item in self.evidence_ids
        ):
            raise ValueError("Relationship evidence references must be bounded non-empty strings.")
        if any(ord(char) < 32 for item in self.evidence_ids for char in item):
            raise ValueError("Relationship evidence references must not contain control characters.")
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
    def bounded_identifiers(values: Iterable[str], field: str) -> tuple[str, ...]:
        if isinstance(values, (str, bytes)):
            raise TypeError(f"{field} must be an iterable of identifiers, not a string.")
        collected: set[str] = set()
        for value in values:
            if not isinstance(value, str) or not value.strip() or len(value) > 512:
                raise ValueError(f"{field} identifiers must be non-empty strings up to 512 characters.")
            if any(ord(char) < 32 for char in value):
                raise ValueError(f"{field} identifiers must not contain control characters.")
            collected.add(value)
            if len(collected) > MAX_START_TARGETS:
                raise ValueError(f"{field} exceeds {MAX_START_TARGETS} identifiers.")
        return tuple(sorted(collected))

    starts = bounded_identifiers(start_assets, "start_assets")
    targets = frozenset(bounded_identifiers(target_assets, "target_assets"))
    if not starts or not targets:
        raise ValueError("At least one start and target asset are required.")

    adjacency: dict[str, list[AssetRelationship]] = {}
    edge_keys: set[tuple[str, str, str, str]] = set()
    for count, edge in enumerate(relationships, start=1):
        if count > MAX_RELATIONSHIPS:
            raise ValueError(f"Relationship graph exceeds {MAX_RELATIONSHIPS} edges.")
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
    expansions = 0

    def walk(
        current: str,
        assets: tuple[str, ...],
        types: tuple[str, ...],
        observations: tuple[str, ...],
        evidence: tuple[str, ...],
    ) -> None:
        nonlocal expansions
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
            expansions += 1
            if expansions > MAX_PATH_EXPANSIONS:
                raise ValueError(f"Relationship path search exceeds {MAX_PATH_EXPANSIONS} expansions.")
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
