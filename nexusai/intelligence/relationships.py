"""Bounded relationship-graph analysis using only explicit evidence-backed edges."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


MAX_RELATIONSHIPS = 10_000
MAX_ASSET_IDENTIFIERS = 10_000
MAX_EVIDENCE_IDS_PER_RELATIONSHIP = 64
MAX_PATH_EXPANSIONS = 100_000


@dataclass(frozen=True, slots=True)
class AssetRelationship:
    source_asset: str
    target_asset: str
    relationship_type: str
    observation_id: str
    evidence_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        limits = {
            "source_asset": 512,
            "target_asset": 512,
            "relationship_type": 100,
            "observation_id": 128,
        }
        for field, limit in limits.items():
            value = getattr(self, field)
            if (
                not isinstance(value, str) or not value.strip() or len(value) > limit
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
            ):
                raise ValueError(f"{field} must be a bounded non-empty string without control characters.")
        if self.source_asset == self.target_asset:
            raise ValueError("Self-referential relationships are not supported.")
        if not isinstance(self.evidence_ids, tuple):
            raise TypeError("evidence_ids must be an immutable tuple.")
        if not self.evidence_ids or len(self.evidence_ids) > MAX_EVIDENCE_IDS_PER_RELATIONSHIP:
            raise ValueError("Relationships require 1 to 64 evidence references.")
        if any(
            not isinstance(item, str) or not item.strip() or len(item) > 128
            or any(ord(char) < 32 or ord(char) == 127 for char in item)
            for item in self.evidence_ids
        ):
            raise ValueError("Evidence IDs must be bounded non-empty strings without control characters.")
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
    max_expansions: int = MAX_PATH_EXPANSIONS,
) -> tuple[RelationshipPath, ...]:
    """Enumerate simple directed paths; never infer a missing relationship."""
    if type(max_depth) is not int or not 1 <= max_depth <= 8:
        raise ValueError("max_depth must be an integer from 1 to 8.")
    if type(max_paths) is not int or not 1 <= max_paths <= 100:
        raise ValueError("max_paths must be an integer from 1 to 100.")
    if type(max_expansions) is not int or not 1 <= max_expansions <= 1_000_000:
        raise ValueError("max_expansions must be an integer from 1 to 1000000.")
    def bounded_asset_set(values: Iterable[str], field: str) -> tuple[str, ...]:
        if isinstance(values, (str, bytes)):
            raise TypeError(f"{field} must be an iterable of asset identifiers, not a string.")
        unique: set[str] = set()
        count = 0
        for value in values:
            count += 1
            if count > MAX_ASSET_IDENTIFIERS:
                raise ValueError(f"{field} exceeds the {MAX_ASSET_IDENTIFIERS} identifier limit.")
            if (
                not isinstance(value, str) or not value.strip()
                or len(value) > 512
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
            ):
                raise ValueError(f"{field} must contain bounded non-empty asset identifiers.")
            unique.add(value)
        return tuple(sorted(unique))

    starts = bounded_asset_set(start_assets, "start_assets")
    targets = frozenset(bounded_asset_set(target_assets, "target_assets"))
    if not starts or not targets:
        raise ValueError("At least one start and target asset are required.")

    adjacency: dict[str, list[AssetRelationship]] = {}
    edge_keys: set[tuple[str, str, str, str]] = set()
    relationship_count = 0
    for edge in relationships:
        relationship_count += 1
        if relationship_count > MAX_RELATIONSHIPS:
            raise ValueError(f"relationships exceeds the {MAX_RELATIONSHIPS} edge limit.")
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
        expansions += 1
        if expansions > max_expansions:
            raise ValueError(f"Relationship traversal exceeds the {max_expansions} expansion limit.")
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
