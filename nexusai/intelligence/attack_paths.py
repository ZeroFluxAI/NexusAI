"""Evidence-backed attack-path candidates from explicit relationship evidence.

These are graph paths, not proof of exploitability. All edges must be supplied
by a caller and retain their observation/evidence provenance.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from nexusai.intelligence.relationships import (
    AssetRelationship, RelationshipPath, enumerate_explicit_paths,
    MAX_RELATIONSHIPS, MAX_START_TARGETS,
)


@dataclass(frozen=True, slots=True)
class AttackPathCandidate:
    path_id: str
    entry_asset: str
    target_asset: str
    assets: tuple[str, ...]
    relationship_types: tuple[str, ...]
    observation_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    source_names: tuple[str, ...]
    independently_sourced: bool
    evidence_strength: str
    methodology: str = "nexusai-explicit-attack-path-v1"
    is_exploitability_proof: bool = False


def analyze_evidence_backed_attack_paths(
    relationships: Sequence[AssetRelationship],
    *,
    start_assets: Sequence[str],
    target_assets: Sequence[str],
    source_by_observation_id: Mapping[str, str],
    max_depth: int = 4,
    max_paths: int = 50,
) -> tuple[AttackPathCandidate, ...]:
    """Enumerate paths and attach exact edge source/evidence provenance.

    source_by_observation_id must map every supplied edge observation ID to
    its actual source name. Missing or extra mappings are rejected.
    """
    if not isinstance(relationships, Sequence) or isinstance(relationships, (str, bytes)):
        raise TypeError("relationships must be a sequence of AssetRelationship objects.")
    if not isinstance(source_by_observation_id, Mapping):
        raise TypeError("source_by_observation_id must be a mapping.")
    if len(relationships) > MAX_RELATIONSHIPS:
        raise ValueError(f"Attack-path input exceeds {MAX_RELATIONSHIPS} relationships.")
    if not isinstance(start_assets, Sequence) or isinstance(start_assets, (str, bytes)):
        raise TypeError("start_assets must be a sequence, not a string.")
    if len(start_assets) > MAX_START_TARGETS:
        raise ValueError(f"start_assets exceeds {MAX_START_TARGETS} identifiers.")
    if not isinstance(target_assets, Sequence) or isinstance(target_assets, (str, bytes)):
        raise TypeError("target_assets must be a sequence, not a string.")
    if len(target_assets) > MAX_START_TARGETS:
        raise ValueError(f"target_assets exceeds {MAX_START_TARGETS} identifiers.")
    if len(source_by_observation_id) > MAX_RELATIONSHIPS:
        raise ValueError(f"Source mapping exceeds {MAX_RELATIONSHIPS} entries.")
    edges_list = []
    for edge in relationships:
        if len(edges_list) >= MAX_RELATIONSHIPS:
            raise ValueError(f"Attack-path input exceeds {MAX_RELATIONSHIPS} relationships.")
        edges_list.append(edge)
    edges = tuple(edges_list)
    observation_ids = [edge.observation_id for edge in edges if isinstance(edge, AssetRelationship)]
    if len(observation_ids) != len(edges):
        raise TypeError("All relationships must be AssetRelationship instances.")
    if len(set(observation_ids)) != len(observation_ids):
        raise ValueError("Relationship observation IDs must be unique.")
    if set(source_by_observation_id) != set(observation_ids):
        raise ValueError("Source mapping must contain exactly one entry for every relationship observation ID.")
    for observation_id, source in source_by_observation_id.items():
        if (
            not isinstance(source, str) or not source.strip() or len(source) > 128
            or any(ord(char) < 32 for char in source)
        ):
            raise ValueError("Relationship sources must be non-empty strings up to 128 characters without controls.")

    paths: tuple[RelationshipPath, ...] = enumerate_explicit_paths(
        edges, start_assets=start_assets, target_assets=target_assets,
        max_depth=max_depth, max_paths=max_paths,
    )
    candidates: list[AttackPathCandidate] = []
    for path in paths:
        sources = tuple(sorted({source_by_observation_id[item] for item in path.observation_ids}))
        independently_sourced = len(sources) > 1
        evidence_strength = "multi-source" if independently_sourced else "single-source"
        identity = json.dumps(
            [path.assets, path.relationship_types, path.observation_ids, path.evidence_ids],
            ensure_ascii=False, separators=(",", ":"),
        )
        path_id = "nexusai-path:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()
        candidates.append(AttackPathCandidate(
            path_id=path_id,
            entry_asset=path.assets[0],
            target_asset=path.assets[-1],
            assets=path.assets,
            relationship_types=path.relationship_types,
            observation_ids=path.observation_ids,
            evidence_ids=path.evidence_ids,
            source_names=sources,
            independently_sourced=independently_sourced,
            evidence_strength=evidence_strength,
        ))
    return tuple(candidates)
