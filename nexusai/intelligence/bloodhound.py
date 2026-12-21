"""Offline BloodHound OpenGraph JSON importer.

Consumes exported/constructed OpenGraph documents only. It creates identity
asset signals and explicit identity-edge signals from node/edge records. It
never queries BloodHound, runs Cypher, or infers unreported relationships.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from nexusai.intelligence.domain_signals import (
    DomainSignal,
    SecurityDomain,
    SignalKind,
    validate_domain_signal_batch,
)

MAX_REPORT_BYTES = 50 * 1024 * 1024
MAX_NODES = 100_000
MAX_EDGES = 250_000


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key!r}.")
        result[key] = value
    return result


def _text(value: Any, field: str, limit: int, *, required: bool = True) -> str:
    if not isinstance(value, str) or len(value) > limit or (required and not value.strip()):
        raise ValueError(f"{field} must be a {'non-empty ' if required else ''}string up to {limit} characters.")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} contains control characters.")
    return value.strip()


def _object(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be an object.")
    return value


def _asset_key(node_id: str, primary_kind: str) -> str:
    key = f"bloodhound:{primary_kind}:{node_id}"
    if len(key) > 512:
        raise ValueError("BloodHound normalized asset identity exceeds 512 characters.")
    return key


def parse_bloodhound_opengraph_json(payload: str) -> tuple[DomainSignal, ...]:
    """Parse the documented OpenGraph metadata/graph nodes and edges format.

    Edge references must use match_by='id'. Name/property matching is rejected
    because it can be ambiguous and would silently join distinct identities.
    """
    if not isinstance(payload, str):
        raise TypeError("BloodHound OpenGraph payload must be a string.")
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("BloodHound OpenGraph report exceeds the 50 MiB limit.")
    try:
        root = json.loads(payload, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("BloodHound OpenGraph report must be valid JSON.") from exc
    root = _object(root, "report")
    graph = _object(root.get("graph"), "graph")
    metadata = root.get("metadata", {})
    metadata = _object(metadata, "metadata")
    source_kind = _text(metadata.get("source_kind", "BloodHound OpenGraph"), "metadata.source_kind", 128)
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, list) or len(nodes) > MAX_NODES:
        raise ValueError("graph.nodes must be a list of at most 100000 nodes.")
    if not isinstance(edges, list) or len(edges) > MAX_EDGES:
        raise ValueError("graph.edges must be a list of at most 250000 edges.")

    digest = hashlib.sha256(
        json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    evidence_id = f"bloodhound-opengraph:{digest}"
    node_assets: dict[str, str] = {}
    signals: list[DomainSignal] = []

    for index, node_value in enumerate(nodes):
        node = _object(node_value, f"graph.nodes[{index}]")
        node_id = _text(node.get("id"), f"nodes[{index}].id", 512)
        kinds = node.get("kinds")
        if not isinstance(kinds, list) or not 1 <= len(kinds) <= 32:
            raise ValueError(f"nodes[{index}].kinds must contain 1 to 32 kind strings.")
        normalized_kinds = tuple(_text(kind, "node kind", 64) for kind in kinds)
        if len(set(normalized_kinds)) != len(normalized_kinds):
            raise ValueError(f"nodes[{index}].kinds contains duplicates.")
        if node_id in node_assets:
            raise ValueError(f"Duplicate BloodHound node id {node_id!r}.")
        properties = node.get("properties", {})
        properties = _object(properties, f"nodes[{index}].properties")
        asset = _asset_key(node_id, normalized_kinds[0])
        node_assets[node_id] = asset
        display = properties.get("name") or properties.get("displayname") or node_id
        display = _text(display, "node display name", 256)
        signal_hash = hashlib.sha256(f"{digest}:node:{node_id}".encode()).hexdigest()
        attrs = (("node_id", node_id), ("primary_kind", normalized_kinds[0]),
                 ("kinds", ",".join(normalized_kinds)))
        signals.append(DomainSignal(
            signal_id=f"bloodhound-node:{signal_hash}",
            domain=SecurityDomain.IDENTITY,
            kind=SignalKind.ASSET,
            source=source_kind,
            asset_key=asset,
            summary=f"BloodHound identity asset: {display}"[:500],
            evidence_ids=(evidence_id,),
            attributes=attrs,
        ))

    for index, edge_value in enumerate(edges):
        edge = _object(edge_value, f"graph.edges[{index}]")
        relationship_type = _text(edge.get("kind"), f"edges[{index}].kind", 128)
        start = _object(edge.get("start"), f"edges[{index}].start")
        end = _object(edge.get("end"), f"edges[{index}].end")
        for label, ref in (("start", start), ("end", end)):
            if ref.get("match_by") != "id":
                raise ValueError(f"edges[{index}].{label} must use match_by='id'.")
        source_id = _text(start.get("value"), f"edges[{index}].start.value", 512)
        target_id = _text(end.get("value"), f"edges[{index}].end.value", 512)
        if source_id not in node_assets or target_id not in node_assets:
            raise ValueError(f"edges[{index}] references a node ID not declared in graph.nodes.")
        edge_hash = hashlib.sha256(
            f"{digest}:edge:{index}:{source_id}:{relationship_type}:{target_id}".encode()
        ).hexdigest()
        signals.append(DomainSignal(
            signal_id=f"bloodhound-edge:{edge_hash}",
            domain=SecurityDomain.IDENTITY,
            kind=SignalKind.IDENTITY_EDGE,
            source=source_kind,
            asset_key=node_assets[source_id],
            summary=f"Explicit identity relationship: {relationship_type}",
            evidence_ids=(evidence_id,),
            attributes=(
                ("target_asset", node_assets[target_id]),
                ("relationship_type", relationship_type),
                ("source_node_id", source_id),
                ("target_node_id", target_id),
            ),
        ))
        if len(signals) > MAX_NODES + MAX_EDGES:
            raise ValueError("BloodHound expanded signal batch exceeds its limit.")
    return validate_domain_signal_batch(tuple(signals), max_signals=MAX_NODES + MAX_EDGES)
