"""Typed, provenance-preserving domain signals for Phase 2 ingestion boundaries.

These records normalize metadata only. They do not collect telemetry or connect
to external platforms. Raw vendor payloads should be parsed by dedicated
adapters before constructing these types.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from nexusai.intelligence.relationships import AssetRelationship


class SecurityDomain(StrEnum):
    NETWORK = "network"
    CLOUD = "cloud"
    KUBERNETES = "kubernetes"
    IDENTITY = "identity"


class SignalKind(StrEnum):
    ASSET = "asset"
    EXPOSURE = "exposure"
    CONFIGURATION = "configuration"
    DETECTION = "detection"
    IDENTITY_EDGE = "identity_edge"
    NETWORK_EDGE = "network_edge"


@dataclass(frozen=True, slots=True)
class DomainSignal:
    signal_id: str
    domain: SecurityDomain
    kind: SignalKind
    source: str
    asset_key: str
    summary: str
    evidence_ids: tuple[str, ...]
    attributes: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        for field in ("signal_id", "source", "asset_key", "summary"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} must be a non-empty string.")
        if not isinstance(self.domain, SecurityDomain):
            raise TypeError("domain must be a SecurityDomain.")
        if not isinstance(self.kind, SignalKind):
            raise TypeError("kind must be a SignalKind.")
        if any(ord(char) < 32 for value in (self.signal_id, self.source, self.asset_key, self.summary) for char in value):
            raise ValueError("Signal text fields must not contain control characters.")
        if len(self.signal_id) > 128 or len(self.source) > 128:
            raise ValueError("signal_id and source are limited to 128 characters.")
        if len(self.asset_key) > 512 or len(self.summary) > 500:
            raise ValueError("asset_key or summary exceeds its size limit.")
        if not isinstance(self.evidence_ids, tuple):
            raise TypeError("evidence_ids must be an immutable tuple.")
        if not self.evidence_ids:
            raise ValueError("Domain signals require at least one evidence reference.")
        if any(not isinstance(x, str) or not x.strip() or len(x) > 128 for x in self.evidence_ids):
            raise ValueError("Evidence references must be non-empty strings up to 128 characters.")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("Evidence references must be unique.")
        if not isinstance(self.attributes, tuple):
            raise TypeError("attributes must be an immutable tuple.")
        if len(self.attributes) > 32:
            raise ValueError("At most 32 normalized attributes are allowed.")
        keys: set[str] = set()
        for pair in self.attributes:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise TypeError("Each attribute must be a (key, value) tuple.")
            key, value = pair
            if not isinstance(key, str) or not key.strip() or len(key) > 64:
                raise ValueError("Attribute keys must be non-empty strings up to 64 characters.")
            if not isinstance(value, str) or len(value) > 512:
                raise ValueError("Attribute values must be strings up to 512 characters.")
            if key in keys:
                raise ValueError("Attribute keys must be unique.")
            keys.add(key)


def relationship_from_signal(signal: DomainSignal) -> AssetRelationship:
    """Convert an explicitly typed edge signal; never infer a relationship."""
    if not isinstance(signal, DomainSignal):
        raise TypeError("signal must be a DomainSignal.")
    if signal.kind not in {SignalKind.IDENTITY_EDGE, SignalKind.NETWORK_EDGE}:
        raise ValueError("Only explicit identity_edge or network_edge signals form relationships.")
    attributes = dict(signal.attributes)
    target = attributes.get("target_asset")
    relationship_type = attributes.get("relationship_type")
    if not target or not relationship_type:
        raise ValueError("Edge signals require target_asset and relationship_type attributes.")
    return AssetRelationship(
        source_asset=signal.asset_key,
        target_asset=target,
        relationship_type=relationship_type,
        observation_id=signal.signal_id,
        evidence_ids=signal.evidence_ids,
    )


def validate_domain_signal_batch(
    signals: tuple[DomainSignal, ...],
    *,
    max_signals: int = 10_000,
) -> tuple[DomainSignal, ...]:
    """Validate bounded typed batches and reject duplicate signal identities."""
    if type(max_signals) is not int or not 1 <= max_signals <= 100_000:
        raise ValueError("max_signals must be an integer from 1 to 100000.")
    if not isinstance(signals, tuple):
        raise TypeError("signals must be supplied as an immutable tuple.")
    if len(signals) > max_signals:
        raise ValueError("Signal batch exceeds max_signals.")
    ids: set[str] = set()
    for signal in signals:
        if not isinstance(signal, DomainSignal):
            raise TypeError("All batch members must be DomainSignal instances.")
        if signal.signal_id in ids:
            raise ValueError("Duplicate signal_id in batch.")
        ids.add(signal.signal_id)
    return signals
