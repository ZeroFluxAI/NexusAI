"""Conservative, evidence-backed asset identity claim resolution.

This module resolves only explicit source claims. It does not discover assets,
guess that two identifiers refer to the same object, or silently merge conflicts.
"""
from __future__ import annotations

from dataclasses import dataclass

from nexusai.intelligence.correlation import SignalConfidence


_CONFIDENCE_RANK = {
    SignalConfidence.UNKNOWN: 0,
    SignalConfidence.LOW: 1,
    SignalConfidence.MEDIUM: 2,
    SignalConfidence.HIGH: 3,
}


@dataclass(frozen=True, slots=True)
class AssetIdentityClaim:
    claim_id: str
    source: str
    namespace: str
    observed_id: str
    canonical_id: str
    confidence: SignalConfidence
    evidence_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        for field in ("claim_id", "source", "namespace", "observed_id", "canonical_id"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} must be a non-empty string.")
        if len(self.claim_id) > 128 or len(self.source) > 128 or len(self.namespace) > 128:
            raise ValueError("Claim ID, source, and namespace are limited to 128 characters.")
        if len(self.observed_id) > 512 or len(self.canonical_id) > 512:
            raise ValueError("Observed and canonical identifiers are limited to 512 characters.")
        if not isinstance(self.confidence, SignalConfidence):
            raise TypeError("confidence must be a SignalConfidence.")
        if not isinstance(self.evidence_ids, tuple):
            raise TypeError("evidence_ids must be an immutable tuple.")
        if not self.evidence_ids:
            raise ValueError("Identity claims require at least one evidence reference.")
        if any(not isinstance(item, str) or not item.strip() or len(item) > 128 for item in self.evidence_ids):
            raise ValueError("Evidence references must be non-empty strings up to 128 characters.")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("Evidence references must be unique.")


@dataclass(frozen=True, slots=True)
class AssetIdentityResolution:
    namespace: str
    observed_id: str
    canonical_id: str | None
    candidate_canonical_ids: tuple[str, ...]
    claim_ids: tuple[str, ...]
    sources: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    confidence: SignalConfidence
    independently_sourced: bool
    conflicted: bool


def resolve_asset_identities(
    claims: tuple[AssetIdentityClaim, ...],
    *,
    max_claims: int = 100_000,
) -> tuple[AssetIdentityResolution, ...]:
    """Resolve exact namespace/observed-ID groups; leave collisions unresolved."""
    if type(max_claims) is not int or not 1 <= max_claims <= 100_000:
        raise ValueError("max_claims must be an integer from 1 to 100000.")
    if not isinstance(claims, tuple):
        raise TypeError("claims must be supplied as an immutable tuple.")
    if len(claims) > max_claims:
        raise ValueError("Identity claim batch exceeds max_claims.")
    groups: dict[tuple[str, str], list[AssetIdentityClaim]] = {}
    seen: set[str] = set()
    for claim in claims:
        if not isinstance(claim, AssetIdentityClaim):
            raise TypeError("All identity claims must be AssetIdentityClaim instances.")
        if claim.claim_id in seen:
            raise ValueError("Duplicate claim_id in identity claim batch.")
        seen.add(claim.claim_id)
        key = (claim.namespace.strip(), claim.observed_id.strip())
        groups.setdefault(key, []).append(claim)

    results = []
    for (namespace, observed_id), items in sorted(groups.items()):
        candidates = tuple(sorted({item.canonical_id.strip() for item in items}))
        sources = tuple(sorted({item.source.strip() for item in items}))
        conflicted = len(candidates) > 1
        confidence = (
            SignalConfidence.UNKNOWN
            if conflicted
            else min((item.confidence for item in items), key=_CONFIDENCE_RANK.__getitem__)
        )
        results.append(AssetIdentityResolution(
            namespace=namespace,
            observed_id=observed_id,
            canonical_id=None if conflicted else candidates[0],
            candidate_canonical_ids=candidates,
            claim_ids=tuple(sorted(item.claim_id for item in items)),
            sources=sources,
            evidence_ids=tuple(sorted({e for item in items for e in item.evidence_ids})),
            confidence=confidence,
            independently_sourced=len(sources) > 1,
            conflicted=conflicted,
        ))
    return tuple(results)
