"""Evidence quality scoring independent from severity and exploitability.

The score measures provenance and validation characteristics supplied by a
caller. It is not a probability, confidence replacement, or vulnerability
severity. Missing inputs earn no points; no property is inferred from text.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class EvidenceQualityInput:
    """Explicit, auditable evidence attributes for one finding or observation."""

    has_source_identity: bool = False
    has_collection_timestamp: bool = False
    has_integrity_digest: bool = False
    has_raw_artifact_reference: bool = False
    has_asset_identity: bool = False
    has_reproduction_steps: bool = False
    independently_verified: bool = False
    independent_source_count: int = 0
    evidence_item_count: int = 0

    def __post_init__(self) -> None:
        for field in (
            "has_source_identity",
            "has_collection_timestamp",
            "has_integrity_digest",
            "has_raw_artifact_reference",
            "has_asset_identity",
            "has_reproduction_steps",
            "independently_verified",
        ):
            if type(getattr(self, field)) is not bool:
                raise TypeError(f"{field} must be a boolean.")
        for field, maximum in (("independent_source_count", 100), ("evidence_item_count", 10_000)):
            value = getattr(self, field)
            if type(value) is not int or not 0 <= value <= maximum:
                raise ValueError(f"{field} must be an integer from 0 to {maximum}.")
        if self.independently_verified and self.independent_source_count < 1:
            raise ValueError("Independent verification requires at least one independent source.")
        if self.independent_source_count > self.evidence_item_count:
            raise ValueError("Independent source count cannot exceed evidence item count.")


@dataclass(frozen=True, slots=True)
class EvidenceQualityAssessment:
    score: int
    band: str
    factors: tuple[str, ...]
    methodology: str = "nexusai-evidence-quality-v1"


def assess_evidence_quality(item: EvidenceQualityInput) -> EvidenceQualityAssessment:
    """Score explicit evidence properties with a deterministic 0-100 rubric.

    Weights: source identity 15, timestamp 10, integrity digest 15, raw
    artifact reference 15, asset identity 10, reproduction steps 10,
    independent verification 15, and two or more independent sources 10.
    Evidence counts alone never add points.
    """
    if not isinstance(item, EvidenceQualityInput):
        raise TypeError("item must be an EvidenceQualityInput.")
    score = 0
    factors: list[str] = []
    checks = (
        ("source_identity", item.has_source_identity, 15),
        ("collection_timestamp", item.has_collection_timestamp, 10),
        ("integrity_digest", item.has_integrity_digest, 15),
        ("raw_artifact_reference", item.has_raw_artifact_reference, 15),
        ("asset_identity", item.has_asset_identity, 10),
        ("reproduction_steps", item.has_reproduction_steps, 10),
        ("independent_verification", item.independently_verified, 15),
    )
    for name, present, points in checks:
        awarded = points if present else 0
        score += awarded
        factors.append(f"{name}:{'present' if present else 'missing'}=+{awarded}")
    multiple_sources = item.independent_source_count >= 2
    score += 10 if multiple_sources else 0
    factors.append(
        f"independent_sources:{item.independent_source_count}="
        f"+{10 if multiple_sources else 0}"
    )
    band = (
        "strong" if score >= 80 else
        "good" if score >= 60 else
        "limited" if score >= 35 else
        "weak"
    )
    return EvidenceQualityAssessment(score, band, tuple(factors))
