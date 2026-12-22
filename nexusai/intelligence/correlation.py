"""Deterministic cross-domain correlation and explainable prioritization.

This module consumes already-collected metadata. It does not discover assets,
validate vulnerabilities, infer exploit paths, or authorize security activity.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum


class SignalSeverity(StrEnum):
    UNKNOWN = "unknown"
    INFO = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SignalConfidence(StrEnum):
    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


_SEVERITY_POINTS = {
    SignalSeverity.UNKNOWN: 0,
    SignalSeverity.INFO: 2,
    SignalSeverity.LOW: 10,
    SignalSeverity.MEDIUM: 25,
    SignalSeverity.HIGH: 40,
    SignalSeverity.CRITICAL: 50,
}
MAX_CORRELATION_OBSERVATIONS = 100_000
MAX_OBSERVATIONS_PER_GROUP = 10_000
MAX_EVIDENCE_PER_GROUP = 10_000

_CONFIDENCE_MULTIPLIER = {
    SignalConfidence.UNKNOWN: 0.50,
    SignalConfidence.LOW: 0.60,
    SignalConfidence.MEDIUM: 0.80,
    SignalConfidence.HIGH: 1.00,
}


@dataclass(frozen=True, slots=True)
class SecurityObservation:
    observation_id: str
    source: str
    domain: str
    asset_key: str
    weakness_key: str
    title: str
    confidence: SignalConfidence = SignalConfidence.UNKNOWN
    evidence_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for field in ("observation_id", "source", "domain", "asset_key", "weakness_key", "title"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} must be a non-empty string.")
        if (
            len(self.observation_id) > 128
            or len(self.source) > 128
            or len(self.domain) > 64
            or len(self.title) > 300
            or len(self.asset_key) > 512
            or len(self.weakness_key) > 256
        ):
            raise ValueError("Observation identity or title exceeds its size limit.")
        if not isinstance(self.confidence, SignalConfidence):
            raise TypeError("confidence must be a SignalConfidence.")
        if any(ord(char) < 32 for field in (
            "observation_id", "source", "domain", "asset_key", "weakness_key", "title",
        ) for char in getattr(self, field)):
            raise ValueError("Observation text must not contain control characters.")
        if not isinstance(self.evidence_ids, tuple):
            raise TypeError("evidence_ids must be an immutable tuple.")
        if len(self.evidence_ids) > 64 or any(
            not isinstance(item, str) or not item.strip() or len(item) > 128
            or any(ord(char) < 32 for char in item)
            for item in self.evidence_ids
        ):
            raise ValueError("Evidence IDs must be at most 64 non-empty strings up to 128 characters without controls.")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("evidence_ids must be unique.")


@dataclass(frozen=True, slots=True)
class CorrelationGroup:
    asset_key: str
    weakness_key: str
    observation_ids: tuple[str, ...]
    sources: tuple[str, ...]
    domains: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    independently_sourced: bool


def correlate_observations(
    observations: Iterable[SecurityObservation],
) -> tuple[CorrelationGroup, ...]:
    """Group exact asset/weakness matches without upgrading their trust state."""
    groups: dict[tuple[str, str], list[SecurityObservation]] = {}
    seen_ids: set[str] = set()
    for count, item in enumerate(observations, start=1):
        if count > MAX_CORRELATION_OBSERVATIONS:
            raise ValueError(f"Correlation input exceeds {MAX_CORRELATION_OBSERVATIONS} observations.")
        if not isinstance(item, SecurityObservation):
            raise TypeError("All inputs must be SecurityObservation instances.")
        if item.observation_id in seen_ids:
            raise ValueError("Duplicate observation_id in correlation input.")
        seen_ids.add(item.observation_id)
        key = (item.asset_key.strip().casefold(), item.weakness_key.strip().casefold())
        bucket = groups.setdefault(key, [])
        if len(bucket) >= MAX_OBSERVATIONS_PER_GROUP:
            raise ValueError("Correlation group exceeds 10000 observations.")
        bucket.append(item)

    result = []
    for (asset_key, weakness_key), items in sorted(groups.items()):
        sources = tuple(sorted({item.source for item in items}))
        evidence_ids = tuple(sorted({e for item in items for e in item.evidence_ids}))
        if len(sources) > 256 or len(evidence_ids) > MAX_EVIDENCE_PER_GROUP:
            raise ValueError("Correlation group exceeds its source/evidence metadata limit.")
        result.append(CorrelationGroup(
            asset_key=asset_key,
            weakness_key=weakness_key,
            observation_ids=tuple(sorted(item.observation_id for item in items)),
            sources=sources,
            domains=tuple(sorted({item.domain for item in items})),
            evidence_ids=evidence_ids,
            independently_sourced=len(sources) > 1,
        ))
    return tuple(result)


@dataclass(frozen=True, slots=True)
class RiskInput:
    severity: SignalSeverity
    confidence: SignalConfidence
    internet_exposed: bool = False
    asset_criticality: int = 0
    exploitability: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.severity, SignalSeverity):
            raise TypeError("severity must be a SignalSeverity.")
        if not isinstance(self.confidence, SignalConfidence):
            raise TypeError("confidence must be a SignalConfidence.")
        if type(self.internet_exposed) is not bool:
            raise TypeError("internet_exposed must be a boolean.")
        for field in ("asset_criticality", "exploitability"):
            value = getattr(self, field)
            if type(value) is not int or not 0 <= value <= 5:
                raise ValueError(f"{field} must be an integer from 0 to 5.")


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    score: int
    band: str
    confidence: SignalConfidence
    factors: tuple[str, ...]
    methodology: str = "nexusai-priority-v1"


def assess_risk(item: RiskInput) -> RiskAssessment:
    """Return a transparent 0-100 prioritization score, not a CVSS score."""
    raw = _SEVERITY_POINTS[item.severity]
    factors = [f"severity:{item.severity.value}=+{raw}"]
    if item.internet_exposed:
        raw += 20
        factors.append("internet_exposed=+20")
    criticality_points = item.asset_criticality * 2
    raw += criticality_points
    factors.append(f"asset_criticality:{item.asset_criticality}=+{criticality_points}")
    exploitability_points = item.exploitability * 2
    raw += exploitability_points
    factors.append(f"exploitability:{item.exploitability}=+{exploitability_points}")
    multiplier = _CONFIDENCE_MULTIPLIER[item.confidence]
    score = min(100, round(raw * multiplier))
    factors.append(f"confidence_multiplier:{multiplier:.2f}")
    band = (
        "critical" if score >= 80 else
        "high" if score >= 60 else
        "moderate" if score >= 35 else
        "low" if score > 0 else "informational"
    )
    return RiskAssessment(score, band, item.confidence, tuple(factors))
