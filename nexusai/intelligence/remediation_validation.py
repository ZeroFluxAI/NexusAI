"""Evidence-aware remediation retest assessment.

A clean retest is reported as not-observed, never as proof of remediation.
A resolved status requires explicit human verification and linked evidence.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RemediationRetestResult:
    finding_fingerprint: str
    status: str
    baseline_present: bool
    retest_present: bool
    retest_complete: bool
    evidence_ids: tuple[str, ...]
    verified_by: str | None
    explanation: str


def validate_remediation_retest(
    baseline_fingerprints: tuple[str, ...],
    retest_fingerprints: tuple[str, ...],
    *,
    retest_complete: bool,
    evidence_ids: tuple[str, ...],
    verified_by: str | None = None,
) -> tuple[RemediationRetestResult, ...]:
    """Compare exact finding fingerprints from a controlled before/after retest."""
    for name, values in (
        ("baseline_fingerprints", baseline_fingerprints),
        ("retest_fingerprints", retest_fingerprints),
        ("evidence_ids", evidence_ids),
    ):
        if not isinstance(values, tuple):
            raise TypeError(f"{name} must be an immutable tuple.")
        if len(values) > 100_000:
            raise ValueError(f"{name} exceeds the supported limit.")
        if any(
            not isinstance(value, str) or not value.strip() or len(value) > 256
            for value in values
        ):
            raise ValueError(f"{name} must contain non-empty bounded strings.")
        if len(values) != len(set(values)):
            raise ValueError(f"{name} must not contain duplicates.")
    if type(retest_complete) is not bool:
        raise TypeError("retest_complete must be a boolean.")
    if verified_by is not None and (
        not isinstance(verified_by, str) or not verified_by.strip() or len(verified_by) > 128
    ):
        raise ValueError("verified_by must be a non-empty bounded identity when supplied.")

    retest = set(retest_fingerprints)
    results = []
    for fingerprint in sorted(set(baseline_fingerprints)):
        present = fingerprint in retest
        if not retest_complete:
            status = "inconclusive"
            explanation = "Retest was incomplete; no remediation conclusion is supported."
        elif present:
            status = "still_observed"
            explanation = "The exact baseline finding remains present in the retest."
        elif verified_by is not None and evidence_ids:
            status = "human_verified_resolved"
            explanation = (
                "The exact finding was not observed in a complete retest and a human "
                "verifier supplied linked evidence; retain the evidence for audit."
            )
        else:
            status = "not_observed_on_retest"
            explanation = (
                "The exact finding was not observed in the complete retest. "
                "This alone does not prove remediation; human verification is required."
            )
        results.append(RemediationRetestResult(
            fingerprint, status, True, present, retest_complete,
            evidence_ids, verified_by, explanation,
        ))
    return tuple(results)
