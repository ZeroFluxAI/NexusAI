"""Offline evaluation of NexusAI priority scores against labeled benchmarks.

The metric evaluates ordinal triage bands. It does not interpret the existing
priority score as a probability and does not automatically tune production
weights.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


_BANDS = ("informational", "low", "moderate", "high", "critical")
_LABEL_TO_INDEX = {name: index for index, name in enumerate(_BANDS)}


@dataclass(frozen=True, slots=True)
class RiskBenchmarkCase:
    case_id: str
    predicted_score: int
    observed_band: str

    def __post_init__(self) -> None:
        if not isinstance(self.case_id, str) or not self.case_id.strip() or len(self.case_id) > 128:
            raise ValueError("case_id must be a non-empty string up to 128 characters.")
        if type(self.predicted_score) is not int or not 0 <= self.predicted_score <= 100:
            raise ValueError("predicted_score must be an integer from 0 to 100.")
        if not isinstance(self.observed_band, str) or self.observed_band not in _LABEL_TO_INDEX:
            raise ValueError(f"observed_band must be one of {_BANDS}.")


@dataclass(frozen=True, slots=True)
class RiskCalibrationReport:
    sample_count: int
    band_accuracy: float
    mean_absolute_band_error: float
    mean_signed_band_error: float
    confusion_matrix: tuple[tuple[int, ...], ...]
    methodology: str = "nexusai-risk-benchmark-v1"


def score_to_band_index(score: int) -> int:
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("score must be an integer from 0 to 100.")
    if score == 0:
        return 0
    if score >= 80:
        return 4
    if score >= 60:
        return 3
    if score >= 35:
        return 2
    return 1


def evaluate_risk_calibration(cases: Iterable[RiskBenchmarkCase]) -> RiskCalibrationReport:
    """Evaluate ordinal band alignment; require unique labeled benchmark cases."""
    matrix = [[0 for _ in _BANDS] for _ in _BANDS]
    seen: set[str] = set()
    absolute_error = 0
    signed_error = 0
    correct = 0
    count = 0
    for case in cases:
        if not isinstance(case, RiskBenchmarkCase):
            raise TypeError("All benchmark items must be RiskBenchmarkCase instances.")
        if case.case_id in seen:
            raise ValueError("Duplicate benchmark case_id.")
        seen.add(case.case_id)
        predicted = score_to_band_index(case.predicted_score)
        observed = _LABEL_TO_INDEX[case.observed_band]
        matrix[observed][predicted] += 1
        error = predicted - observed
        absolute_error += abs(error)
        signed_error += error
        correct += int(error == 0)
        count += 1
        if count > 100_000:
            raise ValueError("Benchmark dataset exceeds 100000 cases.")
    if count == 0:
        raise ValueError("At least one labeled benchmark case is required.")
    return RiskCalibrationReport(
        sample_count=count,
        band_accuracy=correct / count,
        mean_absolute_band_error=absolute_error / count,
        mean_signed_band_error=signed_error / count,
        confusion_matrix=tuple(tuple(row) for row in matrix),
    )
