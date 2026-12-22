"""Offline evaluation of NexusAI priority scores against labeled benchmarks.

The metric evaluates ordinal triage bands. It does not interpret the existing
priority score as a probability and does not automatically tune production
weights.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import json



_BANDS = ("informational", "low", "moderate", "high", "critical")
_LABEL_TO_INDEX = {name: index for index, name in enumerate(_BANDS)}


@dataclass(frozen=True, slots=True)
class RiskBenchmarkCase:
    case_id: str
    predicted_score: int
    observed_band: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.case_id, str) or not self.case_id.strip()
            or len(self.case_id) > 128
            or any(ord(char) < 32 for char in self.case_id)
        ):
            raise ValueError("case_id must be a non-empty string up to 128 characters without controls.")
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


def _validate_thresholds(thresholds: tuple[int, int, int] | None) -> tuple[int, int, int]:
    if thresholds is None:
        return (35, 60, 80)
    if (
        not isinstance(thresholds, tuple) or len(thresholds) != 3
        or any(type(value) is not int or not 2 <= value <= 100 for value in thresholds)
        or not thresholds[0] < thresholds[1] < thresholds[2]
    ):
        raise ValueError("thresholds must be three increasing integers from 2 to 100.")
    return thresholds


def score_to_band_index(
    score: int, thresholds: tuple[int, int, int] | None = None
) -> int:
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("score must be an integer from 0 to 100.")
    low_to_moderate, moderate_to_high, high_to_critical = _validate_thresholds(thresholds)
    if score == 0:
        return 0
    if score >= high_to_critical:
        return 4
    if score >= moderate_to_high:
        return 3
    if score >= low_to_moderate:
        return 2
    return 1


def evaluate_risk_calibration(
    cases: Iterable[RiskBenchmarkCase],
    *, thresholds: tuple[int, int, int] | None = None,
) -> RiskCalibrationReport:
    """Evaluate ordinal alignment using defaults or explicit proposed boundaries."""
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
        predicted = score_to_band_index(case.predicted_score, thresholds)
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



@dataclass(frozen=True, slots=True)
class RiskThresholdCalibration:
    sample_count: int
    low_to_moderate: int
    moderate_to_high: int
    high_to_critical: int
    baseline_accuracy: float
    proposed_accuracy: float
    baseline_mean_absolute_band_error: float
    proposed_mean_absolute_band_error: float
    methodology: str = "nexusai-ordinal-threshold-calibration-v1"


def calibrate_risk_thresholds(
    cases: Iterable[RiskBenchmarkCase],
) -> RiskThresholdCalibration:
    """Suggest ordinal score boundaries from a reviewed labeled benchmark.

    Requires at least 20 cases and representation of all five observed bands.
    The result is a proposal only; it never changes production scoring rules.
    """
    bounded_cases: list[RiskBenchmarkCase] = []
    for case in cases:
        if len(bounded_cases) >= 100_000:
            raise ValueError("Benchmark dataset exceeds 100000 cases.")
        bounded_cases.append(case)
    dataset = tuple(bounded_cases)
    baseline = evaluate_risk_calibration(dataset)
    if len(dataset) < 20:
        raise ValueError("At least 20 labeled cases are required for threshold calibration.")
    observed_labels = {case.observed_band for case in dataset}
    if observed_labels != set(_LABEL_TO_INDEX):
        raise ValueError("Benchmark must include all five observed priority bands.")

    counts = [[0 for _ in _BANDS] for _ in range(101)]
    for case in dataset:
        counts[case.predicted_score][_LABEL_TO_INDEX[case.observed_band]] += 1

    prefix_cost = [[0] * 101 for _ in range(5)]
    prefix_correct = [[0] * 101 for _ in range(5)]
    zero_cost = sum(counts[0][label] * label for label in range(5))
    zero_correct = counts[0][0]
    for predicted in range(1, 5):
        for score in range(1, 101):
            prefix_cost[predicted][score] = (
                prefix_cost[predicted][score - 1]
                + sum(counts[score][observed] * abs(predicted - observed)
                      for observed in range(5))
            )
            prefix_correct[predicted][score] = (
                prefix_correct[predicted][score - 1] + counts[score][predicted]
            )

    best_key: tuple[int, int, int, int, int, int] | None = None
    best_metrics: tuple[int, int, int, int, int] | None = None
    for first in range(2, 99):
        for second in range(first + 1, 100):
            for third in range(second + 1, 101):
                error = zero_cost
                correct = zero_correct
                error += prefix_cost[1][first - 1]
                error += prefix_cost[2][second - 1] - prefix_cost[2][first - 1]
                error += prefix_cost[3][third - 1] - prefix_cost[3][second - 1]
                error += prefix_cost[4][100] - prefix_cost[4][third - 1]
                correct += prefix_correct[1][first - 1]
                correct += prefix_correct[2][second - 1] - prefix_correct[2][first - 1]
                correct += prefix_correct[3][third - 1] - prefix_correct[3][second - 1]
                correct += prefix_correct[4][100] - prefix_correct[4][third - 1]
                distance = abs(first - 35) + abs(second - 60) + abs(third - 80)
                key = (error, -correct, distance, first, second, third)
                if best_key is None or key < best_key:
                    best_key = key
                    best_metrics = (first, second, third, error, correct)

    assert best_metrics is not None
    first, second, third, error, correct = best_metrics
    sample_count = len(dataset)
    return RiskThresholdCalibration(
        sample_count=sample_count,
        low_to_moderate=first,
        moderate_to_high=second,
        high_to_critical=third,
        baseline_accuracy=baseline.band_accuracy,
        proposed_accuracy=correct / sample_count,
        baseline_mean_absolute_band_error=baseline.mean_absolute_band_error,
        proposed_mean_absolute_band_error=error / sample_count,
    )


def parse_risk_benchmark_json(payload: str) -> tuple[RiskBenchmarkCase, ...]:
    """Parse a bounded offline JSON benchmark dataset.

    Expected shape: {"cases": [{"case_id": "...", "predicted_score": 42,
    "observed_band": "moderate"}, ...]}. A direct list is also accepted.
    """
    if not isinstance(payload, str):
        raise TypeError("Risk benchmark payload must be a string.")
    if len(payload.encode("utf-8")) > 10 * 1024 * 1024:
        raise ValueError("Risk benchmark JSON exceeds the 10 MiB limit.")

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON object key: {key!r}.")
            result[key] = value
        return result

    def reject_constant(_value: str) -> None:
        raise ValueError("Non-standard JSON numeric constants are not allowed.")

    try:
        root = json.loads(
            payload,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (json.JSONDecodeError, RecursionError, UnicodeError) as exc:
        raise ValueError("Risk benchmark must be valid JSON.") from exc
    if isinstance(root, Mapping):
        if set(root) != {"cases"}:
            raise ValueError("Risk benchmark object must contain only the cases field.")
        cases = root["cases"]
    else:
        cases = root
    if not isinstance(cases, list) or not cases or len(cases) > 100_000:
        raise ValueError("Risk benchmark cases must be a non-empty list of at most 100000 entries.")
    parsed: list[RiskBenchmarkCase] = []
    for index, value in enumerate(cases):
        if not isinstance(value, Mapping):
            raise ValueError(f"Risk benchmark case {index} must be an object.")
        required_fields = {"case_id", "predicted_score", "observed_band"}
        missing_fields = required_fields - set(value)
        if missing_fields:
            missing = ", ".join(sorted(missing_fields))
            raise ValueError(f"Risk benchmark case {index} is missing {missing}.")
        unexpected_fields = set(value) - required_fields
        if unexpected_fields:
            unexpected = ", ".join(sorted(unexpected_fields))
            raise ValueError(
                f"Risk benchmark case {index} must contain exactly case_id, "
                f"predicted_score, and observed_band; unexpected fields: {unexpected}."
            )
        try:
            parsed.append(RiskBenchmarkCase(
                case_id=value["case_id"],
                predicted_score=value["predicted_score"],
                observed_band=value["observed_band"],
            ))
        except KeyError as exc:
            raise ValueError(f"Risk benchmark case {index} is missing {exc.args[0]}.") from exc
    if len({case.case_id for case in parsed}) != len(parsed):
        raise ValueError("Risk benchmark case_id values must be unique.")
    return tuple(parsed)


def evaluate_risk_calibration_json(
    payload: str, *, thresholds: tuple[int, int, int] | None = None
) -> RiskCalibrationReport:
    """Parse and evaluate a labeled JSON benchmark using selected boundaries."""
    return evaluate_risk_calibration(
        parse_risk_benchmark_json(payload), thresholds=thresholds
    )
