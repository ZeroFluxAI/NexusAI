import pytest

from nexusai.intelligence.risk_calibration import (
    RiskBenchmarkCase, evaluate_risk_calibration, score_to_band_index,
)


def test_evaluates_labeled_bands_and_confusion_matrix():
    report = evaluate_risk_calibration((
        RiskBenchmarkCase("a", 0, "informational"),
        RiskBenchmarkCase("b", 10, "low"),
        RiskBenchmarkCase("c", 40, "moderate"),
        RiskBenchmarkCase("d", 65, "high"),
        RiskBenchmarkCase("e", 90, "critical"),
    ))
    assert report.sample_count == 4
    assert report.band_accuracy == 1.0
    assert report.mean_absolute_band_error == 0.0
    assert report.mean_signed_band_error == 0.0
    assert [report.confusion_matrix[i][i] for i in range(5)] == [1, 1, 1, 1, 1]


def test_reports_directional_and_absolute_miscalibration():
    report = evaluate_risk_calibration((
        RiskBenchmarkCase("a", 90, "informational"),
        RiskBenchmarkCase("b", 0, "critical"),
    ))
    assert report.band_accuracy == 0.0
    assert report.mean_absolute_band_error == 4.0
    assert report.mean_signed_band_error == 0.0


def test_rejects_empty_duplicate_and_invalid_benchmarks():
    with pytest.raises(ValueError, match="At least one"):
        evaluate_risk_calibration(())
    with pytest.raises(ValueError, match="Duplicate"):
        evaluate_risk_calibration((
            RiskBenchmarkCase("a", 10, "low"), RiskBenchmarkCase("a", 20, "low")
        ))
    with pytest.raises(ValueError, match="predicted_score"):
        RiskBenchmarkCase("x", 101, "low")
    with pytest.raises(ValueError, match="observed_band"):
        RiskBenchmarkCase("x", 10, "unknown")


def test_score_band_boundaries():
    assert [score_to_band_index(x) for x in (0, 1, 34, 35, 59, 60, 79, 80, 100)] == [
        0, 1, 1, 2, 2, 3, 3, 4, 4
    ]
