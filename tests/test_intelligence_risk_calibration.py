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
    assert report.sample_count == 5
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


def test_parses_and_evaluates_bounded_labeled_json_benchmark():
    from nexusai.intelligence.risk_calibration import (
        evaluate_risk_calibration_json, parse_risk_benchmark_json,
    )

    payload = '{"cases":['
    payload += '{"case_id":"a","predicted_score":0,"observed_band":"informational"},'
    payload += '{"case_id":"b","predicted_score":90,"observed_band":"critical"}]}'
    cases = parse_risk_benchmark_json(payload)
    assert len(cases) == 2
    report = evaluate_risk_calibration_json(payload)
    assert report.band_accuracy == 1.0
    assert report.sample_count == 2


def test_rejects_malformed_duplicate_and_unlabeled_benchmark_json():
    from nexusai.intelligence.risk_calibration import parse_risk_benchmark_json

    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_risk_benchmark_json('{"cases":[],"cases":[]}')
    with pytest.raises(ValueError, match="valid JSON"):
        parse_risk_benchmark_json("{")
    with pytest.raises(ValueError, match="missing observed_band"):
        parse_risk_benchmark_json(
            '[{"case_id":"x","predicted_score":10}]'
        )
    with pytest.raises(ValueError, match="non-empty list"):
        parse_risk_benchmark_json('{"cases":[]}')
    with pytest.raises(TypeError):
        parse_risk_benchmark_json(b"{}")


def test_calibrates_thresholds_from_labeled_dataset_without_mutating_defaults():
    from nexusai.intelligence.risk_calibration import calibrate_risk_thresholds

    cases = []
    bands = [
        ("informational", [0, 0, 0, 0]),
        ("low", [30, 38, 40, 42]),
        ("moderate", [45, 50, 55, 58]),
        ("high", [60, 65, 70, 75]),
        ("critical", [80, 85, 90, 95]),
    ]
    for band, scores in bands:
        for index, score in enumerate(scores):
            cases.append(RiskBenchmarkCase(f"{band}-{index}", score, band))
    result = calibrate_risk_thresholds(cases)
    assert result.sample_count == 20
    assert result.baseline_accuracy < result.proposed_accuracy
    assert result.proposed_accuracy == 1.0
    assert (result.low_to_moderate, result.moderate_to_high, result.high_to_critical) == (
        43, 60, 80
    )
    assert score_to_band_index(40) == 2  # Production thresholds remain unchanged.


def test_threshold_calibration_requires_representative_labeled_bands():
    from nexusai.intelligence.risk_calibration import calibrate_risk_thresholds

    too_small = [RiskBenchmarkCase(str(i), 10, "low") for i in range(10)]
    with pytest.raises(ValueError, match="At least 20"):
        calibrate_risk_thresholds(too_small)
    incomplete = [
        RiskBenchmarkCase(f"low-{i}", 10, "low") for i in range(20)
    ]
    with pytest.raises(ValueError, match="all five"):
        calibrate_risk_thresholds(incomplete)


def test_evaluates_proposed_thresholds_on_separate_holdout_cases():
    holdout = (
        RiskBenchmarkCase("holdout-info", 0, "informational"),
        RiskBenchmarkCase("holdout-low", 40, "low"),
        RiskBenchmarkCase("holdout-moderate", 50, "moderate"),
        RiskBenchmarkCase("holdout-high", 70, "high"),
        RiskBenchmarkCase("holdout-critical", 90, "critical"),
    )
    report = evaluate_risk_calibration(holdout, thresholds=(43, 60, 80))
    assert report.band_accuracy == 1.0
    assert report.mean_absolute_band_error == 0.0
    with pytest.raises(ValueError, match="three increasing"):
        evaluate_risk_calibration(holdout, thresholds=(60, 40, 80))


def test_threshold_calibration_bounds_generator_before_materializing():
    from nexusai.intelligence.risk_calibration import calibrate_risk_thresholds

    def excessive():
        for index in range(100_001):
            yield RiskBenchmarkCase(f"case-{index}", 10, "low")

    with pytest.raises(ValueError, match="exceeds 100000"):
        calibrate_risk_thresholds(excessive())


def test_risk_benchmark_case_id_rejects_control_characters():
    with pytest.raises(ValueError, match="without controls"):
        RiskBenchmarkCase("case\nforged", 10, "low")



def test_rejects_nonstandard_numeric_constants_and_unknown_fields():
    from nexusai.intelligence.risk_calibration import parse_risk_benchmark_json

    with pytest.raises(ValueError, match="Non-standard JSON"):
        parse_risk_benchmark_json(
            '[{"case_id":"x","predicted_score":NaN,"observed_band":"low"}]'
        )
    with pytest.raises(ValueError, match="only the cases field"):
        parse_risk_benchmark_json('{"cases":[],"metadata":"untrusted"}')
    with pytest.raises(ValueError, match="exactly case_id"):
        parse_risk_benchmark_json(
            '[{"case_id":"x","predicted_score":10,"observed_band":"low","secret":"x"}]'
        )
