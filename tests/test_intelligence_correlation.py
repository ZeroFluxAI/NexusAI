import pytest

from nexusai.intelligence.correlation import (
    RiskInput,
    SecurityObservation,
    SignalConfidence,
    SignalSeverity,
    assess_risk,
    correlate_observations,
)


def observation(oid, source, domain="web", asset="app.example", weakness="CVE-2025-0001"):
    return SecurityObservation(
        observation_id=oid,
        source=source,
        domain=domain,
        asset_key=asset,
        weakness_key=weakness,
        title="Example finding",
        confidence=SignalConfidence.HIGH,
        evidence_ids=(f"ev-{oid}",),
    )


def test_correlation_groups_exact_asset_and_weakness_across_domains():
    groups = correlate_observations([
        observation("1", "scanner-a", "web"),
        observation("2", "scanner-b", "dependency"),
        observation("3", "scanner-c", "cloud", asset="other.example"),
    ])
    assert len(groups) == 2
    first = groups[0]
    assert first.observation_ids == ("1", "2")
    assert first.sources == ("scanner-a", "scanner-b")
    assert first.domains == ("dependency", "web")
    assert first.independently_sourced is True
    assert first.evidence_ids == ("ev-1", "ev-2")


def test_correlation_does_not_call_single_source_independent():
    group = correlate_observations([observation("1", "same-tool")])[0]
    assert group.independently_sourced is False


def test_duplicate_observation_ids_are_rejected():
    with pytest.raises(ValueError, match="Duplicate observation_id"):
        correlate_observations([observation("1", "a"), observation("1", "b")])


def test_correlation_rejects_untyped_input():
    with pytest.raises(TypeError):
        correlate_observations([{"asset": "x"}])


def test_risk_score_is_deterministic_and_explainable():
    result = assess_risk(RiskInput(
        severity=SignalSeverity.HIGH,
        confidence=SignalConfidence.HIGH,
        internet_exposed=True,
        asset_criticality=4,
        exploitability=3,
    ))
    assert result.score == 74
    assert result.band == "high"
    assert "internet_exposed=+20" in result.factors
    assert result.methodology == "nexusai-priority-v1"


def test_unknown_confidence_reduces_score():
    high = assess_risk(RiskInput(SignalSeverity.CRITICAL, SignalConfidence.HIGH))
    unknown = assess_risk(RiskInput(SignalSeverity.CRITICAL, SignalConfidence.UNKNOWN))
    assert high.score == 50
    assert unknown.score == 25


@pytest.mark.parametrize("value", [-1, 6, True, 1.5])
def test_risk_dimensions_reject_out_of_range_or_non_integer_values(value):
    with pytest.raises((TypeError, ValueError)):
        RiskInput(SignalSeverity.LOW, SignalConfidence.LOW, asset_criticality=value)


def test_observation_rejects_mutable_or_untyped_evidence():
    with pytest.raises(TypeError, match="immutable tuple"):
        SecurityObservation("x", "src", "web", "asset", "weakness", "title", evidence_ids=["ev"])
    with pytest.raises(ValueError, match="Evidence IDs"):
        SecurityObservation("x", "src", "web", "asset", "weakness", "title", evidence_ids=(None,))


def test_correlation_bounds_per_observation_and_aggregate_provenance():
    with pytest.raises(ValueError, match="at most 64"):
        SecurityObservation(
            "bad-evidence", "src", "web", "asset", "weakness", "title",
            evidence_ids=tuple(f"ev-{i}" for i in range(65)),
        )
    with pytest.raises(ValueError, match="control characters"):
        SecurityObservation(
            "bad-control", "src", "web", "asset", "weakness", "title\nforged",
        )
    with pytest.raises(ValueError, match="source/evidence metadata"):
        correlate_observations([
            observation(str(index), f"scanner-{index}")
            for index in range(257)
        ])


def test_correlation_rejects_more_than_ten_thousand_observations_in_one_group():
    def records():
        for index in range(10_001):
            yield observation(f"obs-{index}", "same-source")

    with pytest.raises(ValueError, match="10000 observations"):
        correlate_observations(records())
