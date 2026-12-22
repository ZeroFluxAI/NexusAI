import pytest

from nexusai.intelligence.remediation_validation import validate_remediation_retest


def test_retest_does_not_treat_unverified_human_claim_as_resolution():
    results = validate_remediation_retest(
        ("finding-a", "finding-b", "finding-c"),
        ("finding-a",),
        retest_complete=True,
        evidence_ids=("retest-artifact-1",),
        verified_by="security-reviewer",
    )
    by_id = {item.finding_fingerprint: item for item in results}
    assert by_id["finding-a"].status == "still_observed"
    assert by_id["finding-b"].status == "verification_claim_pending"
    assert by_id["finding-c"].status == "verification_claim_pending"
    assert "does not authenticate the verifier" in by_id["finding-b"].explanation


def test_missing_finding_without_human_verification_is_not_claimed_resolved():
    result, = validate_remediation_retest(
        ("finding-a",), (), retest_complete=True, evidence_ids=("artifact-1",)
    )
    assert result.status == "not_observed_on_retest"
    assert "does not prove remediation" in result.explanation


def test_incomplete_retest_is_inconclusive_even_when_finding_is_absent():
    result, = validate_remediation_retest(
        ("finding-a",), (), retest_complete=False, evidence_ids=()
    )
    assert result.status == "inconclusive"


def test_retest_validation_rejects_mutable_or_duplicate_inputs():
    with pytest.raises(TypeError, match="immutable tuple"):
        validate_remediation_retest(
            ["finding-a"], (), retest_complete=True, evidence_ids=()
        )
    with pytest.raises(ValueError, match="duplicates"):
        validate_remediation_retest(
            ("finding-a",), (), retest_complete=True,
            evidence_ids=("artifact-1", "artifact-1"),
        )
