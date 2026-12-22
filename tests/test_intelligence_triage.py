from nexusai.intelligence.correlation import RiskInput, SignalConfidence, SignalSeverity
from nexusai.intelligence.evidence_quality import EvidenceQualityInput
from nexusai.intelligence.triage import assess_quality_aware_triage


def test_high_risk_low_quality_goes_to_urgent_validation():
    result = assess_quality_aware_triage(
        RiskInput(SignalSeverity.CRITICAL, SignalConfidence.HIGH, internet_exposed=True),
        EvidenceQualityInput(),
    )
    assert result.risk.score == 70
    assert result.queue == "urgent_validation"
    assert "incomplete supporting evidence" in result.analyst_summary
    assert len(result.recommended_actions) >= 3


def test_high_risk_well_supported_goes_to_remediation_review():
    result = assess_quality_aware_triage(
        RiskInput(SignalSeverity.CRITICAL, SignalConfidence.HIGH, internet_exposed=True),
        EvidenceQualityInput(
            has_source_identity=True, has_collection_timestamp=True,
            has_integrity_digest=True, has_raw_artifact_reference=True,
            has_asset_identity=True, independently_verified=True,
            independent_source_count=1, evidence_item_count=1,
        ),
    )
    assert result.risk.score == 70
    assert result.evidence_quality.score == 80
    assert result.queue == "remediation_review"
    assert "authorized human" in result.analyst_summary
    assert any("controlled retest" in item for item in result.recommended_actions)


def test_high_risk_incomplete_evidence_requires_validation():
    result = assess_quality_aware_triage(
        RiskInput(SignalSeverity.CRITICAL, SignalConfidence.HIGH, internet_exposed=True),
        EvidenceQualityInput(has_source_identity=True),
    )
    assert result.queue == "urgent_validation"
    assert result.risk.score >= 60
    assert result.evidence_quality.score < 60
