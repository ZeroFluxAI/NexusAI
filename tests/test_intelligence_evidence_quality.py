import pytest

from nexusai.intelligence.evidence_quality import (
    EvidenceQualityInput,
    assess_evidence_quality,
)


def test_empty_evidence_is_weak_and_scores_zero():
    result = assess_evidence_quality(EvidenceQualityInput())
    assert result.score == 0
    assert result.band == "weak"
    assert result.methodology == "nexusai-evidence-quality-v1"


def test_complete_evidence_scores_one_hundred_with_explanation():
    result = assess_evidence_quality(EvidenceQualityInput(
        has_source_identity=True,
        has_collection_timestamp=True,
        has_integrity_digest=True,
        has_raw_artifact_reference=True,
        has_asset_identity=True,
        has_reproduction_steps=True,
        independently_verified=True,
        independent_source_count=2,
        evidence_item_count=2,
    ))
    assert result.score == 100
    assert result.band == "strong"
    assert len(result.factors) == 8


def test_evidence_count_alone_does_not_raise_quality():
    result = assess_evidence_quality(EvidenceQualityInput(evidence_item_count=100))
    assert result.score == 0


def test_one_source_does_not_receive_independent_source_bonus():
    result = assess_evidence_quality(EvidenceQualityInput(
        independent_source_count=1, evidence_item_count=1
    ))
    assert result.score == 0


def test_rejects_invalid_counts_and_boolean_types():
    with pytest.raises(ValueError, match="Independent source count"):
        EvidenceQualityInput(independent_source_count=2, evidence_item_count=1)
    with pytest.raises(ValueError, match="Independent verification"):
        EvidenceQualityInput(independently_verified=True)
    with pytest.raises(TypeError, match="has_source_identity"):
        EvidenceQualityInput(has_source_identity=1)


def test_band_boundaries():
    cases = [
        (EvidenceQualityInput(has_source_identity=True, has_collection_timestamp=True), 25, "weak"),
        (EvidenceQualityInput(
            has_source_identity=True, has_collection_timestamp=True,
            has_integrity_digest=True, has_asset_identity=True, has_reproduction_steps=True,
        ), 60, "good"),
        (EvidenceQualityInput(
            has_source_identity=True, has_collection_timestamp=True,
            has_integrity_digest=True, has_raw_artifact_reference=True,
            has_asset_identity=True, independently_verified=True,
            independent_source_count=1, evidence_item_count=1,
        ), 80, "strong"),
    ]
    for item, expected_score, expected_band in cases:
        result = assess_evidence_quality(item)
        assert result.score == expected_score
        assert result.band == expected_band
