import pytest

from nexusai.intelligence.correlation import SignalConfidence
from nexusai.intelligence.identity import AssetIdentityClaim, resolve_asset_identities


def claim(claim_id, source="inventory-a", observed="vm-01", canonical="cloud:aws:instance/i-123", confidence=SignalConfidence.HIGH, namespace="aws-instance", evidence=None):
    return AssetIdentityClaim(
        claim_id=claim_id,
        source=source,
        namespace=namespace,
        observed_id=observed,
        canonical_id=canonical,
        confidence=confidence,
        evidence_ids=(evidence or f"evidence-{claim_id}",),
    )


def test_resolves_exact_alias_claims_and_preserves_independent_provenance():
    result = resolve_asset_identities((
        claim("c1", source="inventory-a"),
        claim("c2", source="cloud-api"),
    ))[0]
    assert result.canonical_id == "cloud:aws:instance/i-123"
    assert result.candidate_canonical_ids == ("cloud:aws:instance/i-123",)
    assert result.independently_sourced is True
    assert result.confidence is SignalConfidence.HIGH
    assert result.evidence_ids == ("evidence-c1", "evidence-c2")


def test_repeated_claims_from_one_source_do_not_count_as_independent():
    result = resolve_asset_identities((
        claim("c1", source="same-tool"),
        claim("c2", source="same-tool"),
    ))[0]
    assert result.independently_sourced is False


def test_conflicting_canonical_targets_remain_unresolved():
    result = resolve_asset_identities((
        claim("c1", canonical="cloud:aws:instance/i-123"),
        claim("c2", source="inventory-b", canonical="cloud:aws:instance/i-999"),
    ))[0]
    assert result.canonical_id is None
    assert result.conflicted is True
    assert result.confidence is SignalConfidence.UNKNOWN
    assert result.candidate_canonical_ids == (
        "cloud:aws:instance/i-123",
        "cloud:aws:instance/i-999",
    )


def test_namespace_separates_same_observed_identifier():
    results = resolve_asset_identities((
        claim("aws", namespace="aws-instance"),
        claim("gcp", namespace="gcp-instance", canonical="cloud:gcp:instance/vm-01"),
    ))
    assert len(results) == 2
    assert all(not item.conflicted for item in results)


def test_confidence_uses_lowest_claim_without_automatic_upgrading():
    result = resolve_asset_identities((
        claim("high", confidence=SignalConfidence.HIGH),
        claim("medium", source="inventory-b", confidence=SignalConfidence.MEDIUM),
    ))[0]
    assert result.confidence is SignalConfidence.MEDIUM


def test_rejects_invalid_claims_and_duplicate_ids():
    with pytest.raises(ValueError, match="evidence"):
        AssetIdentityClaim("c", "src", "ns", "observed", "canonical", SignalConfidence.HIGH, ())
    with pytest.raises(ValueError, match="Duplicate claim_id"):
        resolve_asset_identities((claim("same"), claim("same", source="other")))


def test_requires_tuple_and_bounded_claim_count():
    with pytest.raises(TypeError):
        resolve_asset_identities([claim("c")])
    with pytest.raises(ValueError, match="max_claims"):
        resolve_asset_identities((claim("c"),), max_claims=0)
    with pytest.raises(ValueError, match="exceeds"):
        resolve_asset_identities((claim("a"), claim("b")), max_claims=1)


def test_rejects_mutable_or_untyped_evidence_collections():
    with pytest.raises(TypeError, match="immutable tuple"):
        AssetIdentityClaim("c", "src", "ns", "observed", "canonical", SignalConfidence.HIGH, ["ev"])
    with pytest.raises(ValueError, match="Evidence references"):
        AssetIdentityClaim("c", "src", "ns", "observed", "canonical", SignalConfidence.HIGH, (None,))
