import pytest

from nexusai.intelligence.domain_signals import (
    DomainSignal,
    SecurityDomain,
    SignalKind,
    relationship_from_signal,
    validate_domain_signal_batch,
)


def signal(signal_id="sig-1", domain=SecurityDomain.CLOUD, kind=SignalKind.EXPOSURE, attributes=(("region", "test-region"),)):
    return DomainSignal(
        signal_id=signal_id,
        domain=domain,
        kind=kind,
        source="fixture-adapter",
        asset_key="cloud:account/resource-1",
        summary="Security signal reported by fixture",
        evidence_ids=("ev-1",),
        attributes=attributes,
    )


@pytest.mark.parametrize("domain", list(SecurityDomain))
def test_accepts_all_supported_security_domains(domain):
    assert validate_domain_signal_batch((signal(domain=domain),))[0].domain is domain


def test_requires_evidence_provenance():
    with pytest.raises(ValueError, match="evidence"):
        DomainSignal("s", SecurityDomain.NETWORK, SignalKind.ASSET,
                     "src", "asset", "summary", ())


def test_rejects_duplicate_attributes_and_evidence():
    with pytest.raises(ValueError, match="Attribute keys"):
        DomainSignal("s", SecurityDomain.CLOUD, SignalKind.ASSET,
                     "src", "asset", "summary", ("e1",),
                     (("region", "one"), ("region", "two")))
    with pytest.raises(ValueError, match="Evidence references"):
        DomainSignal("s", SecurityDomain.CLOUD, SignalKind.ASSET,
                     "src", "asset", "summary", ("e1", "e1"))


def test_batch_is_immutable_bounded_and_unique():
    items = (signal("a"), signal("b", SecurityDomain.NETWORK))
    assert validate_domain_signal_batch(items, max_signals=2) == items
    with pytest.raises(TypeError):
        validate_domain_signal_batch([signal()])
    with pytest.raises(ValueError, match="Duplicate signal_id"):
        validate_domain_signal_batch((signal("same"), signal("same")))
    with pytest.raises(ValueError, match="exceeds"):
        validate_domain_signal_batch((signal("a"), signal("b")), max_signals=1)


def test_rejects_untyped_enums_and_oversized_attributes():
    with pytest.raises(TypeError):
        DomainSignal("s", "cloud", SignalKind.ASSET, "src", "asset", "summary", ("e1",))
    with pytest.raises(ValueError):
        DomainSignal("s", SecurityDomain.CLOUD, SignalKind.ASSET,
                     "src", "asset", "summary", ("e1",),
                     (("oversized", "x" * 513),))


def test_explicit_edge_signal_becomes_evidence_backed_relationship():
    item = signal(
        domain=SecurityDomain.IDENTITY,
        kind=SignalKind.IDENTITY_EDGE,
        attributes=(("target_asset", "identity:group/admins"),
                    ("relationship_type", "member_of")),
    )
    relationship = relationship_from_signal(item)
    assert relationship.source_asset == "cloud:account/resource-1"
    assert relationship.target_asset == "identity:group/admins"
    assert relationship.relationship_type == "member_of"
    assert relationship.observation_id == "sig-1"
    assert relationship.evidence_ids == ("ev-1",)


def test_non_edge_signal_cannot_become_relationship():
    with pytest.raises(ValueError, match="Only explicit"):
        relationship_from_signal(signal())


def test_edge_signal_requires_explicit_target_and_type():
    item = signal(domain=SecurityDomain.NETWORK, kind=SignalKind.NETWORK_EDGE)
    with pytest.raises(ValueError, match="target_asset"):
        relationship_from_signal(item)


def test_domain_signal_rejects_mutable_provenance_and_attributes():
    with pytest.raises(TypeError, match="immutable tuple"):
        DomainSignal("s", SecurityDomain.CLOUD, SignalKind.ASSET, "src", "asset", "summary", ["ev"])
    with pytest.raises(TypeError, match="immutable tuple"):
        DomainSignal("s", SecurityDomain.CLOUD, SignalKind.ASSET, "src", "asset", "summary", ("ev",), [["k", "v"]])
