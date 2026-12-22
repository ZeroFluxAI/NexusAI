import pytest

from nexusai.intelligence.correlation import SignalConfidence
from nexusai.intelligence.domain_signals import (
    DomainSignal,
    SecurityDomain,
    SignalKind,
    correlate_domain_signals,
    observation_from_signal,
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



def test_domain_signal_converts_to_observation_only_with_explicit_weakness_key():
    item = signal(signal_id="cloud-1")
    observation = observation_from_signal(item, weakness_key="CIS-1.2.3")
    assert observation.observation_id == "cloud-1"
    assert observation.source == item.source
    assert observation.domain == item.domain.value
    assert observation.weakness_key == "CIS-1.2.3"
    assert observation.evidence_ids == item.evidence_ids


def test_domain_signal_batch_correlates_across_sources_with_explicit_mapping():
    cloud = signal("cloud-1", domain=SecurityDomain.CLOUD)
    network = DomainSignal(
        signal_id="network-1",
        domain=SecurityDomain.NETWORK,
        kind=SignalKind.EXPOSURE,
        source="network-adapter",
        asset_key=cloud.asset_key,
        summary="Observed externally reachable service",
        evidence_ids=("network-evidence",),
    )
    groups = correlate_domain_signals(
        (cloud, network),
        weakness_keys={"cloud-1": "CWE-284", "network-1": "CWE-284"},
        confidence_by_signal_id={
            "cloud-1": SignalConfidence.HIGH,
            "network-1": SignalConfidence.MEDIUM,
        },
    )
    assert len(groups) == 1
    assert groups[0].observation_ids == ("cloud-1", "network-1")
    assert groups[0].independently_sourced is True
    assert groups[0].evidence_ids == ("ev-1", "network-evidence")


def test_domain_signal_correlation_rejects_missing_or_extra_weakness_keys():
    item = signal()
    with pytest.raises(ValueError, match="exactly one"):
        correlate_domain_signals((item,), weakness_keys={})
    with pytest.raises(ValueError, match="exactly one"):
        correlate_domain_signals((item,), weakness_keys={"sig-1": "CWE-1", "extra": "CWE-2"})


def test_domain_signals_reject_control_characters_in_evidence_and_attributes():
    with pytest.raises(ValueError, match="Evidence references"):
        DomainSignal(
            signal_id="signal-1", domain=SecurityDomain.NETWORK,
            kind=SignalKind.DETECTION, source="sensor", asset_key="asset-1",
            summary="Finding", evidence_ids=("evidence\nforged",),
        )
    with pytest.raises(ValueError, match="Attribute values"):
        DomainSignal(
            signal_id="signal-2", domain=SecurityDomain.NETWORK,
            kind=SignalKind.DETECTION, source="sensor", asset_key="asset-1",
            summary="Finding", evidence_ids=("evidence-1",),
            attributes=(("note", "safe\r\nInjected: value"),),
        )


def test_domain_signal_evidence_reference_count_is_bounded():
    with pytest.raises(ValueError, match="at most 64"):
        DomainSignal(
            signal_id="signal-many", domain=SecurityDomain.NETWORK,
            kind=SignalKind.DETECTION, source="sensor", asset_key="asset-1",
            summary="Finding", evidence_ids=tuple(f"evidence-{i}" for i in range(65)),
        )
