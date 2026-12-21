import pytest

from nexusai.intelligence.domain_signals import (
    DomainSignal,
    SecurityDomain,
    SignalKind,
    validate_domain_signal_batch,
)


def signal(signal_id="sig-1", domain=SecurityDomain.CLOUD):
    return DomainSignal(
        signal_id=signal_id,
        domain=domain,
        kind=SignalKind.EXPOSURE,
        source="fixture-adapter",
        asset_key="cloud:account/resource-1",
        summary="Public exposure reported by fixture",
        evidence_ids=("ev-1",),
        attributes=(("region", "test-region"),),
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
