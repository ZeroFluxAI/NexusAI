import json

from nexusai.intelligence.attack_paths import analyze_evidence_backed_attack_paths
from nexusai.intelligence.correlation import SignalConfidence
from nexusai.intelligence.domain_signals import (
    DomainSignal, SecurityDomain, SignalKind, correlate_domain_signals,
)
from nexusai.intelligence.lifecycle import FindingLifecycleEvent, FindingStatus
from nexusai.intelligence.store import SQLiteFindingStore
from nexusai.intelligence.relationships import AssetRelationship


def test_offline_intelligence_pipeline_correlation_attack_path_and_storage(tmp_path):
    # Each signal is explicitly sourced and carries a report evidence reference.
    signals = (
        DomainSignal(
            signal_id="network-observation", domain=SecurityDomain.NETWORK,
            kind=SignalKind.NETWORK_EDGE, source="network-report",
            asset_key="asset:internet", summary="Observed route to web service",
            evidence_ids=("network-report:sha256-a",),
            attributes=(("target_asset", "asset:web"), ("relationship_type", "reaches")),
        ),
        DomainSignal(
            signal_id="identity-observation", domain=SecurityDomain.IDENTITY,
            kind=SignalKind.IDENTITY_EDGE, source="identity-export",
            asset_key="asset:web", summary="Observed service identity access",
            evidence_ids=("identity-export:sha256-b",),
            attributes=(("target_asset", "asset:admin"), ("relationship_type", "can_assume")),
        ),
        DomainSignal(
            signal_id="kubernetes-finding", domain=SecurityDomain.KUBERNETES,
            kind=SignalKind.CONFIGURATION, source="kubescape",
            asset_key="asset:web", summary="Failed Kubernetes control",
            evidence_ids=("kubescape:sha256-c",),
        ),
    )
    groups = correlate_domain_signals(
        signals,
        weakness_keys={
            "network-observation": "network-reachability",
            "identity-observation": "identity-permission",
            "kubernetes-finding": "C-0002",
        },
        confidence_by_signal_id={"kubernetes-finding": SignalConfidence.HIGH},
    )
    assert len(groups) == 3

    edges = (
        AssetRelationship("asset:internet", "asset:web", "reaches",
                          "network-observation", ("network-report:sha256-a",)),
        AssetRelationship("asset:web", "asset:admin", "can_assume",
                          "identity-observation", ("identity-export:sha256-b",)),
    )
    paths = analyze_evidence_backed_attack_paths(
        edges, start_assets=("asset:internet",), target_assets=("asset:admin",),
        source_by_observation_id={
            "network-observation": "network-report",
            "identity-observation": "identity-export",
        },
    )
    assert len(paths) == 1
    assert paths[0].independently_sourced is True

    with SQLiteFindingStore(tmp_path / "pipeline.sqlite") as store:
        store.create_finding(
            finding_id="finding-k8s-1", asset_key="asset:web", weakness_key="C-0002",
            title="Failed Kubernetes control", occurred_at="2026-12-21T10:00:00Z",
            evidence_ids=("kubescape:sha256-c",),
        )
        snapshot = store.append_lifecycle_event(FindingLifecycleEvent(
            event_id="event-triage-1", finding_id="finding-k8s-1",
            from_status=FindingStatus.OBSERVED, to_status=FindingStatus.TRIAGED,
            actor="test-analyst", reason="Automated integration fixture",
            occurred_at="2026-12-21T10:01:00Z",
            evidence_ids=("kubescape:sha256-c",),
        ))
        assert snapshot.status is FindingStatus.TRIAGED
        assert store.get_finding("finding-k8s-1").status is FindingStatus.TRIAGED
