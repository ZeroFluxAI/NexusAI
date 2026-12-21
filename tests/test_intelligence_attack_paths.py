import pytest

from nexusai.intelligence.attack_paths import analyze_evidence_backed_attack_paths
from nexusai.intelligence.relationships import AssetRelationship


def edges():
    return (
        AssetRelationship("internet", "web", "reaches", "obs-1", ("evidence-1",)),
        AssetRelationship("web", "admin", "controls", "obs-2", ("evidence-2",)),
    )


def test_attack_path_candidate_preserves_every_edge_and_evidence():
    result = analyze_evidence_backed_attack_paths(
        edges(), start_assets=("internet",), target_assets=("admin",),
        source_by_observation_id={"obs-1": "network-report", "obs-2": "identity-export"},
    )
    assert len(result) == 1
    path = result[0]
    assert path.assets == ("internet", "web", "admin")
    assert path.observation_ids == ("obs-1", "obs-2")
    assert path.evidence_ids == ("evidence-1", "evidence-2")
    assert path.independently_sourced is True
    assert path.evidence_strength == "multi-source"
    assert path.is_exploitability_proof is False


def test_single_source_path_is_not_upgraded_to_independent():
    relationships = (
        AssetRelationship("a", "b", "edge", "obs-1", ("e1",)),
        AssetRelationship("b", "c", "edge", "obs-2", ("e2",)),
    )
    path, = analyze_evidence_backed_attack_paths(
        relationships, start_assets=("a",), target_assets=("c",),
        source_by_observation_id={"obs-1": "same", "obs-2": "same"},
    )
    assert path.independently_sourced is False
    assert path.evidence_strength == "single-source"


def test_rejects_missing_extra_or_invalid_source_mappings():
    with pytest.raises(ValueError, match="exactly one"):
        analyze_evidence_backed_attack_paths(
            edges(), start_assets=("internet",), target_assets=("admin",),
            source_by_observation_id={"obs-1": "one"},
        )
    with pytest.raises(ValueError, match="exactly one"):
        analyze_evidence_backed_attack_paths(
            edges(), start_assets=("internet",), target_assets=("admin",),
            source_by_observation_id={"obs-1": "one", "obs-2": "two", "extra": "three"},
        )
    with pytest.raises(ValueError, match="non-empty"):
        analyze_evidence_backed_attack_paths(
            edges(), start_assets=("internet",), target_assets=("admin",),
            source_by_observation_id={"obs-1": "", "obs-2": "two"},
        )


def test_no_paths_are_invented_when_edges_do_not_connect():
    result = analyze_evidence_backed_attack_paths(
        edges(), start_assets=("unknown",), target_assets=("admin",),
        source_by_observation_id={"obs-1": "one", "obs-2": "two"},
    )
    assert result == ()


def test_attack_path_analysis_bounds_relationship_and_source_mapping_sizes(monkeypatch):
    import nexusai.intelligence.attack_paths as attack_paths

    monkeypatch.setattr(attack_paths, "MAX_RELATIONSHIPS", 1)
    with pytest.raises(ValueError, match="edge limit"):
        analyze_evidence_backed_attack_paths(
            edges(), start_assets=("internet",), target_assets=("admin",),
            source_by_observation_id={"obs-1": "one", "obs-2": "two"},
        )

    one_edge = (AssetRelationship("a", "b", "edge", "obs-1", ("e1",)),)
    with pytest.raises(ValueError, match="source mapping"):
        analyze_evidence_backed_attack_paths(
            one_edge, start_assets=("a",), target_assets=("b",),
            source_by_observation_id={"obs-1": "one", "extra": "two"},
        )
