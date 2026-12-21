import pytest

from nexusai.intelligence.relationships import (
    AssetRelationship,
    enumerate_explicit_paths,
)


def edge(source, target, kind="connects", obs="obs-1", evidence=("ev-1",)):
    return AssetRelationship(source, target, kind, obs, evidence)


def test_enumerates_only_explicit_evidence_backed_paths():
    paths = enumerate_explicit_paths(
        [edge("internet", "gateway", "routes", "o1", ("e1",)),
         edge("gateway", "app", "proxies", "o2", ("e2",))],
        start_assets=["internet"],
        target_assets=["app"],
    )
    assert len(paths) == 1
    assert paths[0].assets == ("internet", "gateway", "app")
    assert paths[0].relationship_types == ("routes", "proxies")
    assert paths[0].observation_ids == ("o1", "o2")
    assert paths[0].evidence_ids == ("e1", "e2")


def test_does_not_invent_missing_edges():
    paths = enumerate_explicit_paths(
        [edge("internet", "gateway")],
        start_assets=["internet"],
        target_assets=["app"],
    )
    assert paths == ()


def test_cycles_are_not_repeated_in_a_path():
    paths = enumerate_explicit_paths(
        [edge("a", "b", obs="1"), edge("b", "a", obs="2"), edge("b", "c", obs="3")],
        start_assets=["a"],
        target_assets=["c"],
    )
    assert paths[0].assets == ("a", "b", "c")


def test_depth_and_path_limits_are_enforced():
    graph = [edge("a", "b", obs="1"), edge("b", "c", obs="2")]
    assert enumerate_explicit_paths(graph, start_assets=["a"], target_assets=["c"], max_depth=1) == ()
    with pytest.raises(ValueError):
        enumerate_explicit_paths(graph, start_assets=["a"], target_assets=["c"], max_depth=9)
    with pytest.raises(ValueError):
        enumerate_explicit_paths(graph, start_assets=["a"], target_assets=["c"], max_paths=101)


def test_duplicate_edges_and_untyped_inputs_are_rejected():
    with pytest.raises(ValueError, match="Duplicate relationship"):
        enumerate_explicit_paths(
            [edge("a", "b", obs="1"), edge("a", "b", obs="1")],
            start_assets=["a"], target_assets=["b"],
        )
    with pytest.raises(TypeError):
        enumerate_explicit_paths([{}], start_assets=["a"], target_assets=["b"])


def test_relationship_requires_evidence_and_no_self_loop():
    with pytest.raises(ValueError, match="evidence"):
        edge("a", "b", evidence=())
    with pytest.raises(ValueError, match="Self-referential"):
        edge("a", "a")


def test_relationship_rejects_unbounded_or_malformed_evidence_metadata():
    with pytest.raises(TypeError, match="immutable tuple"):
        AssetRelationship("a", "b", "connects", "obs", ["ev-1"])
    with pytest.raises(ValueError, match="1 to 64"):
        AssetRelationship("a", "b", "connects", "obs", tuple(f"ev-{i}" for i in range(65)))
    with pytest.raises(ValueError, match="Evidence IDs"):
        AssetRelationship("a", "b", "connects", "obs", ("bad\nvalue",))
    with pytest.raises(ValueError, match="observation_id"):
        AssetRelationship("a", "b", "connects", "x" * 129, ("ev-1",))


def test_relationship_graph_bounds_edges_and_asset_iterables():
    from nexusai.intelligence.relationships import MAX_ASSET_IDENTIFIERS, MAX_RELATIONSHIPS

    too_many_edges = (
        edge("root", f"asset-{index}", obs=f"obs-{index}")
        for index in range(MAX_RELATIONSHIPS + 1)
    )
    with pytest.raises(ValueError, match="edge limit"):
        enumerate_explicit_paths(
            too_many_edges, start_assets=["root"], target_assets=["missing"],
        )

    too_many_starts = (f"asset-{index}" for index in range(MAX_ASSET_IDENTIFIERS + 1))
    with pytest.raises(ValueError, match="start_assets"):
        enumerate_explicit_paths(
            [], start_assets=too_many_starts, target_assets=["target"],
        )

    with pytest.raises(TypeError, match="not a string"):
        enumerate_explicit_paths([], start_assets="root", target_assets=["target"])


def test_relationship_graph_caps_traversal_work_even_when_no_path_is_found():
    graph = [edge("root", f"branch-{index}", obs=f"edge-{index}") for index in range(20)]
    with pytest.raises(ValueError, match="expansion limit"):
        enumerate_explicit_paths(
            graph, start_assets=["root"], target_assets=["missing"],
            max_expansions=5,
        )
