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
