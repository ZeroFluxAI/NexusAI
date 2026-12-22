import json

import pytest

from nexusai.intelligence.domain_signals import SignalKind, relationship_from_signal
from nexusai.intelligence.bloodhound import parse_bloodhound_opengraph_json


def report():
    return {
        "metadata": {"source_kind": "BloodHound OpenGraph"},
        "graph": {
            "nodes": [
                {"id": "user-1", "kinds": ["User"], "properties": {"name": "alice"}},
                {"id": "group-1", "kinds": ["Group"], "properties": {"name": "Admins"}},
            ],
            "edges": [{
                "kind": "MemberOf",
                "start": {"value": "user-1", "match_by": "id"},
                "end": {"value": "group-1", "match_by": "id"},
            }],
        },
    }


def test_imports_identity_nodes_and_explicit_relationship_edges():
    signals = parse_bloodhound_opengraph_json(json.dumps(report()))
    assert len(signals) == 3
    assert signals[0].kind is SignalKind.ASSET
    edge = signals[2]
    assert edge.kind is SignalKind.IDENTITY_EDGE
    relationship = relationship_from_signal(edge)
    assert relationship.source_asset == "bloodhound:User:user-1"
    assert relationship.target_asset == "bloodhound:Group:group-1"
    assert relationship.relationship_type == "MemberOf"
    assert relationship.evidence_ids == edge.evidence_ids


def test_rejects_ambiguous_reference_modes_and_missing_nodes():
    document = report()
    document["graph"]["edges"][0]["start"]["match_by"] = "name"
    with pytest.raises(ValueError, match="match_by='id'"):
        parse_bloodhound_opengraph_json(json.dumps(document))
    document = report()
    document["graph"]["edges"][0]["end"]["value"] = "missing"
    with pytest.raises(ValueError, match="not declared"):
        parse_bloodhound_opengraph_json(json.dumps(document))


def test_rejects_duplicate_nodes_keys_and_invalid_shapes():
    document = report()
    document["graph"]["nodes"].append(document["graph"]["nodes"][0])
    with pytest.raises(ValueError, match="Duplicate BloodHound node"):
        parse_bloodhound_opengraph_json(json.dumps(document))
    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_bloodhound_opengraph_json('{"graph":{},"graph":{}}')
    with pytest.raises(ValueError, match="nodes"):
        parse_bloodhound_opengraph_json(json.dumps({"graph": {"nodes": {}, "edges": []}}))


def test_empty_graph_is_valid_and_payload_type_is_checked():
    assert parse_bloodhound_opengraph_json(json.dumps({"graph": {"nodes": [], "edges": []}})) == ()
    with pytest.raises(TypeError):
        parse_bloodhound_opengraph_json(b"{}")
