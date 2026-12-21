import json

import pytest

from nexusai.intelligence.threat_dragon import parse_threat_dragon_json


def model():
    return {
        "summary": {"title": "Example model"},
        "detail": {"diagrams": [{
            "title": "Main flow",
            "diagramType": "STRIDE",
            "diagramJson": {"cells": [{
                "id": "element-1",
                "type": "tm.Process",
                "attrs": {"text": {"text": "API service"}},
                "threats": [
                    {
                        "threatId": "threat-1",
                        "title": "Spoofing",
                        "type": "Spoofing",
                        "severity": "High",
                        "status": "Open",
                        "description": "An untrusted actor may impersonate a user.",
                        "mitigation": "Require strong authentication.",
                    },
                    {
                        "title": "Old threat",
                        "type": "Tampering",
                        "severity": "TBD",
                        "status": "Mitigated",
                    },
                ],
            }]},
        }]},
    }


def test_imports_threats_and_preserves_mitigated_state():
    threats = parse_threat_dragon_json(json.dumps(model()))
    assert len(threats) == 2
    first, second = threats
    assert first.title == "Spoofing"
    assert first.element_name == "API service"
    assert first.severity == "high"
    assert first.active is True
    assert first.evidence_id.startswith("threat-dragon:")
    assert second.severity == "info"
    assert second.active is False


def test_supports_treatment_outcomes_na_and_tba_severity():
    document = model()
    threats = document["detail"]["diagrams"][0]["diagramJson"]["cells"][0]["threats"]
    threats[0]["status"] = "Accepted"
    threats[0]["severity"] = "TBA"
    threats[1]["status"] = "N/A"
    imported = parse_threat_dragon_json(json.dumps(document))
    assert imported[0].status == "accepted"
    assert imported[0].active is False
    assert imported[0].severity == "info"
    assert imported[1].status == "n/a"
    assert imported[1].active is False


def test_accepts_direct_cells_shape_and_empty_diagrams():
    document = model()
    diagram = document["detail"]["diagrams"][0]
    diagram["cells"] = diagram.pop("diagramJson")["cells"]
    assert len(parse_threat_dragon_json(json.dumps(document))) == 2
    document["detail"]["diagrams"] = []
    assert parse_threat_dragon_json(json.dumps(document)) == ()


@pytest.mark.parametrize(("field", "value"), [
    ("severity", "urgent"), ("status", "ignored")
])
def test_rejects_unknown_severity_or_status(field, value):
    document = model()
    document["detail"]["diagrams"][0]["diagramJson"]["cells"][0]["threats"][0][field] = value
    with pytest.raises(ValueError, match="Unsupported"):
        parse_threat_dragon_json(json.dumps(document))


def test_rejects_duplicate_keys_and_malformed_shapes():
    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_threat_dragon_json('{"summary":{},"summary":{},"detail":{}}')
    with pytest.raises(ValueError, match="diagrams"):
        parse_threat_dragon_json(json.dumps({
            "summary": {"title": "x"}, "detail": {"diagrams": {}}
        }))
    with pytest.raises(ValueError, match="valid JSON"):
        parse_threat_dragon_json("{")
    with pytest.raises(TypeError):
        parse_threat_dragon_json(b"{}")


def test_rejects_unbounded_report_and_missing_required_threat_fields():
    document = model()
    document["detail"]["diagrams"][0]["diagramJson"]["cells"][0]["threats"][0]["title"] = ""
    with pytest.raises(ValueError, match="threat.title"):
        parse_threat_dragon_json(json.dumps(document))
