import json

import pytest

from nexusai.intelligence.defectdojo import parse_defectdojo_findings_json


def test_imports_paginated_defectdojo_findings():
    data = {"count": 1, "next": None, "previous": None, "results": [{
        "id": 42, "title": "SQL injection", "severity": "High",
        "product": 7, "active": True, "verified": False, "cwe": 89,
        "status": "Active",
    }]}
    signals = parse_defectdojo_findings_json(json.dumps(data))
    assert len(signals) == 1
    assert signals[0].asset_key == "defectdojo:product:7"
    assert "SQL injection" in signals[0].summary
    assert dict(signals[0].attributes)["cwe"] == "89"
    assert signals[0].evidence_ids[0].startswith("defectdojo:")


def test_accepts_direct_list_and_rejects_bad_severity_or_boolean():
    data = [{"id": "x", "title": "Finding", "severity": "Critical", "product_name": "app"}]
    assert len(parse_defectdojo_findings_json(json.dumps(data))) == 1
    data[0]["severity"] = "urgent"
    with pytest.raises(ValueError, match="Unsupported DefectDojo"):
        parse_defectdojo_findings_json(json.dumps(data))
    data[0]["severity"] = "Low"
    data[0]["active"] = "yes"
    with pytest.raises(ValueError, match="booleans"):
        parse_defectdojo_findings_json(json.dumps(data))


def test_rejects_duplicate_keys_invalid_shape_and_payload_type():
    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_defectdojo_findings_json('{"results":[],"results":[]}')
    with pytest.raises(ValueError, match="results must be a list"):
        parse_defectdojo_findings_json('{"results":{}}')
    with pytest.raises(TypeError):
        parse_defectdojo_findings_json(b"{}")
