import json

import pytest

from nexusai.intelligence.faraday import parse_faraday_vulnerabilities_json


def sample():
    return {"results": [{
        "id": 91, "name": "Weak SSH configuration", "severity": "high",
        "ws": "lab", "parent": 15, "parent_type": "Host",
        "confirmed": True, "owned": False, "status": "opened",
        "refs": ["CVE-2024-0001"],
    }]}


def test_imports_faraday_v3_vulnerability_with_parent_scope():
    signals = parse_faraday_vulnerabilities_json(json.dumps(sample()))
    assert len(signals) == 1
    assert signals[0].asset_key == "faraday:lab:Host:15"
    assert "Weak SSH configuration" in signals[0].summary
    attrs = dict(signals[0].attributes)
    assert attrs["confirmed"] == "true"
    assert attrs["references"] == "CVE-2024-0001"
    assert signals[0].evidence_ids[0].startswith("faraday:")


def test_accepts_direct_list_and_rejects_unsupported_fields():
    data = sample()["results"]
    assert len(parse_faraday_vulnerabilities_json(json.dumps(data))) == 1
    data[0]["severity"] = "urgent"
    with pytest.raises(ValueError, match="Unsupported Faraday"):
        parse_faraday_vulnerabilities_json(json.dumps(data))
    data[0]["severity"] = "low"
    del data[0]["parent"]
    with pytest.raises(ValueError, match="parent is required"):
        parse_faraday_vulnerabilities_json(json.dumps(data))


def test_rejects_duplicate_keys_and_invalid_payloads():
    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_faraday_vulnerabilities_json('{"results":[],"results":[]}')
    with pytest.raises(ValueError, match="must be a list"):
        parse_faraday_vulnerabilities_json('{"results":{}}')
    with pytest.raises(TypeError):
        parse_faraday_vulnerabilities_json(b"{}")
