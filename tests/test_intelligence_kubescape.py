import json

import pytest

from nexusai.intelligence.domain_signals import SecurityDomain, SignalKind
from nexusai.intelligence.kubescape import parse_kubescape_json


def report():
    return {
        "clusterName": "test-cluster",
        "reportGUID": "report-123",
        "metadata": {"scanMetadata": {"kubescapeVersion": "v3.0", "formatVersion": "v2"}},
        "results": [
            {
                "resourceID": "resource-1",\n                "rawResource": {"resourceID": "raw-resource-1"},
                "controls": [
                    {
                        "controlID": "C-0002",
                        "name": "Exec into container",
                        "status": "failed",
                        "statusInfo": {"status": "failed", "info": "unexpected exec access"},
                    },
                    {"controlID": "C-0005", "name": "Control passed", "status": {"status": "passed"}},
                    {"controlID": "C-0009", "name": "Control skipped", "status": {"status": "skipped", "subStatus": "notEvaluated"}},
                ],
            }
        ],
        "scanCoverage": {"coverageScore": 90, "evaluatedControls": 9, "totalControls": 10},
    }


def test_imports_only_failed_controls_with_cluster_and_resource_provenance():
    signals = parse_kubescape_json(json.dumps(report()))
    assert len(signals) == 1
    signal = signals[0]
    assert signal.domain is SecurityDomain.KUBERNETES
    assert signal.kind is SignalKind.CONFIGURATION
    assert signal.asset_key == "kubescape:test-cluster:resource-1"
    assert "C-0002" in signal.summary
    assert dict(signal.attributes)["resource_id"] == "resource-1"\n    assert dict(signal.attributes)["raw_resource_id"] == "raw-resource-1"\n    assert dict(signal.attributes)["sub_status"] == "manual review"
    assert dict(signal.attributes)["kubescape_version"] == "v3.0"
    assert signal.evidence_ids[0].startswith("kubescape:")


def test_empty_report_and_all_nonfailed_controls_are_valid():
    document = report()
    document["results"][0]["controls"] = [
        {"controlID": "C-1", "name": "Skipped", "status": "skipped"}
    ]
    assert parse_kubescape_json(json.dumps(document)) == ()
    document["results"] = []
    assert parse_kubescape_json(json.dumps(document)) == ()


def test_rejects_duplicate_keys_bad_shapes_and_unknown_status():
    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_kubescape_json('{"results":[],"results":[]}')
    with pytest.raises(ValueError, match="results must be a list"):
        parse_kubescape_json(json.dumps({"results": {}}))
    document = report()
    document["results"][0]["controls"][0]["status"] = "unknown"
    with pytest.raises(ValueError, match="Unsupported Kubescape"):
        parse_kubescape_json(json.dumps(document))


def test_rejects_missing_required_control_identity_and_invalid_payload_type():
    document = report()
    del document["results"][0]["controls"][0]["controlID"]
    with pytest.raises(ValueError, match="control.controlID"):
        parse_kubescape_json(json.dumps(document))
    with pytest.raises(TypeError):
        parse_kubescape_json(b"{}")
