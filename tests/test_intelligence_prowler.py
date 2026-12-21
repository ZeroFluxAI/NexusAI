import copy
import json

import pytest

from nexusai.intelligence.domain_signals import SecurityDomain, SignalKind
from nexusai.intelligence.prowler import parse_prowler_ocsf_json


def prowler_finding(**overrides):
    record = {
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "metadata": {
            "event_code": "iam_access_analyzer_enabled",
            "product": {"uid": "prowler", "name": "Prowler", "version": "5.0.0"},
            "version": "1.4.0",
            "profiles": ["cloud", "datetime"],
        },
        "status_code": "FAIL",
        "severity": "High",
        "finding_info": {
            "uid": "finding-123",
            "title": "Check IAM Access Analyzer",
            "desc": "IAM Access Analyzer is not enabled.",
        },
        "resources": [
            {
                "uid": "arn:aws:iam::123456789012:root",
                "name": "root",
                "type": "AWS::IAM::Root",
                "region": "us-east-1",
            }
        ],
        "cloud": {
            "provider": "aws",
            "region": "us-east-1",
            "account": {"uid": "123456789012", "name": "example"},
        },
    }
    return record | overrides


def test_imports_official_prowler_ocsf_detection_finding_shape():
    signals = parse_prowler_ocsf_json(json.dumps([prowler_finding()]))
    assert len(signals) == 1
    signal = signals[0]
    assert signal.source == "prowler.ocsf"
    assert signal.domain is SecurityDomain.CLOUD
    assert signal.kind is SignalKind.CONFIGURATION
    assert signal.asset_key == "aws:123456789012:us-east-1:arn:aws:iam::123456789012:root"
    attrs = dict(signal.attributes)
    assert attrs["status_code"] == "FAIL"
    assert attrs["severity"] == "High"
    assert attrs["check_id"] == "iam_access_analyzer_enabled"
    assert signal.evidence_ids == ("prowler:ocsf:finding-123",)


def test_one_finding_with_multiple_resources_expands_without_losing_provenance():
    finding = prowler_finding()
    finding["resources"].append({"uid": "arn:aws:s3:::example", "name": "example", "type": "AWS::S3::Bucket"})
    signals = parse_prowler_ocsf_json(json.dumps([finding]))
    assert len(signals) == 2
    assert signals[0].evidence_ids == signals[1].evidence_ids
    assert signals[0].signal_id != signals[1].signal_id


def test_imports_kubernetes_domain_from_provider_marker():
    finding = prowler_finding()
    finding.pop("cloud")
    finding["unmapped"] = {"provider": "kubernetes", "provider_uid": "cluster-01"}
    signal = parse_prowler_ocsf_json(json.dumps([finding]))[0]
    assert signal.domain is SecurityDomain.KUBERNETES
    assert "kubernetes:cluster-01" in signal.asset_key


@pytest.mark.parametrize("finding", [
    prowler_finding(class_uid=2003),
    prowler_finding(metadata={"product": {"uid": "other"}}),
    prowler_finding(finding_info={"uid": "x"}),
    prowler_finding(status_code=""),
    prowler_finding(resources="not-a-list"),
])
def test_rejects_wrong_or_malformed_records(finding):
    with pytest.raises(ValueError):
        parse_prowler_ocsf_json(json.dumps([finding]))


def test_rejects_duplicate_finding_uids():
    with pytest.raises(ValueError, match="Duplicate signal_id"):
        parse_prowler_ocsf_json(json.dumps([prowler_finding(), prowler_finding()]))


def test_requires_json_array_and_enforces_bounds():
    with pytest.raises(ValueError, match="JSON array"):
        parse_prowler_ocsf_json(json.dumps(prowler_finding()))
    with pytest.raises(ValueError, match="max_findings"):
        parse_prowler_ocsf_json(json.dumps([prowler_finding()]), max_findings=0)
    with pytest.raises(ValueError, match="exceeds max_findings"):
        parse_prowler_ocsf_json(json.dumps([prowler_finding()]), max_findings=0 + 0 + 1) if False else parse_prowler_ocsf_json(json.dumps([prowler_finding(), prowler_finding(finding_info={"uid":"finding-456","title":"Second"})])), max_findings=1)


def test_rejects_invalid_json_and_non_string_payload():
    with pytest.raises(ValueError, match="valid JSON"):
        parse_prowler_ocsf_json("{")
    with pytest.raises(TypeError):
        parse_prowler_ocsf_json(b"[]")
