import json

import pytest

from nexusai.intelligence.domain_signals import SecurityDomain, SignalKind
from nexusai.intelligence.kube_bench import parse_kube_bench_json


def kube_bench_report():
    return {
        "Controls": [
            {
                "id": "1",
                "version": "1.8.0",
                "detected_version": "1.30",
                "text": "Master Node Security Configuration",
                "node_type": "master",
                "tests": [
                    {
                        "section": "1.1",
                        "type": "master",
                        "desc": "API Server",
                        "pass": 1,
                        "fail": 1,
                        "warn": 0,
                        "info": 0,
                        "results": [
                            {
                                "test_number": "1.1.1",
                                "test_desc": "Ensure anonymous authentication is disabled",
                                "status": "FAIL",
                                "remediation": "Set --anonymous-auth=false",
                                "test_info": ["API server flag"],
                                "actual_value": "true",
                                "scored": True,
                                "expected_result": "false",
                                "reason": "",
                            },
                            {
                                "test_number": "1.1.2",
                                "test_desc": "Ensure profiling is disabled",
                                "status": "PASS",
                                "remediation": "",
                                "actual_value": "false",
                                "scored": True,
                                "expected_result": "false",
                            },
                        ],
                    }
                ],
            }
        ],
        "Totals": {
            "total_pass": 1,
            "total_fail": 1,
            "total_warn": 0,
            "total_info": 0,
        },
    }


def test_imports_kube_bench_control_group_check_schema():
    signals = parse_kube_bench_json(json.dumps(kube_bench_report()), cluster_id="cluster-prod-01")
    assert len(signals) == 2
    failed = signals[0]
    assert failed.domain is SecurityDomain.KUBERNETES
    assert failed.kind is SignalKind.CONFIGURATION
    assert failed.source == "kube-bench.json"
    assert failed.asset_key == "kubernetes:cluster-prod-01:master"
    assert failed.summary.startswith("FAIL:")
    attrs = dict(failed.attributes)
    assert attrs["check_id"] == "1.1.1"
    assert attrs["status"] == "FAIL"
    assert attrs["benchmark_version"] == "1.8.0"
    assert attrs["remediation"] == "Set --anonymous-auth=false"
    assert failed.evidence_ids[0].startswith("kube-bench-report:")


def test_cluster_identity_is_required_to_prevent_cross_cluster_collisions():
    with pytest.raises(TypeError, match="cluster_id"):
        parse_kube_bench_json(json.dumps(kube_bench_report()))
    first = parse_kube_bench_json(json.dumps(kube_bench_report()), cluster_id="cluster-a")
    second = parse_kube_bench_json(json.dumps(kube_bench_report()), cluster_id="cluster-b")
    assert first[0].asset_key != second[0].asset_key


@pytest.mark.parametrize("status", ["PASS", "FAIL", "WARN", "INFO"])
def test_accepts_documented_kube_bench_result_states(status):
    report = kube_bench_report()
    report["Controls"][0]["tests"][0]["results"][0]["status"] = status
    assert len(parse_kube_bench_json(json.dumps(report), cluster_id="cluster-1")) == 2


@pytest.mark.parametrize("status", ["UNKNOWN", "SKIP", "ERROR"])
def test_rejects_unsupported_kube_bench_result_states(status):
    report = kube_bench_report()
    report["Controls"][0]["tests"][0]["results"][0]["status"] = status
    with pytest.raises(ValueError, match="Unsupported"):
        parse_kube_bench_json(json.dumps(report), cluster_id="cluster-1")


def test_rejects_malformed_nested_controls_and_check_fields():
    report = kube_bench_report()
    report["Controls"] = {}
    with pytest.raises(ValueError, match="Controls"):
        parse_kube_bench_json(json.dumps(report), cluster_id="cluster-1")
    report = kube_bench_report()
    report["Controls"][0]["tests"][0]["results"][0]["scored"] = "true"
    with pytest.raises(ValueError, match="scored"):
        parse_kube_bench_json(json.dumps(report), cluster_id="cluster-1")


def test_rejects_duplicate_json_keys_and_invalid_payloads():
    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_kube_bench_json('{"Controls":[],"Controls":[]}', cluster_id="cluster-1")
    with pytest.raises(ValueError, match="valid JSON"):
        parse_kube_bench_json("{", cluster_id="cluster-1")
    with pytest.raises(TypeError):
        parse_kube_bench_json(b"{}", cluster_id="cluster-1")


def test_enforces_signal_limits_and_stable_report_identity():
    report = kube_bench_report()
    payload = json.dumps(report)
    with pytest.raises(ValueError, match="max_signals"):
        parse_kube_bench_json(payload, cluster_id="cluster-1", max_signals=1)
    compact = json.dumps(report, separators=(",", ":"))
    pretty = json.dumps(report, indent=2)
    first = parse_kube_bench_json(compact, cluster_id="cluster-1")
    second = parse_kube_bench_json(pretty, cluster_id="cluster-1")
    assert first[0].signal_id == second[0].signal_id
    assert first[0].evidence_ids == second[0].evidence_ids


def test_empty_benchmark_results_return_empty_tuple():
    assert parse_kube_bench_json(json.dumps({"Controls": [], "Totals": {}}), cluster_id="cluster-1") == ()
