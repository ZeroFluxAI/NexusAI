import json

import pytest

from nexusai.intelligence.domain_signals import SecurityDomain, SignalKind
from nexusai.intelligence.falco import parse_falco_json_record, parse_falco_jsonl


def alert():
    return {
        "time": "2026-12-21T10:00:00.123456789Z",
        "rule": "Terminal shell in container",
        "priority": "Critical",
        "output": "A shell was spawned in a container",
        "hostname": "worker-01",
        "source": "syscall",
        "tags": ["container", "mitre_execution"],
        "output_fields": {
            "container.id": "abc123",
            "container.image.repository": "docker.io/library/alpine",
            "k8s.ns.name": "default",
            "k8s.pod.name": "web-0",
            "proc.name": "sh",
            "evt.type": "execve",
        },
    }


def test_imports_documented_falco_json_alert():
    signal = parse_falco_json_record(alert())
    assert signal.domain is SecurityDomain.KUBERNETES
    assert signal.kind is SignalKind.DETECTION
    assert signal.source == "falco.json"
    assert signal.asset_key == "host:worker-01"
    assert signal.summary == "Falco CRITICAL: Terminal shell in container"
    attrs = dict(signal.attributes)
    assert attrs["priority"] == "CRITICAL"
    assert attrs["field:k8s.ns.name"] == "default"
    assert signal.evidence_ids[0].startswith("falco-report:")


def test_jsonl_import_is_stable_and_skips_blank_lines():
    payload = json.dumps(alert(), separators=(",", ":"))
    first = parse_falco_jsonl(["", payload])
    second = parse_falco_jsonl([json.dumps(alert(), indent=2)])
    assert first == second


@pytest.mark.parametrize("priority", ["TRACE", "SEVERE", ""])
def test_rejects_unknown_priority(priority):
    value = alert()
    value["priority"] = priority
    with pytest.raises(ValueError, match="priority"):
        parse_falco_json_record(value)


@pytest.mark.parametrize("timestamp", ["yesterday", "2026-12-21T10:00:00", ""])
def test_requires_timezone_aware_iso_timestamp(timestamp):
    value = alert()
    value["time"] = timestamp
    with pytest.raises(ValueError, match="time"):
        parse_falco_json_record(value)


def test_rejects_duplicate_json_keys_and_non_object_records():
    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_falco_jsonl(['{"rule":"a","rule":"b"}'])
    with pytest.raises(ValueError, match="must be an object"):
        parse_falco_jsonl(["[]"])


def test_rejects_malformed_tags_and_output_fields():
    value = alert()
    value["tags"] = "container"
    with pytest.raises(ValueError, match="tags"):
        parse_falco_json_record(value)
    value = alert()
    value["output_fields"] = []
    with pytest.raises(ValueError, match="output_fields"):
        parse_falco_json_record(value)


def test_enforces_record_count_and_payload_size():
    with pytest.raises(ValueError, match="max_records"):
        parse_falco_jsonl([json.dumps(alert())], max_records=0)
    with pytest.raises(ValueError, match="max_records"):
        parse_falco_jsonl([json.dumps(alert()), json.dumps(alert())], max_records=1)
    with pytest.raises(ValueError, match="1 MiB"):
        parse_falco_jsonl([" " * (1024 * 1024 + 1)])


def test_rejects_non_string_lines_and_duplicate_signal_ids():
    with pytest.raises(TypeError, match="strings"):
        parse_falco_jsonl([b"{}"])
    value = json.dumps(alert())
    with pytest.raises(ValueError, match="Duplicate signal_id"):
        parse_falco_jsonl([value, value])
