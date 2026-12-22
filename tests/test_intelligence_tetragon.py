import json

import pytest

from nexusai.intelligence.domain_signals import SecurityDomain, SignalKind
from nexusai.intelligence.tetragon import parse_tetragon_event, parse_tetragon_jsonl


def event():
    return {
        "process_exec": {
            "process": {
                "exec_id": "abc-123",
                "pid": 68790,
                "binary": "/usr/bin/netserver",
                "arguments": "-D",
                "pod": {
                    "namespace": "default",
                    "name": "tiefighter",
                    "container": {"id": "containerd://deadbeef", "name": "spaceship"},
                },
            },
            "parent": {"binary": "/usr/bin/containerd-shim"},
        },
        "node_name": "worker-1",
        "cluster_name": "prod",
        "time": "2026-12-21T10:00:00.123456789Z",
    }


def test_imports_documented_tetragon_process_event():
    signal = parse_tetragon_event(event())
    assert signal.domain is SecurityDomain.KUBERNETES
    assert signal.kind is SignalKind.DETECTION
    assert signal.source == "tetragon.json"
    assert signal.asset_key == "container:containerd://deadbeef"
    attrs = dict(signal.attributes)
    assert attrs["event_type"] == "process_exec"
    assert attrs["binary"] == "/usr/bin/netserver"
    assert attrs["parent_binary"] == "/usr/bin/containerd-shim"
    assert attrs["pid"] == "68790"
    assert signal.evidence_ids[0].startswith("tetragon-report:")


def test_imports_node_scoped_event_without_container():
    value = {
        "process_exit": {"process": {"pid": 4, "binary": "/bin/sh"}},
        "node_name": "node-a",
    }
    signal = parse_tetragon_event(value)
    assert signal.asset_key == "node:unknown/node-a"


def test_jsonl_is_stable_and_skips_blank_lines():
    payload = json.dumps(event(), separators=(",", ":"))
    assert parse_tetragon_jsonl(["", payload]) == parse_tetragon_jsonl(
        [json.dumps(event(), indent=2)]
    )


@pytest.mark.parametrize("bad", [{}, {"process_exec": {}, "process_exit": {}}])
def test_rejects_missing_or_multiple_event_types(bad):
    with pytest.raises(ValueError, match="exactly one"):
        parse_tetragon_event(bad)


def test_rejects_bad_process_and_pid():
    value = event()
    value["process_exec"]["process"] = []
    with pytest.raises(ValueError, match="process field"):
        parse_tetragon_event(value)
    value = event()
    value["process_exec"]["process"]["pid"] = -1
    with pytest.raises(ValueError, match="pid"):
        parse_tetragon_event(value)


def test_rejects_duplicate_keys_non_object_and_invalid_time():
    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_tetragon_jsonl(['{"process_exec":{},"process_exec":{}}'])
    with pytest.raises(ValueError, match="must be an object"):
        parse_tetragon_jsonl(["[]"])
    value = event()
    value["time"] = "not-a-time"
    with pytest.raises(ValueError, match="ISO-8601"):
        parse_tetragon_event(value)


def test_requires_asset_identity_and_bounds():
    with pytest.raises(ValueError, match="identify a node"):
        parse_tetragon_event({"process_exec": {"process": {"binary": "/bin/sh"}}})
    with pytest.raises(ValueError, match="max_records"):
        parse_tetragon_jsonl([], max_records=0)
    with pytest.raises(ValueError, match="max_records"):
        parse_tetragon_jsonl([json.dumps(event()), json.dumps(event())], max_records=1)
    with pytest.raises(ValueError, match="1 MiB"):
        parse_tetragon_jsonl([" " * (1024 * 1024 + 1)])


def test_rejects_non_string_lines_and_duplicate_signal_ids():
    with pytest.raises(TypeError, match="strings"):
        parse_tetragon_jsonl([b"{}"])
    payload = json.dumps(event())
    with pytest.raises(ValueError, match="Duplicate signal_id"):
        parse_tetragon_jsonl([payload, payload])
