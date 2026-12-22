import json

import pytest

from nexusai.intelligence.domain_signals import SignalKind, relationship_from_signal
from nexusai.intelligence.network_telemetry import (
    iter_jsonl_records,
    parse_suricata_eve_jsonl,
    parse_suricata_eve_record,
    parse_zeek_conn_jsonl,
    parse_zeek_conn_record,
)


def zeek_record(**overrides):
    record = {
        "ts": 1591367999.305988,
        "uid": "CMdzit1AMNsmfAIiQc",
        "id.orig_h": "192.168.4.76",
        "id.orig_p": 36844,
        "id.resp_h": "192.168.4.1",
        "id.resp_p": 53,
        "proto": "udp",
        "service": "dns",
    }
    return record | overrides


def eve_record(event_type="flow", **overrides):
    record = {
        "timestamp": "2026-12-21T12:00:00.000000+0000",
        "flow_id": 586497171462735,
        "event_type": event_type,
        "src_ip": "192.168.2.14",
        "src_port": 50096,
        "dest_ip": "209.53.113.5",
        "dest_port": 80,
        "proto": "TCP",
    }
    if event_type == "alert":
        record["alert"] = {
            "signature_id": 2018358,
            "signature": "Suspicious HTTP request",
            "severity": 2,
        }
    return record | overrides


def test_zeek_conn_record_preserves_evidence_and_explicit_edge():
    signal = parse_zeek_conn_record(zeek_record())
    assert signal.source == "zeek.conn"
    assert signal.kind is SignalKind.NETWORK_EDGE
    assert signal.asset_key == "ip:192.168.4.76"
    assert dict(signal.attributes)["target_asset"] == "ip:192.168.4.1"
    edge = relationship_from_signal(signal)
    assert edge.observation_id == "zeek:conn:CMdzit1AMNsmfAIiQc"
    assert edge.evidence_ids == signal.evidence_ids


@pytest.mark.parametrize("record", [
    zeek_record(uid=""),
    zeek_record(**{"id.orig_h": "not-an-ip"}),
    zeek_record(**{"id.resp_p": True}),
    zeek_record(**{"id.orig_p": 65536}),
    zeek_record(proto=""),
])
def test_zeek_rejects_malformed_or_untrusted_fields(record):
    with pytest.raises((ValueError, TypeError)):
        parse_zeek_conn_record(record)


def test_suricata_flow_record_becomes_explicit_network_edge():
    signal = parse_suricata_eve_record(eve_record())
    assert signal.kind is SignalKind.NETWORK_EDGE
    assert dict(signal.attributes)["protocol"] == "tcp"
    assert relationship_from_signal(signal).target_asset == "ip:209.53.113.5"


def test_suricata_alert_is_detection_not_an_inferred_vulnerability():
    signal = parse_suricata_eve_record(eve_record("alert"))
    assert signal.kind is SignalKind.DETECTION
    assert "Suspicious HTTP request" in signal.summary
    with pytest.raises(ValueError, match="Only explicit"):
        relationship_from_signal(signal)


@pytest.mark.parametrize("record", [
    eve_record(event_type="dns"),
    eve_record(flow_id=True),
    eve_record(src_ip="bad"),
    eve_record(src_port=-1),
    eve_record(event_type="alert", alert={"signature_id": 2}),
])
def test_suricata_rejects_unsupported_or_malformed_records(record):
    with pytest.raises((ValueError, TypeError)):
        parse_suricata_eve_record(record)


def test_jsonl_import_is_bounded_and_validates_duplicate_ids():
    rows = [json.dumps(zeek_record()), "", json.dumps(zeek_record(uid="second"))]
    parsed = parse_zeek_conn_jsonl(rows, max_records=2)
    assert len(parsed) == 2
    with pytest.raises(ValueError, match="max_records"):
        parse_zeek_conn_jsonl(rows, max_records=1)
    with pytest.raises(ValueError, match="Duplicate signal_id"):
        parse_zeek_conn_jsonl([json.dumps(zeek_record()), json.dumps(zeek_record())])


def test_jsonl_rejects_non_object_invalid_and_oversized_lines():
    with pytest.raises(ValueError, match="must be an object"):
        list(iter_jsonl_records(["[]"]))
    with pytest.raises(ValueError, match="Invalid JSON"):
        list(iter_jsonl_records(["{"]))
    with pytest.raises(ValueError, match="exceeds 1 MiB"):
        list(iter_jsonl_records([" " * (1_048_577)]))


def test_suricata_jsonl_importer_normalizes_multiple_flow_records():
    rows = [json.dumps(eve_record()), json.dumps(eve_record(flow_id=586497171462736))]
    parsed = parse_suricata_eve_jsonl(rows, max_records=2)
    assert len(parsed) == 2
    assert all(item.source == "suricata.eve" for item in parsed)


def test_network_telemetry_rejects_duplicate_json_keys_and_total_byte_overflow():
    with pytest.raises(ValueError, match="Invalid JSON"):
        list(iter_jsonl_records(['{"uid":"one","uid":"two"}']))
    row = json.dumps(zeek_record())
    with pytest.raises(ValueError, match="total byte limit"):
        list(iter_jsonl_records([row], max_total_bytes=10))


def test_zeek_timestamp_rejects_nan_without_accepting_nonfinite_values():
    with pytest.raises(ValueError, match="ts must"):
        parse_zeek_conn_record(zeek_record(ts=float("nan")))
    with pytest.raises(ValueError):
        parse_zeek_conn_record(zeek_record(ts=10 ** 1000))
