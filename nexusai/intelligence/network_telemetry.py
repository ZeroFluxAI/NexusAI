"""Strict JSONL importers for Zeek conn.log and Suricata EVE telemetry.

These adapters parse supplied files only. They never launch sensors, capture
traffic, contact remote systems, or treat telemetry as proof of compromise.
"""
from __future__ import annotations

import ipaddress
import json
import math
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from nexusai.intelligence.domain_signals import (
    DomainSignal,
    SecurityDomain,
    SignalKind,
    validate_domain_signal_batch,
)

MAX_RECORD_BYTES = 1_048_576
MAX_TOTAL_BYTES = 50 * 1024 * 1024


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key in network telemetry.")
        result[key] = value
    return result


def _reject_constant(_value: str):
    raise ValueError("Non-standard JSON constant in network telemetry.")


def _ip(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an IP address string.")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError(f"{field} must be a valid IPv4 or IPv6 address.") from exc


def _port(value: Any, field: str) -> str:
    if type(value) is not int or not 0 <= value <= 65535:
        raise ValueError(f"{field} must be an integer from 0 to 65535.")
    return str(value)


def _text(value: Any, field: str, *, limit: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{field} must be a non-empty string up to {limit} characters.")
    return value.strip()


def _edge_signal(
    *, signal_id: str, source: str, src: str, dst: str, proto: str,
    src_port: str, dst_port: str, summary: str, kind: SignalKind,
    extra: tuple[tuple[str, str], ...] = (),
) -> DomainSignal:
    attrs = (
        ("target_asset", f"ip:{dst}"),
        ("relationship_type", "observed_network_communication"),
        ("protocol", proto.lower()),
        ("source_port", src_port),
        ("destination_port", dst_port),
    ) + extra
    return DomainSignal(
        signal_id=signal_id,
        domain=SecurityDomain.NETWORK,
        kind=kind,
        source=source,
        asset_key=f"ip:{src}",
        summary=summary[:500],
        evidence_ids=(signal_id,),
        attributes=attrs,
    )


def parse_zeek_conn_record(record: Mapping[str, Any]) -> DomainSignal:
    """Normalize one Zeek JSON conn.log record into an explicit network edge."""
    if not isinstance(record, Mapping):
        raise TypeError("Zeek record must be a mapping.")
    uid = _text(record.get("uid"), "uid", limit=96)
    src = _ip(record.get("id.orig_h"), "id.orig_h")
    dst = _ip(record.get("id.resp_h"), "id.resp_h")
    proto = _text(record.get("proto"), "proto", limit=32)
    src_port = _port(record.get("id.orig_p"), "id.orig_p")
    dst_port = _port(record.get("id.resp_p"), "id.resp_p")
    extra: list[tuple[str, str]] = []
    service = record.get("service")
    if service is not None:
        extra.append(("service", _text(service, "service", limit=128)))
    ts = record.get("ts")
    if ts is not None:
        if type(ts) not in (int, float) or ts < 0 or (isinstance(ts, float) and not math.isfinite(ts)):
            raise ValueError("ts must be a non-negative number when present.")
        extra.append(("timestamp_unix", str(ts)))
    return _edge_signal(
        signal_id=f"zeek:conn:{uid}", source="zeek.conn",
        src=src, dst=dst, proto=proto, src_port=src_port, dst_port=dst_port,
        summary=f"Zeek observed {proto.upper()} connection {src}:{src_port} -> {dst}:{dst_port}",
        kind=SignalKind.NETWORK_EDGE, extra=tuple(extra),
    )


def parse_suricata_eve_record(record: Mapping[str, Any]) -> DomainSignal:
    """Normalize a Suricata EVE flow or alert record; ignore other event types."""
    if not isinstance(record, Mapping):
        raise TypeError("Suricata EVE record must be a mapping.")
    event_type = _text(record.get("event_type"), "event_type", limit=32).lower()
    if event_type not in {"flow", "alert"}:
        raise ValueError("Only Suricata EVE flow and alert records are supported.")
    flow_id = record.get("flow_id")
    if type(flow_id) is not int or flow_id < 0:
        raise ValueError("flow_id must be a non-negative integer.")
    timestamp = _text(record.get("timestamp"), "timestamp", limit=64)
    src = _ip(record.get("src_ip"), "src_ip")
    dst = _ip(record.get("dest_ip"), "dest_ip")
    proto = _text(record.get("proto"), "proto", limit=32)
    src_port = _port(record.get("src_port"), "src_port")
    dst_port = _port(record.get("dest_port"), "dest_port")
    extra: list[tuple[str, str]] = [("timestamp", timestamp), ("event_type", event_type)]
    if event_type == "alert":
        alert = record.get("alert")
        if not isinstance(alert, Mapping):
            raise ValueError("alert event requires an alert object.")
        signature_id = alert.get("signature_id")
        if type(signature_id) is not int or signature_id < 0:
            raise ValueError("alert.signature_id must be a non-negative integer.")
        signature = _text(alert.get("signature"), "alert.signature", limit=300)
        extra.extend((
            ("signature_id", str(signature_id)),
            ("signature", signature),
        ))
        kind = SignalKind.DETECTION
        summary = f"Suricata alert {signature_id}: {signature}"
    else:
        kind = SignalKind.NETWORK_EDGE
        summary = f"Suricata observed {proto.upper()} flow {src}:{src_port} -> {dst}:{dst_port}"
    signal_id = f"suricata:eve:{flow_id}:{event_type}:{timestamp}"
    if len(signal_id) > 128:
        raise ValueError("Suricata event identity exceeds 128 characters.")
    return _edge_signal(
        signal_id=signal_id, source="suricata.eve",
        src=src, dst=dst, proto=proto, src_port=src_port, dst_port=dst_port,
        summary=summary, kind=kind, extra=tuple(extra),
    )


def iter_jsonl_records(
    lines: Iterable[str], *, max_records: int = 100_000,
    max_total_bytes: int = MAX_TOTAL_BYTES,
) -> Iterator[dict[str, Any]]:
    """Yield bounded JSON objects from caller-supplied JSONL lines."""
    if type(max_records) is not int or not 1 <= max_records <= 100_000:
        raise ValueError("max_records must be an integer from 1 to 100000.")
    if type(max_total_bytes) is not int or not 1 <= max_total_bytes <= 256 * 1024 * 1024:
        raise ValueError("max_total_bytes must be from 1 byte to 256 MiB.")
    count = 0
    total_bytes = 0
    for line_number, line in enumerate(lines, start=1):
        if not isinstance(line, str):
            raise TypeError("JSONL input must contain strings.")
        line_bytes = len(line.encode("utf-8"))
        if line_bytes > MAX_RECORD_BYTES:
            raise ValueError(f"JSONL record at line {line_number} exceeds 1 MiB.")
        total_bytes += line_bytes
        if total_bytes > max_total_bytes:
            raise ValueError("JSONL telemetry exceeds the total byte limit.")
        if not line.strip():
            continue
        count += 1
        if count > max_records:
            raise ValueError("JSONL input exceeds max_records.")
        try:
            value = json.loads(
                line, object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_constant,
            )
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise ValueError(f"Invalid JSON at line {line_number}.") from exc
        if not isinstance(value, dict):
            raise ValueError(f"JSONL record at line {line_number} must be an object.")
        yield value


def parse_zeek_conn_jsonl(lines: Iterable[str], *, max_records: int = 100_000) -> tuple[DomainSignal, ...]:
    signals = tuple(parse_zeek_conn_record(item) for item in iter_jsonl_records(lines, max_records=max_records))
    return validate_domain_signal_batch(signals, max_signals=max_records)


def parse_suricata_eve_jsonl(lines: Iterable[str], *, max_records: int = 100_000) -> tuple[DomainSignal, ...]:
    signals = tuple(parse_suricata_eve_record(item) for item in iter_jsonl_records(lines, max_records=max_records))
    return validate_domain_signal_batch(signals, max_signals=max_records)
