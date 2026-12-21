"""Offline TShark field-export importer.

Parses caller-supplied TSV produced by TShark's `-T fields` output. It
never launches packet capture or contacts a network. Packet observations are
telemetry, not proof of compromise.
"""
from __future__ import annotations

import csv
import hashlib
import ipaddress
import io
from collections.abc import Iterable

from nexusai.intelligence.domain_signals import (
    DomainSignal,
    SecurityDomain,
    SignalKind,
    validate_domain_signal_batch,
)

MAX_REPORT_BYTES = 50 * 1024 * 1024
MAX_RECORDS = 100_000
_REQUIRED = (
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ipv6.src",
    "tcp.srcport",
    "udp.srcport",
    "ip.dst",
    "ipv6.dst",
    "tcp.dstport",
    "udp.dstport",
    "_ws.col.Protocol",
)


def _ip(value: str, field: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError(f"{field} must contain a valid IP address.") from exc


def _port(value: str, field: str) -> str:
    try:
        parsed = int(value, 10)
    except ValueError as exc:
        raise ValueError(f"{field} must contain an integer port.") from exc
    if not 0 <= parsed <= 65535:
        raise ValueError(f"{field} must be between 0 and 65535.")
    return str(parsed)


def parse_tshark_fields_tsv(
    payload: str, *, capture_id: str, max_records: int = MAX_RECORDS
) -> tuple[DomainSignal, ...]:
    """Parse TShark TSV with a header and the documented required field names.

    Configure TShark with `-T fields -E header=y -E separator=\\t` and
    request the columns listed in `_REQUIRED`. Either IPv4 or IPv6 address
    columns may be empty; TCP/UDP port columns may be empty for non-TCP/UDP.
    """
    if not isinstance(payload, str):
        raise TypeError("TShark payload must be a string.")
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("TShark export exceeds the 50 MiB limit.")
    if not isinstance(capture_id, str) or not capture_id.strip() or len(capture_id) > 128:
        raise ValueError("capture_id must be a non-empty string up to 128 characters.")
    if type(max_records) is not int or not 1 <= max_records <= MAX_RECORDS:
        raise ValueError("max_records must be an integer from 1 to 100000.")
    reader = csv.DictReader(io.StringIO(payload, newline=""), delimiter="\\t")
    if reader.fieldnames is None or len(reader.fieldnames) > 128:
        raise ValueError("TShark TSV must include a header with at most 128 columns.")
    if len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError("TShark TSV header contains duplicate column names.")
    missing = set(_REQUIRED) - set(reader.fieldnames)
    if missing:
        raise ValueError("TShark TSV is missing required columns: " + ", ".join(sorted(missing)))
    signals: list[DomainSignal] = []
    seen_frames: set[str] = set()
    for line_number, row in enumerate(reader, start=2):
        if None in row:
            raise ValueError(f"TShark TSV row {line_number} has more fields than the header.")
        if not any((value or "").strip() for value in row.values()):
            continue
        if len(signals) >= max_records:
            raise ValueError("TShark export exceeds max_records.")
        frame = (row.get("frame.number") or "").strip()
        if not frame.isdecimal() or int(frame) < 1:
            raise ValueError(f"Invalid frame.number at row {line_number}.")
        if frame in seen_frames:
            raise ValueError(f"Duplicate frame.number {frame}.")
        seen_frames.add(frame)
        source_raw = (row.get("ip.src") or row.get("ipv6.src") or "").strip()
        target_raw = (row.get("ip.dst") or row.get("ipv6.dst") or "").strip()
        source_ip = _ip(source_raw, "source address")
        target_ip = _ip(target_raw, "destination address")
        protocol = (row.get("_ws.col.Protocol") or "").strip()
        if not protocol or len(protocol) > 32 or any(ord(ch) < 32 for ch in protocol):
            raise ValueError(f"Invalid protocol at row {line_number}.")
        timestamp = (row.get("frame.time_epoch") or "").strip()
        try:
            epoch = float(timestamp)
        except ValueError as exc:
            raise ValueError(f"Invalid frame.time_epoch at row {line_number}.") from exc
        if epoch < 0 or not epoch < float("inf"):
            raise ValueError(f"Invalid frame.time_epoch at row {line_number}.")
        source_port_raw = (row.get("tcp.srcport") or row.get("udp.srcport") or "").strip()
        target_port_raw = (row.get("tcp.dstport") or row.get("udp.dstport") or "").strip()
        source_port = _port(source_port_raw, "source port") if source_port_raw else "0"
        target_port = _port(target_port_raw, "destination port") if target_port_raw else "0"
        canonical = f"{capture_id}\\0{frame}\\0{source_ip}\\0{target_ip}\\0{protocol}\\0{timestamp}"
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        attrs = (
            ("target_asset", f"ip:{target_ip}"),
            ("relationship_type", "observed_network_communication"),
            ("protocol", protocol.lower()),
            ("source_port", source_port),
            ("destination_port", target_port),
            ("frame_number", frame),
            ("timestamp_unix", timestamp),
        )
        signals.append(DomainSignal(
            signal_id=f"tshark:{digest}",
            domain=SecurityDomain.NETWORK,
            kind=SignalKind.NETWORK_EDGE,
            source="tshark.fields",
            asset_key=f"ip:{source_ip}",
            summary=f"TShark observed {protocol.upper()} packet {source_ip}:{source_port} -> {target_ip}:{target_port}"[:500],
            evidence_ids=(f"tshark-capture:{capture_id}",),
            attributes=attrs,
        ))
    return validate_domain_signal_batch(tuple(signals), max_signals=max_records)
