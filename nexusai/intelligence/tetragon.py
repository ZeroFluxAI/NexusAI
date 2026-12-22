"""Offline Tetragon JSON event importer.

Parses caller-supplied JSONL exports only. It never starts Tetragon or
connects to Kubernetes, and imported events are detections/telemetry—not
proof of a vulnerability or compromise.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from nexusai.intelligence.domain_signals import (
    DomainSignal,
    SecurityDomain,
    SignalKind,
    validate_domain_signal_batch,
)

MAX_RECORD_BYTES = 1_048_576
MAX_RECORDS = 100_000
_EVENT_TYPES = {
    "process_exec", "process_exit", "process_kprobe", "process_tracepoint",
    "process_loader", "process_uprobe", "process_lsm", "process_usdt",
    "process_throttle",
}


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key!r}.")
        result[key] = value
    return result


def _string(value: Any, field: str, limit: int, *, required: bool = False) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > limit:
        raise ValueError(f"{field} must be a {'non-empty ' if required else ''}string up to {limit} characters.")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} must not contain control characters.")
    return value.strip()


def _event_time(value: Any) -> str:
    if value is None:
        return ""
    raw = _string(value, "time", 64, required=True)
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("time must be an ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("time must include a timezone.")
    return raw


def parse_tetragon_event(record: Mapping[str, Any]) -> DomainSignal:
    """Normalize one Tetragon GetEventsResponse JSON event."""
    if not isinstance(record, Mapping):
        raise TypeError("Tetragon record must be a mapping.")
    event_keys = [key for key in record if key in _EVENT_TYPES]
    if len(event_keys) != 1:
        raise ValueError("Tetragon record must contain exactly one supported event type.")
    event_type = event_keys[0]
    event = record[event_type]
    if not isinstance(event, Mapping):
        raise ValueError("Tetragon event payload must be an object.")
    process = event.get("process", {})
    if not isinstance(process, Mapping):
        raise ValueError("Tetragon process field must be an object.")
    node = _string(record.get("node_name"), "node_name", 255)
    cluster = _string(record.get("cluster_name"), "cluster_name", 255)
    event_time = _event_time(record.get("time"))
    binary = _string(process.get("binary"), "process.binary", 1024)
    exec_id = _string(process.get("exec_id"), "process.exec_id", 512)
    pod = process.get("pod", {})
    if pod is None:
        pod = {}
    if not isinstance(pod, Mapping):
        raise ValueError("process.pod must be an object when present.")
    namespace = _string(pod.get("namespace"), "process.pod.namespace", 255)
    pod_name = _string(pod.get("name"), "process.pod.name", 255)
    container = pod.get("container", {})
    if container is None:
        container = {}
    if not isinstance(container, Mapping):
        raise ValueError("process.pod.container must be an object when present.")
    container_id = _string(container.get("id"), "process.pod.container.id", 512)
    pid = process.get("pid")
    if pid is not None and (type(pid) is not int or pid < 0 or pid > 2**32 - 1):
        raise ValueError("process.pid must be an unsigned 32-bit integer.")
    if not any((node, cluster, namespace, pod_name, container_id)):
        raise ValueError("Tetragon event must identify a node, cluster, or workload.")
    if container_id:
        asset_key = f"container:{container_id}"
    elif namespace and pod_name:
        asset_key = f"k8s:{cluster or 'unknown'}/{namespace}/{pod_name}"
    elif node:
        asset_key = f"node:{cluster or 'unknown'}/{node}"
    else:
        asset_key = f"cluster:{cluster}"
    canonical = json.dumps(dict(record), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    attrs: list[tuple[str, str]] = [("event_type", event_type)]
    for key, value in (
        ("node_name", node), ("cluster_name", cluster),
        ("namespace", namespace), ("pod_name", pod_name),
        ("container_id", container_id), ("binary", binary),
        ("exec_id", exec_id), ("timestamp", event_time),
    ):
        if value and len(attrs) < 32:
            attrs.append((key, value[:512]))
    if pid is not None:
        attrs.append(("pid", str(pid)))
    if "parent" in event and isinstance(event["parent"], Mapping):
        parent_binary = _string(event["parent"].get("binary"), "parent.binary", 1024)
        if parent_binary:
            attrs.append(("parent_binary", parent_binary[:512]))
    summary_parts = [event_type.replace("_", " ")]
    if binary:
        summary_parts.append(binary)
    if pid is not None:
        summary_parts.append(f"pid={pid}")
    return DomainSignal(
        signal_id=f"tetragon:{digest}",
        domain=SecurityDomain.KUBERNETES,
        kind=SignalKind.DETECTION,
        source="tetragon.json",
        asset_key=asset_key,
        summary="Tetragon " + " ".join(summary_parts),
        evidence_ids=(f"tetragon-report:{digest}",),
        attributes=tuple(attrs),
    )


def parse_tetragon_jsonl(
    lines: Iterable[str], *, max_records: int = MAX_RECORDS
) -> tuple[DomainSignal, ...]:
    """Parse bounded Tetragon JSONL events."""
    if type(max_records) is not int or not 1 <= max_records <= MAX_RECORDS:
        raise ValueError("max_records must be an integer from 1 to 100000.")
    signals: list[DomainSignal] = []
    for line_number, line in enumerate(lines, start=1):
        if not isinstance(line, str):
            raise TypeError("Tetragon JSONL input must contain strings.")
        if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
            raise ValueError(f"Tetragon record at line {line_number} exceeds 1 MiB.")
        if not line.strip():
            continue
        if len(signals) >= max_records:
            raise ValueError("Tetragon JSONL input exceeds max_records.")
        try:
            record = json.loads(line, object_pairs_hook=_pairs)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"Invalid Tetragon JSON at line {line_number}.") from exc
        if not isinstance(record, dict):
            raise ValueError(f"Tetragon JSON record at line {line_number} must be an object.")
        signals.append(parse_tetragon_event(record))
    return validate_domain_signal_batch(tuple(signals), max_signals=max_records)
