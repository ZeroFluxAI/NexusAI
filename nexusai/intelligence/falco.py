"""Offline Falco JSON alert importer.

Consumes caller-supplied Falco JSON output (one object per line). It does not
start Falco, collect events, or treat a detection as a confirmed compromise.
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
_MAX_ATTRIBUTES = 32
_PRIORITIES = {
    "EMERGENCY", "ALERT", "CRITICAL", "ERROR",
    "WARNING", "NOTICE", "INFORMATIONAL", "DEBUG",
}


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key!r}.")
        result[key] = value
    return result


def _text(value: Any, field: str, *, limit: int, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > limit:
        qualifier = "non-empty " if required else ""
        raise ValueError(f"{field} must be a {qualifier}string up to {limit} characters.")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} must not contain control characters.")
    return value.strip()


def _timestamp(value: str) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("time must be an ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("time must include a timezone.")
    return value


def _scalar(value: Any) -> str | None:
    if isinstance(value, str):
        if len(value) > 512 or any(ord(char) < 32 for char in value):
            return None
        return value
    if type(value) in (int, float, bool):
        return str(value).lower() if isinstance(value, bool) else str(value)
    return None


def parse_falco_json_record(record: Mapping[str, Any]) -> DomainSignal:
    """Normalize one documented Falco JSON alert into a detection signal."""
    if not isinstance(record, Mapping):
        raise TypeError("Falco record must be a mapping.")
    hostname = _text(record.get("hostname"), "hostname", limit=255)
    rule = _text(record.get("rule"), "rule", limit=256)
    priority = _text(record.get("priority"), "priority", limit=32).upper()
    if priority not in _PRIORITIES:
        raise ValueError(f"Unsupported Falco priority {priority!r}.")
    timestamp = _timestamp(_text(record.get("time"), "time", limit=64))
    source = _text(record.get("source", "unknown"), "source", limit=128)
    output = _text(record.get("output"), "output", limit=4096, required=False)
    tags_value = record.get("tags", [])
    if not isinstance(tags_value, list) or len(tags_value) > 64:
        raise ValueError("tags must be a list containing at most 64 strings.")
    tags = tuple(_text(tag, "tag", limit=64) for tag in tags_value)
    fields = record.get("output_fields", {})
    if not isinstance(fields, Mapping):
        raise ValueError("output_fields must be an object when present.")

    canonical = json.dumps(dict(record), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    signal_id = f"falco:{digest}"
    attrs: list[tuple[str, str]] = [
        ("priority", priority),
        ("event_source", source),
        ("timestamp", timestamp),
    ]
    if output:
        attrs.append(("output", output[:512]))
    if tags:
        attrs.append(("tags", ",".join(tags)[:512]))
    for key in sorted(fields):
        if len(attrs) >= _MAX_ATTRIBUTES:
            break
        if not isinstance(key, str) or not key or len(key) > 128:
            raise ValueError("output_fields keys must be non-empty strings up to 128 characters.")
        scalar = _scalar(fields[key])
        if scalar is not None:
            attrs.append((f"field:{key}"[:64], scalar))
    return DomainSignal(
        signal_id=signal_id,
        domain=SecurityDomain.KUBERNETES if any(
            key.startswith(("k8s.", "container.", "k8s_")) for key in fields
        ) else SecurityDomain.NETWORK,
        kind=SignalKind.DETECTION,
        source="falco.json",
        asset_key=f"host:{hostname}",
        summary=f"Falco {priority}: {rule}"[:500],
        evidence_ids=(f"falco-report:{digest}",),
        attributes=tuple(attrs),
    )


def parse_falco_jsonl(
    lines: Iterable[str], *, max_records: int = MAX_RECORDS
) -> tuple[DomainSignal, ...]:
    """Parse bounded Falco JSON output, one alert object per line."""
    if type(max_records) is not int or not 1 <= max_records <= MAX_RECORDS:
        raise ValueError("max_records must be an integer from 1 to 100000.")
    signals: list[DomainSignal] = []
    for line_number, line in enumerate(lines, start=1):
        if not isinstance(line, str):
            raise TypeError("Falco JSONL input must contain strings.")
        if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
            raise ValueError(f"Falco record at line {line_number} exceeds 1 MiB.")
        if not line.strip():
            continue
        if len(signals) >= max_records:
            raise ValueError("Falco JSONL input exceeds max_records.")
        try:
            record = json.loads(line, object_pairs_hook=_reject_duplicate_keys)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"Invalid Falco JSON at line {line_number}.") from exc
        if not isinstance(record, dict):
            raise ValueError(f"Falco JSON record at line {line_number} must be an object.")
        signals.append(parse_falco_json_record(record))
    return validate_domain_signal_batch(tuple(signals), max_signals=max_records)
