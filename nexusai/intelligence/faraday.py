"""Offline Faraday Server API v3 vulnerability-export importer.

Accepts a JSON list or a paginated results envelope exported from
/_api/v3/ws/<workspace>/vulns/. No server connection is made.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from nexusai.intelligence.domain_signals import (
    DomainSignal, SecurityDomain, SignalKind, validate_domain_signal_batch,
)

MAX_REPORT_BYTES = 50 * 1024 * 1024
MAX_VULNERABILITIES = 100_000
_SEVERITIES = {"critical", "high", "medium", "low", "informational", "unclassified"}


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON object key: {key!r}.")
        out[key] = value
    return out


def _obj(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be an object.")
    return value


def _str(value: Any, field: str, limit: int, required: bool = False) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or len(value) > limit or (required and not value.strip()):
        raise ValueError(f"{field} must be a {'non-empty ' if required else ''}string up to {limit} characters.")
    if any(ord(c) < 32 for c in value):
        raise ValueError(f"{field} contains control characters.")
    return value.strip()


def _id(value: Any, field: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError(f"{field} must be a string or integer.")
    text = str(value).strip()
    if not text or len(text) > 256:
        raise ValueError(f"{field} is invalid.")
    return text


def parse_faraday_vulnerabilities_json(payload: str) -> tuple[DomainSignal, ...]:
    """Import Faraday v3 vulnerability objects while preserving explicit scope."""
    if not isinstance(payload, str):
        raise TypeError("Faraday payload must be a string.")
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("Faraday export exceeds 50 MiB.")
    try:
        root = json.loads(payload, object_pairs_hook=_pairs)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Faraday export must be valid JSON.") from exc
    if isinstance(root, list):
        items = root
    else:
        root = _obj(root, "export")
        items = root.get("results", root.get("vulnerabilities"))
    if not isinstance(items, list) or len(items) > MAX_VULNERABILITIES:
        raise ValueError("Faraday vulnerabilities must be a list of at most 100000 entries.")
    digest = hashlib.sha256(
        json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    evidence_id = f"faraday:{digest}"
    signals: list[DomainSignal] = []
    for index, value in enumerate(items):
        vuln = _obj(value, f"vulnerabilities[{index}]")
        vuln_id = _id(vuln.get("id", vuln.get("_id", f"row-{index}")), "vulnerability.id")
        name = _str(vuln.get("name"), "vulnerability.name", 300, True)
        severity = _str(vuln.get("severity"), "vulnerability.severity", 32, True).casefold()
        if severity not in _SEVERITIES:
            raise ValueError(f"Unsupported Faraday severity {severity!r}.")
        workspace = _str(vuln.get("ws"), "vulnerability.ws", 128, True)
        parent = _id(vuln.get("parent"), "vulnerability.parent") if vuln.get("parent") is not None else ""
        parent_type = _str(vuln.get("parent_type"), "vulnerability.parent_type", 64)
        if not parent:
            raise ValueError("Faraday vulnerability.parent is required to preserve asset scope.")
        asset = f"faraday:{workspace}:{parent_type or 'parent'}:{parent}"
        if len(asset) > 512:
            raise ValueError("Faraday normalized asset identity exceeds 512 characters.")
        confirmed = vuln.get("confirmed", False)
        owned = vuln.get("owned", False)
        if type(confirmed) is not bool or type(owned) is not bool:
            raise ValueError("Faraday confirmed and owned fields must be booleans.")
        refs = vuln.get("refs", [])
        if not isinstance(refs, list) or len(refs) > 100:
            raise ValueError("Faraday refs must be a list of at most 100 entries.")
        ref_text = ",".join(_str(x, "vulnerability.refs[]", 128) for x in refs)[:512]
        signal_hash = hashlib.sha256(f"{digest}:{vuln_id}".encode()).hexdigest()
        attrs = (
            ("vulnerability_id", vuln_id), ("severity", severity),
            ("status", _str(vuln.get("status"), "vulnerability.status", 64)),
            ("confirmed", str(confirmed).lower()), ("owned", str(owned).lower()),
            ("parent_type", parent_type), ("references", ref_text),
        )
        signals.append(DomainSignal(
            signal_id=f"faraday:{signal_hash}",
            domain=SecurityDomain.NETWORK,
            kind=SignalKind.DETECTION,
            source="Faraday",
            asset_key=asset,
            summary=f"Faraday {severity} vulnerability: {name}"[:500],
            evidence_ids=(evidence_id,),
            attributes=attrs,
        ))
    return validate_domain_signal_batch(tuple(signals), max_signals=MAX_VULNERABILITIES)
