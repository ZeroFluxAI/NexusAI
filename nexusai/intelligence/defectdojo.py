"""Offline DefectDojo API v2 findings-export importer.

Accepts a JSON export shaped like a paginated /api/v2/findings/ response
(or a direct list). No HTTP client, credentials, or remote writes are used.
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
MAX_FINDINGS = 100_000
_SEVERITIES = {"critical", "high", "medium", "low", "info", "informational"}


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


def _identifier(value: Any, field: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError(f"{field} must be a string or integer identifier.")
    result = str(value).strip()
    if not result or len(result) > 256 or any(ord(c) < 32 for c in result):
        raise ValueError(f"{field} is invalid.")
    return result


def parse_defectdojo_findings_json(payload: str) -> tuple[DomainSignal, ...]:
    """Import findings from a DefectDojo API v2 JSON export."""
    if not isinstance(payload, str):
        raise TypeError("DefectDojo payload must be a string.")
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("DefectDojo export exceeds 50 MiB.")
    try:
        root = json.loads(payload, object_pairs_hook=_pairs)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("DefectDojo export must be valid JSON.") from exc
    if isinstance(root, list):
        findings = root
    else:
        root = _obj(root, "export")
        findings = root.get("results")
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ValueError("DefectDojo results must be a list of at most 100000 findings.")
    digest = hashlib.sha256(
        json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    evidence_id = f"defectdojo:{digest}"
    signals: list[DomainSignal] = []
    for index, value in enumerate(findings):
        finding = _obj(value, f"results[{index}]")
        finding_id = _identifier(finding.get("id", f"row-{index}"), "finding.id")
        title = _str(finding.get("title"), "finding.title", 300, True)
        severity = _str(finding.get("severity"), "finding.severity", 32, True).casefold()
        if severity not in _SEVERITIES:
            raise ValueError(f"Unsupported DefectDojo severity {severity!r}.")
        product_id = finding.get("product")
        product_name = _str(finding.get("product_name"), "finding.product_name", 256)
        if product_id is not None:
            asset = "defectdojo:product:" + _identifier(product_id, "finding.product")
        elif product_name:
            asset = "defectdojo:product-name:" + product_name
        else:
            endpoint = _str(finding.get("endpoints"), "finding.endpoints", 512)
            asset = "defectdojo:unscoped:" + (endpoint or "unknown-product")
        if len(asset) > 512:
            raise ValueError("DefectDojo normalized asset identity exceeds 512 characters.")
        active = finding.get("active", True)
        verified = finding.get("verified", False)
        if type(active) is not bool or type(verified) is not bool:
            raise ValueError("DefectDojo active and verified fields must be booleans.")
        cwe = finding.get("cwe")
        cwe_text = "" if cwe is None else _identifier(cwe, "finding.cwe")
        signal_hash = hashlib.sha256(f"{digest}:{finding_id}".encode()).hexdigest()
        attrs = (
            ("finding_id", finding_id), ("severity", severity),
            ("active", str(active).lower()), ("verified", str(verified).lower()),
            ("cwe", cwe_text), ("source_status", _str(finding.get("status"), "finding.status", 64)),
        )
        signals.append(DomainSignal(
            signal_id=f"defectdojo:{signal_hash}",
            domain=SecurityDomain.GENERAL,
            kind=SignalKind.DETECTION,
            source="DefectDojo",
            asset_key=asset,
            summary=f"DefectDojo {severity} finding: {title}"[:500],
            evidence_ids=(evidence_id,),
            attributes=attrs,
        ))
    return validate_domain_signal_batch(tuple(signals), max_signals=MAX_FINDINGS)
