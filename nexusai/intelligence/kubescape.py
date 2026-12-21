"""Offline Kubescape JSON posture-report importer.

Supports the Kubescape posture report emitted by `kubescape scan --format json`.
Only explicit failed controls become findings; skipped and not-evaluated
controls are not misrepresented as vulnerabilities.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from nexusai.intelligence.domain_signals import (
    DomainSignal,
    SecurityDomain,
    SignalKind,
    validate_domain_signal_batch,
)

MAX_REPORT_BYTES = 50 * 1024 * 1024
MAX_RESULTS = 100_000
MAX_CONTROLS_PER_RESOURCE = 10_000
_STATUSES = {"failed", "passed", "skipped", "excluded", "irrelevant", "error", "unknown", ""}


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key!r}.")
        result[key] = value
    return result


def _object(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be an object.")
    return value


def _text(value: Any, field: str, limit: int, *, required: bool = False) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or len(value) > limit or (required and not value.strip()):
        raise ValueError(f"{field} must be a {'non-empty ' if required else ''}string up to {limit} characters.")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} contains control characters.")
    return value.strip()


def parse_kubescape_json(payload: str) -> tuple[DomainSignal, ...]:
    """Convert resource-scoped failed controls into provenance-backed signals."""
    if not isinstance(payload, str):
        raise TypeError("Kubescape report payload must be a string.")
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("Kubescape report exceeds the 50 MiB limit.")
    try:
        root = json.loads(payload, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Kubescape report must be valid JSON.") from exc
    root = _object(root, "report")
    metadata = _object(root.get("metadata", {}), "metadata")
    scan_metadata = _object(metadata.get("scanMetadata", {}), "metadata.scanMetadata")
    cluster_name = _text(root.get("clusterName"), "clusterName", 256)
    report_guid = _text(root.get("reportGUID"), "reportGUID", 256)
    cluster_identity = cluster_name or report_guid
    if not cluster_identity:
        cluster_identity = "unknown-cluster"
    cluster_key = f"kubescape:{cluster_identity}"
    if len(cluster_key) > 256:
        raise ValueError("Kubescape cluster identity exceeds 256 characters.")
    kubescape_version = _text(scan_metadata.get("kubescapeVersion"), "kubescapeVersion", 128)
    format_version = _text(scan_metadata.get("formatVersion"), "formatVersion", 128)
    results = root.get("results", [])
    if not isinstance(results, list) or len(results) > MAX_RESULTS:
        raise ValueError("results must be a list of at most 100000 entries.")
    digest = hashlib.sha256(
        json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    evidence_id = f"kubescape:{digest}"
    signals: list[DomainSignal] = []

    for result_index, result_value in enumerate(results):
        result = _object(result_value, f"results[{result_index}]")
        raw_resource = _object(result.get("rawResource", {}), f"results[{result_index}].rawResource")
        resource_id = _text(result.get("resourceID"), "result.resourceID", 256)
        raw_resource_id = _text(raw_resource.get("resourceID"), "rawResource.resourceID", 256)
        if not resource_id:
            resource_id = raw_resource_id
        if not resource_id:
            resource_id = f"result-{result_index}"
        controls = result.get("controls", [])
        if not isinstance(controls, list) or len(controls) > MAX_CONTROLS_PER_RESOURCE:
            raise ValueError("Each result.controls must be a list of at most 10000 entries.")
        for control_index, control_value in enumerate(controls):
            control = _object(control_value, f"controls[{control_index}]")
            control_id = _text(control.get("controlID"), "control.controlID", 128, required=True)
            name = _text(control.get("name"), "control.name", 256, required=True)
            status_value = control.get("status")
            if isinstance(status_value, Mapping):
                status_info = status_value
                status = _text(status_info.get("status", ""), "control.status.status", 32).casefold()
            else:
                status = _text(status_value, "control.status", 32, required=True).casefold()
                status_info = _object(control.get("statusInfo", {}), "control.statusInfo")
            if status not in _STATUSES:
                raise ValueError(f"Unsupported Kubescape control status {status!r}.")
            if status != "failed":
                continue
            detail = _text(status_info.get("info"), "control.status.info", 400)
            sub_status = _text(status_info.get("subStatus"), "control.status.subStatus", 128)
            signal_hash = hashlib.sha256(
                f"{digest}:{resource_id}:{control_id}:{control_index}".encode()
            ).hexdigest()
            attributes = (
                ("control_id", control_id),
                ("control_status", status),
                ("resource_id", resource_id),
                ("raw_resource_id", raw_resource_id),
                ("sub_status", sub_status),
                ("kubescape_version", kubescape_version),
                ("format_version", format_version),
            )
            summary = f"Kubescape failed control {control_id}: {name}"
            if detail:
                summary = f"{summary} — {detail}"
            resource_asset_key = f"{cluster_key}:{resource_id}"
            if len(resource_asset_key) > 512:
                raise ValueError("Kubescape resource identity exceeds 512 characters.")
            signals.append(DomainSignal(
                signal_id=f"kubescape:{signal_hash}",
                domain=SecurityDomain.KUBERNETES,
                kind=SignalKind.CONFIGURATION,
                source="Kubescape",
                asset_key=resource_asset_key,
                summary=summary[:500],
                evidence_ids=(evidence_id,),
                attributes=attributes,
            ))
            if len(signals) > 100_000:
                raise ValueError("Kubescape failed-control signal count exceeds 100000.")
    return validate_domain_signal_batch(tuple(signals), max_signals=100_000)
