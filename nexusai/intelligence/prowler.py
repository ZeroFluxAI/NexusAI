"""Prowler OCSF JSON report importer.

Parses exported reports only. It does not authenticate to cloud providers,
launch Prowler, or make cloud API calls.
"""
from __future__ import annotations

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
MAX_FINDINGS = 100_000
MAX_RESOURCES_PER_FINDING = 100


def _required_text(value: Any, field: str, *, limit: int = 512) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{field} must be a non-empty string up to {limit} characters.")
    return value.strip()


def _optional_text(value: Any, field: str, *, limit: int = 512) -> str:
    if value is None or value == "":
        return ""
    return _required_text(value, field, limit=limit)


def _nested_mapping(parent: Mapping[str, Any], key: str, field: str) -> Mapping[str, Any]:
    value = parent.get(key)
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be an object.")
    return value


def _signals_for_finding(finding: Mapping[str, Any]) -> tuple[DomainSignal, ...]:
    if type(finding.get("class_uid")) is not int or finding["class_uid"] != 2004:
        raise ValueError("Prowler record must use OCSF Detection Finding class_uid 2004.")
    metadata = _nested_mapping(finding, "metadata", "metadata")
    product = _nested_mapping(metadata, "product", "metadata.product")
    if _required_text(product.get("uid"), "metadata.product.uid", limit=64).casefold() != "prowler":
        raise ValueError("OCSF product identity is not Prowler.")
    finding_info = _nested_mapping(finding, "finding_info", "finding_info")
    finding_uid = _required_text(finding_info.get("uid"), "finding_info.uid", limit=96)
    title = _required_text(finding_info.get("title"), "finding_info.title", limit=300)
    status = _required_text(finding.get("status_code"), "status_code", limit=32)
    severity = _optional_text(finding.get("severity"), "severity", limit=32) or "Unknown"
    check_id = _optional_text(metadata.get("event_code"), "metadata.event_code", limit=128)

    cloud = finding.get("cloud")
    if cloud is not None and not isinstance(cloud, Mapping):
        raise ValueError("cloud must be an object when present.")
    cloud = cloud or {}
    account = cloud.get("account", {})
    if not isinstance(account, Mapping):
        raise ValueError("cloud.account must be an object when present.")
    unmapped = finding.get("unmapped", {})
    if not isinstance(unmapped, Mapping):
        raise ValueError("unmapped must be an object when present.")
    provider = _required_text(
        cloud.get("provider") or unmapped.get("provider"),
        "cloud.provider or unmapped.provider",
        limit=64,
    ).casefold()
    account_uid = _optional_text(
        account.get("uid") or unmapped.get("provider_uid"),
        "cloud.account.uid or unmapped.provider_uid",
        limit=256,
    )
    cloud_region = _optional_text(cloud.get("region"), "cloud.region", limit=128)
    domain = SecurityDomain.KUBERNETES if provider == "kubernetes" else SecurityDomain.CLOUD

    resources = finding.get("resources", [])
    if not isinstance(resources, list) or len(resources) > MAX_RESOURCES_PER_FINDING:
        raise ValueError("resources must be a list containing at most 100 entries.")
    normalized_resources: list[Mapping[str, Any]] = []
    for index, resource in enumerate(resources):
        if not isinstance(resource, Mapping):
            raise ValueError(f"resources[{index}] must be an object.")
        normalized_resources.append(resource)
    if not normalized_resources:
        normalized_resources.append({})

    evidence_id = f"prowler:ocsf:{finding_uid}"
    signals = []
    for index, resource in enumerate(normalized_resources):
        resource_uid = _optional_text(resource.get("uid"), f"resources[{index}].uid", limit=256)
        resource_name = _optional_text(resource.get("name"), f"resources[{index}].name", limit=256)
        resource_type = _optional_text(resource.get("type"), f"resources[{index}].type", limit=128)
        region = _optional_text(resource.get("region"), f"resources[{index}].region", limit=128) or cloud_region
        identity = resource_uid or resource_name or account_uid
        if not identity:
            raise ValueError("Each Prowler finding needs a resource UID/name or account UID.")
        asset_key = f"{provider}:{account_uid or 'unknown-account'}:{region or 'unknown-region'}:{identity}"
        if len(asset_key) > 512:
            raise ValueError("Normalized Prowler asset identity exceeds 512 characters.")
        signal_id = f"prowler:ocsf:{finding_uid}:{index}"
        if len(signal_id) > 128:
            raise ValueError("Normalized Prowler signal identity exceeds 128 characters.")
        attrs = (
            ("provider", provider),
            ("account_uid", account_uid),
            ("region", region),
            ("status_code", status),
            ("severity", severity),
            ("check_id", check_id),
            ("resource_uid", resource_uid),
            ("resource_name", resource_name),
            ("resource_type", resource_type),
            ("finding_uid", finding_uid),
        )
        attrs = tuple((key, value) for key, value in attrs if value)
        signals.append(DomainSignal(
            signal_id=signal_id,
            domain=domain,
            kind=SignalKind.CONFIGURATION,
            source="prowler.ocsf",
            asset_key=asset_key,
            summary=f"{status}: {title}"[:500],
            evidence_ids=(evidence_id,),
            attributes=attrs,
        ))
    return tuple(signals)


def parse_prowler_ocsf_json(
    payload: str,
    *,
    max_findings: int = MAX_FINDINGS,
) -> tuple[DomainSignal, ...]:
    """Parse a bounded Prowler OCSF Detection Finding JSON array."""
    if type(max_findings) is not int or not 1 <= max_findings <= MAX_FINDINGS:
        raise ValueError("max_findings must be an integer from 1 to 100000.")
    if not isinstance(payload, str):
        raise TypeError("Prowler report payload must be a string.")
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("Prowler report exceeds the 50 MiB import limit.")
    try:
        document = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ValueError("Prowler report is not valid JSON.") from exc
    if not isinstance(document, list):
        raise ValueError("Prowler OCSF report must be a JSON array.")
    if len(document) > max_findings:
        raise ValueError("Prowler report exceeds max_findings.")
    signals: list[DomainSignal] = []
    for index, finding in enumerate(document):
        if not isinstance(finding, Mapping):
            raise ValueError(f"Prowler finding at index {index} must be an object.")
        signals.extend(_signals_for_finding(finding))
        if len(signals) > MAX_FINDINGS:
            raise ValueError("Expanded Prowler signal batch exceeds 100000 entries.")
    return validate_domain_signal_batch(tuple(signals), max_signals=MAX_FINDINGS)
