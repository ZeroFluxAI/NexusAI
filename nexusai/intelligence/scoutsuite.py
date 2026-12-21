"""ScoutSuite report importer for exported JSON/JavaScript report files.

Only the documented assignment-plus-JSON wrapper is accepted; JavaScript is
never evaluated. The importer performs no cloud authentication or API calls.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from nexusai.intelligence.domain_signals import (
    DomainSignal,
    SecurityDomain,
    SignalKind,
    validate_domain_signal_batch,
)

MAX_REPORT_BYTES = 50 * 1024 * 1024
MAX_RULES = 10_000
MAX_ITEMS_PER_RULE = 10_000
MAX_SIGNALS = 100_000
_MAX_PROVIDER_LENGTH = 64
_MAX_ACCOUNT_LENGTH = 128
_MAX_PATH_LENGTH = 512
_ASSIGNMENT_PREFIX = re.compile(r"^\s*(?:var\s+)?scoutsuite_results\s*=\s*", re.ASCII)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key!r}.")
        result[key] = value
    return result


def _decode_report(payload: str) -> Mapping[str, Any]:
    if not isinstance(payload, str):
        raise TypeError("ScoutSuite report payload must be a string.")
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("ScoutSuite report exceeds the 50 MiB import limit.")
    text = payload.lstrip("\ufeff")
    prefix = _ASSIGNMENT_PREFIX.match(text)
    if prefix:
        text = text[prefix.end():].strip()
        if text.endswith(";"):
            text = text[:-1].rstrip()
    try:
        document = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("ScoutSuite report must contain valid JSON data.") from exc
    if not isinstance(document, Mapping):
        raise ValueError("ScoutSuite report root must be a JSON object.")
    services = document.get("services")
    if not isinstance(services, Mapping):
        raise ValueError("ScoutSuite report must contain a services object.")
    return document


def _required_text(value: Any, field: str, *, limit: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{field} must be a non-empty string up to {limit} characters.")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} must not contain control characters.")
    return value.strip()


def _optional_text(value: Any, field: str, *, limit: int) -> str:
    if value is None or value == "":
        return ""
    return _required_text(value, field, limit=limit)


def _normalize_item_path(value: Any, service: str) -> str:
    path = _required_text(value, "finding item path", limit=_MAX_PATH_LENGTH)
    parts = path.split(".")
    if len(parts) < 2 or len(parts) > 64 or parts[0] != service:
        raise ValueError("Finding item path must be a bounded path rooted at its service.")
    if any(not part or len(part) > 128 for part in parts):
        raise ValueError("Finding item path contains an empty or oversized segment.")
    return path


def parse_scoutsuite_report(
    payload: str,
    *,
    provider: str,
    max_signals: int = MAX_SIGNALS,
) -> tuple[DomainSignal, ...]:
    """Parse a ScoutSuite JSON or documented JS-assignment report export."""
    provider_name = _required_text(provider, "provider", limit=_MAX_PROVIDER_LENGTH).casefold()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", provider_name, flags=re.ASCII):
        raise ValueError("provider must contain only ASCII letters, digits, '_' or '-'.")
    if type(max_signals) is not int or not 1 <= max_signals <= MAX_SIGNALS:
        raise ValueError("max_signals must be an integer from 1 to 100000.")

    document = _decode_report(payload)
    account_id = _optional_text(document.get("account_id"), "account_id", limit=_MAX_ACCOUNT_LENGTH)
    services = document["services"]
    if len(services) > MAX_RULES:
        raise ValueError("ScoutSuite report contains too many service entries.")

    canonical_report = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    report_digest = hashlib.sha256(canonical_report.encode("utf-8")).hexdigest()
    evidence_id = f"scoutsuite-report:{report_digest}"
    domain = SecurityDomain.KUBERNETES if provider_name == "kubernetes" else SecurityDomain.CLOUD
    signals: list[DomainSignal] = []
    seen_signal_ids: set[str] = set()
    rule_count = 0

    for service_name, service_data in services.items():
        service = _required_text(service_name, "service name", limit=64)
        if service_data is None:
            # ScoutSuite can retain null entries for provider services that were unavailable.
            continue
        if not isinstance(service_data, Mapping):
            raise ValueError(f"services[{service!r}] must be an object.")
        findings = service_data.get("findings", {})
        if findings is None:
            continue
        if not isinstance(findings, Mapping):
            raise ValueError(f"services[{service!r}].findings must be an object.")
        rule_count += len(findings)
        if rule_count > MAX_RULES:
            raise ValueError("ScoutSuite report contains too many finding rules.")

        for rule_key, finding in findings.items():
            rule = _required_text(rule_key, "finding rule key", limit=128)
            if not isinstance(finding, Mapping):
                raise ValueError(f"Finding rule {rule!r} must be an object.")
            description = _required_text(finding.get("description"), f"{rule}.description", limit=400)
            level = _optional_text(finding.get("level"), f"{rule}.level", limit=32) or "unknown"
            display_path = _optional_text(finding.get("display_path"), f"{rule}.display_path", limit=512)
            display_parts = display_path.split(".") if display_path else []
            if len(display_parts) > 64 or any(not part or len(part) > 128 for part in display_parts):
                raise ValueError(f"{rule}.display_path must be a bounded dotted path.")
            items = finding.get("items", [])
            if not isinstance(items, list) or len(items) > MAX_ITEMS_PER_RULE:
                raise ValueError(f"{rule}.items must be a list of at most {MAX_ITEMS_PER_RULE} entries.")
            for item in items:
                item_path = _normalize_item_path(item, service)
                item_parts = item_path.split(".")
                if display_parts:
                    if len(display_parts) > len(item_parts) or any(
                        template_part != "id" and template_part != item_parts[index]
                        for index, template_part in enumerate(display_parts)
                    ):
                        raise ValueError(f"{rule}.display_path does not match its finding item path.")
                    resource_path = ".".join(item_parts[:len(display_parts)])
                else:
                    resource_path = item_path.rsplit(".", 1)[0]
                identity_material = f"{provider_name}\0{account_id}\0{service}\0{resource_path}"
                asset_digest = hashlib.sha256(identity_material.encode("utf-8")).hexdigest()
                asset_key = f"scoutsuite:{provider_name}:{asset_digest}"
                signal_material = f"{report_digest}\0{rule}\0{item_path}"
                signal_digest = hashlib.sha256(signal_material.encode("utf-8")).hexdigest()
                signal_id = f"scoutsuite:{signal_digest}"
                if signal_id in seen_signal_ids:
                    raise ValueError("Duplicate ScoutSuite finding item identity.")
                seen_signal_ids.add(signal_id)
                signals.append(DomainSignal(
                    signal_id=signal_id,
                    domain=domain,
                    kind=SignalKind.CONFIGURATION,
                    source=f"scoutsuite.{provider_name}",
                    asset_key=asset_key,
                    summary=f"{level}: {description}"[:500],
                    evidence_ids=(evidence_id,),
                    attributes=(
                        ("provider", provider_name),
                        ("account_id", account_id or "unknown"),
                        ("service", service),
                        ("rule_key", rule),
                        ("level", level),
                        ("resource_path", resource_path),
                        ("resource_path", resource_path),
                        ("finding_path", item_path),
                    ),
                ))
                if len(signals) > max_signals:
                    raise ValueError("ScoutSuite report exceeds max_signals.")
    return validate_domain_signal_batch(tuple(signals), max_signals=max_signals)
