"""kube-bench JSON report importer for Kubernetes CIS benchmark results.

Parses caller-supplied JSON exports only. It does not execute kube-bench,
connect to a Kubernetes API, or apply remediation.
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
MAX_CONTROLS = 1_000
MAX_GROUPS_PER_CONTROL = 1_000
MAX_CHECKS_PER_GROUP = 1_000
MAX_SIGNALS = 100_000
_ALLOWED_STATES = {"PASS", "FAIL", "WARN", "INFO"}


def _text(value: Any, field: str, *, limit: int, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > limit:
        qualifier = "non-empty " if required else ""
        raise ValueError(f"{field} must be a {qualifier}string up to {limit} characters.")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} must not contain control characters.")
    return value.strip()


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be an object.")
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key!r}.")
        result[key] = value
    return result


def parse_kube_bench_json(
    payload: str,
    *,
    cluster_id: str,
    max_signals: int = MAX_SIGNALS,
) -> tuple[DomainSignal, ...]:
    """Parse kube-bench's JSON Controls/Groups/Checks export."""
    cluster = _text(cluster_id, "cluster_id", limit=128)
    if type(max_signals) is not int or not 1 <= max_signals <= MAX_SIGNALS:
        raise ValueError("max_signals must be an integer from 1 to 100000.")
    if not isinstance(payload, str):
        raise TypeError("kube-bench report payload must be a string.")
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("kube-bench report exceeds the 50 MiB import limit.")
    try:
        document = json.loads(payload, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("kube-bench report must be valid JSON.") from exc
    root = _mapping(document, "kube-bench report")
    controls = root.get("Controls")
    if not isinstance(controls, list) or len(controls) > MAX_CONTROLS:
        raise ValueError("Controls must be a list of at most 1000 entries.")

    canonical_report = json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    report_digest = hashlib.sha256(canonical_report.encode("utf-8")).hexdigest()
    evidence_id = f"kube-bench-report:{report_digest}"
    signals: list[DomainSignal] = []
    seen_signal_ids: set[str] = set()

    for control_index, control_value in enumerate(controls):
        control = _mapping(control_value, f"Controls[{control_index}]")
        control_id = _text(control.get("id"), "control.id", limit=64)
        control_text = _text(control.get("text"), "control.text", limit=300)
        node_type = _text(control.get("node_type"), "control.node_type", limit=64)
        benchmark_version = _text(control.get("version"), "control.version", limit=64, required=False)
        groups = control.get("tests")
        if not isinstance(groups, list) or len(groups) > MAX_GROUPS_PER_CONTROL:
            raise ValueError(f"Control {control_id} tests must be a list of at most 1000 groups.")

        for group_index, group_value in enumerate(groups):
            group = _mapping(group_value, f"control {control_id} tests[{group_index}]")
            section = _text(group.get("section"), "group.section", limit=64)
            section_text = _text(group.get("desc"), "group.desc", limit=300)
            checks = group.get("results")
            if not isinstance(checks, list) or len(checks) > MAX_CHECKS_PER_GROUP:
                raise ValueError(f"Group {section} results must be a list of at most 1000 checks.")

            for check_index, check_value in enumerate(checks):
                check = _mapping(check_value, f"group {section} results[{check_index}]")
                check_id = _text(check.get("test_number"), "check.test_number", limit=64)
                description = _text(check.get("test_desc"), "check.test_desc", limit=400)
                status = _text(check.get("status"), "check.status", limit=16).upper()
                if status not in _ALLOWED_STATES:
                    raise ValueError(f"Unsupported kube-bench status {status!r}.")
                scored = check.get("scored", False)
                if type(scored) is not bool:
                    raise ValueError("check.scored must be a boolean.")
                actual_value = _text(check.get("actual_value"), "check.actual_value", limit=512, required=False)
                expected_result = _text(check.get("expected_result"), "check.expected_result", limit=512, required=False)
                remediation = _text(check.get("remediation"), "check.remediation", limit=512, required=False)
                reason = _text(check.get("reason"), "check.reason", limit=512, required=False)

                identity = f"{cluster}\0{node_type}\0{control_id}\0{section}\0{check_id}"
                signal_digest = hashlib.sha256(
                    f"{report_digest}\0{identity}".encode("utf-8")
                ).hexdigest()
                signal_id = f"kube-bench:{signal_digest}"
                if signal_id in seen_signal_ids:
                    raise ValueError("Duplicate kube-bench check identity.")
                seen_signal_ids.add(signal_id)
                attrs = (
                    ("cluster_id", cluster),
                    ("node_type", node_type),
                    ("control_id", control_id),
                    ("control_text", control_text),
                    ("benchmark_version", benchmark_version),
                    ("section", section),
                    ("section_text", section_text),
                    ("check_id", check_id),
                    ("status", status),
                    ("scored", str(scored).lower()),
                    ("actual_value", actual_value),
                    ("expected_result", expected_result),
                    ("remediation", remediation),
                    ("reason", reason),
                )
                signals.append(DomainSignal(
                    signal_id=signal_id,
                    domain=SecurityDomain.KUBERNETES,
                    kind=SignalKind.CONFIGURATION,
                    source="kube-bench.json",
                    asset_key=f"kubernetes:{cluster}:{node_type}",
                    summary=f"{status}: {description}"[:500],
                    evidence_ids=(evidence_id,),
                    attributes=tuple((key, value) for key, value in attrs if value),
                ))
                if len(signals) > max_signals:
                    raise ValueError("kube-bench report exceeds max_signals.")
    return validate_domain_signal_batch(tuple(signals), max_signals=max_signals)
