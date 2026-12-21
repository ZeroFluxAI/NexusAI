"""Offline OWASP Threat Dragon v1/v2 threat-model importer.

The importer reads exported JSON only. It does not connect to Threat Dragon or
interpret a modelled threat as a verified vulnerability.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

MAX_REPORT_BYTES = 20 * 1024 * 1024
MAX_DIAGRAMS = 500
MAX_CELLS_PER_DIAGRAM = 20_000
MAX_THREATS = 100_000
_SEVERITIES = {"critical", "high", "medium", "low", "tbd", "tba", "info"}
_STATUSES = {"open", "mitigated", "accepted", "transferred", "avoided", "eliminated", "na", "n/a"}


@dataclass(frozen=True, slots=True)
class ThreatDragonThreat:
    threat_id: str
    model_title: str
    diagram_title: str
    diagram_type: str
    element_id: str
    element_name: str
    element_type: str
    title: str
    threat_type: str
    severity: str
    status: str
    description: str
    mitigation: str
    evidence_id: str

    @property
    def active(self) -> bool:
        """Mitigated model threats remain represented but are inactive."""
        return self.status.casefold() == "open"


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key!r}.")
        result[key] = value
    return result


def _text(value: Any, field: str, limit: int, *, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError(f"{field} must be a string up to {limit} characters.")
    if required and not value.strip():
        raise ValueError(f"{field} must not be empty.")
    if any(ord(char) < 32 and char not in "\n\r\t" for char in value):
        raise ValueError(f"{field} contains control characters.")
    return value.strip()


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be an object.")
    return value


def _element_name(cell: Mapping[str, Any]) -> str:
    direct = cell.get("name")
    if isinstance(direct, str) and direct.strip():
        return _text(direct, "cell.name", 256)
    attrs = cell.get("attrs", {})
    if isinstance(attrs, Mapping):
        text_attr = attrs.get("text", {})
        if isinstance(text_attr, Mapping):
            return _text(text_attr.get("text"), "cell.attrs.text.text", 256)
    return ""


def parse_threat_dragon_json(payload: str) -> tuple[ThreatDragonThreat, ...]:
    """Parse exported Threat Dragon models with v1/v2 common threat fields."""
    if not isinstance(payload, str):
        raise TypeError("Threat Dragon payload must be a string.")
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("Threat Dragon report exceeds the 20 MiB import limit.")
    try:
        root = json.loads(payload, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Threat Dragon report must be valid JSON.") from exc
    root = _mapping(root, "Threat Dragon report")
    summary = _mapping(root.get("summary"), "summary")
    detail = _mapping(root.get("detail"), "detail")
    model_title = _text(summary.get("title"), "summary.title", 256, required=True)
    diagrams = detail.get("diagrams")
    if not isinstance(diagrams, list) or len(diagrams) > MAX_DIAGRAMS:
        raise ValueError("detail.diagrams must be a list of at most 500 diagrams.")
    digest = hashlib.sha256(
        json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    evidence_id = f"threat-dragon:{digest}"
    results: list[ThreatDragonThreat] = []

    for diagram_index, diagram_value in enumerate(diagrams):
        diagram = _mapping(diagram_value, f"diagrams[{diagram_index}]")
        diagram_title = _text(diagram.get("title"), "diagram.title", 256)
        diagram_type = _text(diagram.get("diagramType"), "diagram.diagramType", 64)
        diagram_json = diagram.get("diagramJson")
        if diagram_json is None:
            diagram_json = diagram
        diagram_json = _mapping(diagram_json, "diagramJson")
        cells = diagram_json.get("cells", [])
        if not isinstance(cells, list) or len(cells) > MAX_CELLS_PER_DIAGRAM:
            raise ValueError("diagram cells must be a list of at most 20000 entries.")
        for cell_index, cell_value in enumerate(cells):
            cell = _mapping(cell_value, f"cells[{cell_index}]")
            threats = cell.get("threats", [])
            if not isinstance(threats, list):
                raise ValueError("cell.threats must be a list.")
            element_id = _text(cell.get("id"), "cell.id", 128)
            element_type = _text(cell.get("type"), "cell.type", 128)
            element_name = _element_name(cell)
            for threat_index, threat_value in enumerate(threats):
                if len(results) >= MAX_THREATS:
                    raise ValueError("Threat Dragon report exceeds 100000 threats.")
                threat = _mapping(threat_value, f"threats[{threat_index}]")
                title = _text(threat.get("title"), "threat.title", 300, required=True)
                threat_type = _text(threat.get("type"), "threat.type", 128, required=True)
                severity = _text(threat.get("severity"), "threat.severity", 32, required=True)
                status = _text(threat.get("status", "Open"), "threat.status", 32, required=True)
                if severity.casefold() not in _SEVERITIES:
                    raise ValueError(f"Unsupported Threat Dragon severity {severity!r}.")
                if status.casefold() not in _STATUSES:
                    raise ValueError(f"Unsupported Threat Dragon status {status!r}.")
                supplied_id = _text(threat.get("threatId") or threat.get("id"), "threat.id", 128)
                stable_id = supplied_id or hashlib.sha256(
                    f"{digest}:{diagram_index}:{cell_index}:{threat_index}".encode()
                ).hexdigest()
                results.append(ThreatDragonThreat(
                    threat_id=stable_id,
                    model_title=model_title,
                    diagram_title=diagram_title,
                    diagram_type=diagram_type,
                    element_id=element_id,
                    element_name=element_name,
                    element_type=element_type,
                    title=title,
                    threat_type=threat_type,
                    severity="info" if severity.casefold() in {"tbd", "tba"} else severity.casefold(),
                    status=status.casefold(),
                    description=_text(threat.get("description"), "threat.description", 4000),
                    mitigation=_text(threat.get("mitigation"), "threat.mitigation", 4000),
                    evidence_id=evidence_id,
                ))
    return tuple(results)
