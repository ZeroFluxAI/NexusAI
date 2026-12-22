"""Bounded best-effort importers for additional Phase 1 tool outputs.

These parsers preserve observations as tool_reported. They do not validate
security findings or execute any external program.
"""
from __future__ import annotations

import json
from typing import Any

from nexusai.adapters.normalizers import (
    OutputParseError,
    ToolObservation,
    _make,
    _strict_json_loads,
    parse_jsonl,
)


_DISCOVERY_TOOLS = {
    "amass", "subfinder", "naabu", "dnsx", "katana", "tlsx",
    "gau", "whatweb", "ffuf", "feroxbuster", "wafw00f", "syft",
}
_ALERT_TOOLS = {"owasp-zap", "nikto", "testssl", "schemathesis"}


def _bounded_json(content: str, *, max_bytes: int, tool_id: str) -> Any:
    if not isinstance(content, str):
        raise TypeError("content must be text.")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer.")
    if len(content.encode("utf-8")) > max_bytes:
        raise OutputParseError(f"{tool_id} output exceeds the byte limit.")
    try:
        return _strict_json_loads(content)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise OutputParseError(f"{tool_id} output is malformed JSON.") from exc


def _pick(item: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = item.get(key)
        if value is not None and value != "":
            return value
    return None


def normalize_projectdiscovery_jsonl(
    tool_id: str, content: str, *, max_bytes: int = 10 * 1024 * 1024
) -> tuple[ToolObservation, ...]:
    """Normalize one JSON object per line without treating discovery as a vuln."""
    if tool_id not in {"subfinder", "httpx", "naabu", "dnsx", "katana", "tlsx"}:
        raise ValueError("Unsupported ProjectDiscovery JSONL tool.")
    out = []
    for item in parse_jsonl(content, max_bytes=max_bytes, max_records=100_000):
        target = _pick(item, "url", "input", "host", "hostname", "ip", "address", "matched-at")
        if tool_id == "naabu" and item.get("port") is not None:
            target = f"{target or 'unknown'}:{item['port']}"
        title = {
            "subfinder": "Subdomain discovered",
            "httpx": "HTTP service discovered",
            "naabu": "Open port observed",
            "dnsx": "DNS record observed",
            "katana": "Web endpoint discovered",
            "tlsx": "TLS endpoint observed",
        }[tool_id]
        out.append(_make(
            tool_id,
            _pick(item, "template-id", "id", "url", "host", "hostname") or item,
            f"{title}: {target or 'unknown'}",
            "Imported discovery metadata; this is not a vulnerability validation.",
            "informational", "unknown", target or "unknown", (), item,
        ))
        if len(out) > 100_000:
            raise OutputParseError("JSONL observation count exceeds the parser limit.")
    return tuple(out)


def normalize_text_lines(
    tool_id: str, content: str, *, max_bytes: int = 10 * 1024 * 1024,
    max_records: int = 100_000,
) -> tuple[ToolObservation, ...]:
    """Import line-oriented output as informational observations only."""
    if tool_id not in _DISCOVERY_TOOLS | _ALERT_TOOLS:
        raise ValueError("Unsupported line-oriented tool.")
    if not isinstance(content, str):
        raise TypeError("content must be text.")
    if len(content.encode("utf-8")) > max_bytes:
        raise OutputParseError(f"{tool_id} output exceeds the byte limit.")
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    if len(lines) > max_records:
        raise OutputParseError("Text observation count exceeds the parser limit.")
    return tuple(
        _make(
            tool_id, f"line:{index}", f"{tool_id} output record",
            line[:20_000], "informational", "unknown", "unknown", (), line,
        )
        for index, line in enumerate(lines, 1)
    )


def normalize_generic_json(
    tool_id: str, content: str, *, max_bytes: int = 10 * 1024 * 1024,
    max_records: int = 100_000,
) -> tuple[ToolObservation, ...]:
    """Import known JSON-shaped outputs with conservative, non-inferential mapping."""
    if tool_id not in _DISCOVERY_TOOLS | _ALERT_TOOLS:
        raise ValueError("Unsupported JSON tool.")
    doc = _bounded_json(content, max_bytes=max_bytes, tool_id=tool_id)
    if isinstance(doc, list):
        records = doc
    elif isinstance(doc, dict):
        # Prefer common result collections; otherwise retain the root as one record.
        records = None
        for key in ("results", "alerts", "findings", "matches", "hosts", "sites", "scanResult"):
            value = doc.get(key)
            if isinstance(value, list):
                records = value
                break
            if isinstance(value, dict):
                records = [value]
                break
        if records is None:
            records = [doc]
        if tool_id == "owasp-zap" and len(records) == 1 and records[0] is doc:
            nested = []
            def collect_alerts(value: Any) -> None:
                if isinstance(value, dict):
                    if ("pluginid" in value or "alertRef" in value) and ("alert" in value or "riskcode" in value):
                        nested.append(value)
                        return
                    for child in value.values():
                        collect_alerts(child)
                elif isinstance(value, list):
                    for child in value:
                        collect_alerts(child)
            collect_alerts(doc)
            if nested:
                records = nested
    else:
        raise OutputParseError(f"{tool_id} JSON root must be an object or array.")
    if len(records) > max_records:
        raise OutputParseError("JSON observation count exceeds the parser limit.")
    out = []
    for index, item in enumerate(records, 1):
        if not isinstance(item, dict):
            # Keep scalar records as opaque informational data, never as findings.
            out.append(_make(tool_id, f"record:{index}", f"{tool_id} record",
                             str(item)[:20_000], "informational", "unknown",
                             "unknown", (), item))
            continue
        title = _pick(item, "name", "title", "alert", "check_name", "rule", "id", "templateID")
        description = _pick(item, "description", "message", "summary", "detail", "evidence", "output")
        target = _pick(item, "url", "uri", "host", "hostname", "target", "file", "path", "location")
        severity = _pick(item, "severity", "risk", "riskdesc", "level")
        # Discovery/SBOM outputs never become vulnerability claims by parser guess.
        if tool_id in _DISCOVERY_TOOLS:
            severity = "informational"
        out.append(_make(
            tool_id, _pick(item, "id", "alertRef", "pluginid", "rule_id") or f"record:{index}",
            title or f"{tool_id} observation", description or "Imported tool output.",
            severity, "unknown", target or "unknown",
            _pick(item, "reference", "references", "url") or (), item,
        ))
    return tuple(out)


def normalize_sbom_json(
    tool_id: str, content: str, *, max_bytes: int = 10 * 1024 * 1024,
    max_records: int = 100_000,
) -> tuple[ToolObservation, ...]:
    """Import Syft CycloneDX/SPDX package inventory as informational records."""
    if tool_id != "syft":
        raise ValueError("SBOM JSON importer supports Syft only.")
    doc = _bounded_json(content, max_bytes=max_bytes, tool_id=tool_id)
    if not isinstance(doc, dict):
        raise OutputParseError("SBOM JSON root must be an object.")
    if isinstance(doc.get("components"), list):
        packages = doc["components"]  # CycloneDX
    elif isinstance(doc.get("packages"), list):
        packages = doc["packages"]  # SPDX JSON
    else:
        raise OutputParseError("Unsupported SBOM document: components/packages array missing.")
    if len(packages) > max_records:
        raise OutputParseError("SBOM package count exceeds the parser limit.")
    out = []
    for index, package in enumerate(packages, 1):
        if not isinstance(package, dict):
            raise OutputParseError("SBOM package entries must be objects.")
        name = _pick(package, "name", "SPDXID") or "unknown package"
        version = _pick(package, "version", "versionInfo") or "unknown"
        purl = _pick(package, "purl", "externalRefs")
        out.append(_make(
            "syft", _pick(package, "bom-ref", "SPDXID") or f"package:{index}",
            f"SBOM component: {name}@{version}",
            "Software inventory component; package presence alone is not a vulnerability.",
            "informational", "unknown", f"{name}@{version}", purl or (), package,
        ))
    return tuple(out)


def normalize_generic_jsonl(
    tool_id: str, content: str, *, max_bytes: int = 10 * 1024 * 1024,
    max_records: int = 100_000,
) -> tuple[ToolObservation, ...]:
    """Normalize bounded JSONL using the conservative generic JSON mapper."""
    records = parse_jsonl(content, max_bytes=max_bytes, max_records=max_records)
    if not records:
        return ()
    return normalize_generic_json(
        tool_id, json.dumps(records, ensure_ascii=False), max_bytes=max_bytes,
        max_records=max_records,
    )


def normalize_generic_xml(
    tool_id: str, content: str, *, max_bytes: int = 10 * 1024 * 1024,
    max_records: int = 100_000,
) -> tuple[ToolObservation, ...]:
    """Import XML records without resolving entities or asserting validation."""
    import xml.etree.ElementTree as ET

    if tool_id not in {"owasp-zap", "schemathesis", "nikto"}:
        raise ValueError("Unsupported XML tool.")
    if not isinstance(content, str):
        raise TypeError("content must be text.")
    if len(content.encode("utf-8")) > max_bytes:
        raise OutputParseError(f"{tool_id} XML exceeds the byte limit.")
    upper = content.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise OutputParseError("DTD and entity declarations are not permitted.")
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise OutputParseError(f"{tool_id} XML is malformed.") from exc

    records = []
    if tool_id == "owasp-zap":
        records = root.findall(".//alertitem") or root.findall(".//alert")
    elif tool_id == "schemathesis":
        records = [
            case for case in root.findall(".//testcase")
            if case.find("failure") is not None or case.find("error") is not None
        ]
    elif tool_id == "nikto":
        records = root.findall(".//item") or root.findall(".//vulnerability")
    if len(records) > max_records:
        raise OutputParseError("XML observation count exceeds the parser limit.")

    out = []
    for index, node in enumerate(records, 1):
        attrs = dict(node.attrib)
        children = {}
        for child in list(node):
            name = child.tag.rsplit("}", 1)[-1]
            if child.text and child.text.strip():
                children[name] = child.text.strip()
            for key, value in child.attrib.items():
                children[f"{name}_{key}"] = value
                if key in {"message", "name", "value"}:
                    children.setdefault(key, value)
        data = {**attrs, **children}
        title = _pick(data, "alert", "name", "testcase", "testName", "id", "title")
        description = _pick(data, "desc", "description", "message", "failure", "error")
        target = _pick(data, "uri", "url", "file", "classname", "name")
        severity = _pick(data, "riskdesc", "severity", "risk")
        if tool_id == "schemathesis":
            severity = "unknown"
        out.append(_make(
            tool_id, _pick(data, "pluginid", "id", "name") or f"xml-record:{index}",
            title or f"{tool_id} XML observation",
            description or "Imported XML tool output.", severity, "unknown",
            target or "unknown", (), data,
        ))
    return tuple(out)
