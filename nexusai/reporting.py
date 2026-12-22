"""Safe executive, technical and evidence-register reporting for tool observations."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Iterable

from nexusai.adapters.normalizers import ToolObservation
from nexusai.intelligence.attack_paths import AttackPathCandidate
from nexusai.intelligence.attack_path_visualization import render_attack_path_html


_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
    "unknown": 5,
}
_CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2, "unknown": 3}


def observation_dict(item: ToolObservation) -> dict[str, object]:
    return {
        "tool_id": item.tool_id,
        "source_finding_id": item.source_finding_id,
        "title": item.title,
        "description": item.description,
        "severity": item.severity.value,
        "confidence": item.confidence.value,
        "target": item.target,
        "references": list(item.references),
        "raw_digest": item.raw_digest,
        "trust": item.trust,
    }


def build_report(
    observations: Iterable[ToolObservation],
    *,
    attack_paths: Iterable[AttackPathCandidate] = (),
) -> dict[str, object]:
    """Build a reproducible report envelope without upgrading tool trust."""
    items = tuple(observations)
    paths = tuple(attack_paths)
    if len(paths) > 100:
        raise ValueError("Report attack-path candidates exceed the 100-path limit.")
    if any(not isinstance(item, AttackPathCandidate) for item in paths):
        raise TypeError("attack_paths must contain AttackPathCandidate instances.")
    counts: dict[str, int] = {}
    for item in items:
        counts[item.severity.value] = counts.get(item.severity.value, 0) + 1

    ordered = sorted(
        items,
        key=lambda item: (
            _SEVERITY_ORDER.get(item.severity.value, 99),
            _CONFIDENCE_ORDER.get(item.confidence.value, 99),
            item.tool_id.casefold(),
            item.target.casefold(),
            item.source_finding_id,
        ),
    )
    critical_high = sum(
        1 for item in items if item.severity.value in {"critical", "high"}
    )
    tools = sorted({item.tool_id for item in items}, key=str.casefold)
    targets = sorted({item.target for item in items}, key=str.casefold)
    return {
        "schema_version": 2,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "executive_summary": {
            "observation_count": len(items),
            "critical_and_high_count": critical_high,
            "tool_count": len(tools),
            "distinct_target_count": len(targets),
            "review_priority": (
                "urgent_human_review_required"
                if critical_high
                else "routine_human_review"
            ),
            "interpretation": (
                "Priority is based on tool-reported severity only. "
                "It is not an independently validated risk assessment."
            ),
        },
        "summary": {
            "observation_count": len(items),
            "severity_counts": dict(sorted(counts.items())),
            "tool_ids": tools,
            "distinct_target_count": len(targets),
        },
        "assurance": {
            "status": "evidence_register_only",
            "compliance_attestation": False,
            "note": (
                "This report organizes imported tool observations and provenance. "
                "It does not establish control effectiveness, regulatory compliance, "
                "or independent validation."
            ),
        },
        "trust_notice": (
            "All imported observations are tool_reported and are not "
            "independently validated findings."
        ),
        "priority_observations": [
            {
                "tool_id": item.tool_id,
                "source_finding_id": item.source_finding_id,
                "title": item.title,
                "severity": item.severity.value,
                "confidence": item.confidence.value,
                "target": item.target,
                "raw_digest": item.raw_digest,
            }
            for item in ordered[:20]
        ],
        "evidence_register": [
            {
                "tool_id": item.tool_id,
                "source_finding_id": item.source_finding_id,
                "target": item.target,
                "raw_digest": item.raw_digest,
                "references": list(item.references),
                "trust": item.trust,
            }
            for item in sorted(
                items,
                key=lambda item: (
                    item.tool_id.casefold(),
                    item.source_finding_id,
                    item.target.casefold(),
                ),
            )
        ],
        "observations": [observation_dict(item) for item in items],
        "attack_path_candidates": [
            {
                "path_id": path.path_id,
                "entry_asset": path.entry_asset,
                "target_asset": path.target_asset,
                "assets": list(path.assets),
                "relationship_types": list(path.relationship_types),
                "observation_ids": list(path.observation_ids),
                "evidence_ids": list(path.evidence_ids),
                "source_names": list(path.source_names),
                "independently_sourced": path.independently_sourced,
                "evidence_strength": path.evidence_strength,
                "is_exploitability_proof": False,
            }
            for path in paths
        ],
    }


def render_json_report(
    observations: Iterable[ToolObservation],
    *,
    attack_paths: Iterable[AttackPathCandidate] = (),
) -> str:
    return json.dumps(
        build_report(observations, attack_paths=attack_paths),
        indent=2, ensure_ascii=False, sort_keys=True,
    ) + "\n"


def render_html_report(
    observations: Iterable[ToolObservation],
    *,
    attack_paths: Iterable[AttackPathCandidate] = (),
) -> str:
    paths = tuple(attack_paths)
    report = build_report(observations, attack_paths=paths)
    rows = []
    for item in report["observations"]:
        rows.append(
            "<tr>" + "".join(
                f"<td>{html.escape(str(item[key]))}</td>"
                for key in ("severity", "title", "tool_id", "target", "confidence", "trust")
            ) + "</tr>"
        )
    body = "\n".join(rows) or '<tr><td colspan="6">No observations imported.</td></tr>'
    summary = report["executive_summary"]
    attack_path_section = ""
    if paths:
        path_document = html.escape(render_attack_path_html(paths), quote=True)
        attack_path_section = (
            '<section><h2>Attack-path candidates</h2>'
            '<iframe title="Evidence-backed attack-path candidates" sandbox="" '
            'loading="lazy" style="width:100%;min-height:560px;border:1px solid #334653" '
            f'srcdoc="{path_document}"></iframe></section>'
        )
    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>NexusAI Security Report</title><style>"
        ":root{color-scheme:dark}body{font:15px system-ui,sans-serif;background:#101820;"
        "color:#e8f0f5;margin:0;padding:2rem}main{max-width:1200px;margin:auto}"
        "h1{color:#55e6c1}p{color:#b7c7d2}.notice{padding:1rem;background:#1b2b36;"
        "border-left:4px solid #e8b45b}table{width:100%;border-collapse:collapse;"
        "margin-top:1.5rem}th,td{text-align:left;padding:.75rem;border-bottom:1px solid "
        "#334653;overflow-wrap:anywhere}th{color:#55e6c1}</style></head><body><main>"
        "<h1>NexusAI Security Report</h1>"
        f"<p>Generated: {html.escape(str(report['generated_at']))}</p>"
        f"<p>Observations: {summary['observation_count']} · "
        f"Critical/high: {summary['critical_and_high_count']} · "
        f"Tools: {summary['tool_count']} · Targets: {summary['distinct_target_count']}</p>"
        f"<div class=\"notice\">{html.escape(str(report['assurance']['note']))}</div>"
        "<table><thead><tr><th>Severity</th><th>Title</th><th>Tool</th><th>Target</th>"
        "<th>Confidence</th><th>Trust</th></tr></thead><tbody>"
        + body + "</tbody></table>" + attack_path_section + "</main></body></html>\n"
    )
