"""Safe JSON and standalone HTML rendering for normalized tool observations."""
from __future__ import annotations
import html
import json
from datetime import datetime, timezone
from typing import Iterable
from nexusai.adapters.normalizers import ToolObservation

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

def build_report(observations: Iterable[ToolObservation]) -> dict[str, object]:
    items=tuple(observations)
    counts={}
    for item in items:
        counts[item.severity.value]=counts.get(item.severity.value,0)+1
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {"observation_count":len(items),"severity_counts":dict(sorted(counts.items()))},
        "trust_notice":"All imported observations are tool_reported and are not independently validated findings.",
        "observations":[observation_dict(item) for item in items],
    }

def render_json_report(observations: Iterable[ToolObservation]) -> str:
    return json.dumps(build_report(observations),indent=2,ensure_ascii=False,sort_keys=True)+"\n"

def render_html_report(observations: Iterable[ToolObservation]) -> str:
    report=build_report(observations)
    rows=[]
    for item in report["observations"]:
        rows.append("<tr>"+"".join(
            f"<td>{html.escape(str(item[key]))}</td>"
            for key in ("severity","title","tool_id","target","confidence","trust")
        )+"</tr>")
    body="\n".join(rows) or '<tr><td colspan="6">No observations imported.</td></tr>'
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NexusAI Security Report</title><style>
:root{color-scheme:dark}body{font:15px system-ui,sans-serif;background:#101820;color:#e8f0f5;margin:0;padding:2rem}
main{max-width:1200px;margin:auto}h1{color:#55e6c1}p{color:#b7c7d2}.notice{padding:1rem;background:#1b2b36;border-left:4px solid #e8b45b}
table{width:100%;border-collapse:collapse;margin-top:1.5rem}th,td{text-align:left;padding:.75rem;border-bottom:1px solid #334653;overflow-wrap:anywhere}
th{color:#55e6c1}code{color:#9bdcff}
</style></head><body><main>
<h1>NexusAI Security Observations</h1>
<p>Generated: """+html.escape(str(report["generated_at"]))+"""</p>
<p>Observations: """+str(report["summary"]["observation_count"])+"""</p>
<div class="notice">"""+html.escape(str(report["trust_notice"]))+"""</div>
<table><thead><tr><th>Severity</th><th>Title</th><th>Tool</th><th>Target</th><th>Confidence</th><th>Trust</th></tr></thead>
<tbody>"""+body+"""</tbody></table></main></body></html>
"""
