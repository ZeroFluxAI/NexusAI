"""NexusAI metadata and offline report-import CLI; it never launches scanners."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from nexusai.adapters.catalog import get_tool, list_tools
from nexusai.adapters.normalizers import (
    normalize_gitleaks_json, normalize_httpx_jsonl, normalize_nuclei_jsonl,
    normalize_sarif, normalize_trivy_json,
)
from nexusai.adapters.normalizers_extended import (
    normalize_bandit_json, normalize_checkov_json, normalize_grype_json,
    normalize_nmap_xml, normalize_osv_json, normalize_trufflehog_jsonl,
)
from nexusai.adapters.normalizers_additional import (
    normalize_generic_json, normalize_generic_jsonl, normalize_projectdiscovery_jsonl,
    normalize_sbom_json, normalize_text_lines, normalize_generic_xml,
)
from nexusai.reporting import render_html_report, render_json_report

MAX_INPUT_BYTES=10*1024*1024
PARSERS={
    "nuclei-jsonl": normalize_nuclei_jsonl,
    "httpx-jsonl": normalize_httpx_jsonl,
    "sarif": normalize_sarif,
    "gitleaks-json": normalize_gitleaks_json,
    "trivy-json": normalize_trivy_json,
    "bandit-json": normalize_bandit_json,
    "osv-json": normalize_osv_json,
    "checkov-json": normalize_checkov_json,
    "grype-json": normalize_grype_json,
    "trufflehog-jsonl": normalize_trufflehog_jsonl,
    "nmap-xml": normalize_nmap_xml,
    "generic-json": normalize_generic_json,
    "generic-jsonl": normalize_generic_jsonl,
    "projectdiscovery-jsonl": normalize_projectdiscovery_jsonl,
    "text-lines": normalize_text_lines,
    "sbom-json": normalize_sbom_json,
    "generic-xml": normalize_generic_xml,
}

def _parser() -> argparse.ArgumentParser:
    parser=argparse.ArgumentParser(prog="nexusai",description="Policy-governed security assessment platform")
    sub=parser.add_subparsers(dest="command",required=True)
    tools=sub.add_parser("tools",help="Inspect the metadata-only integration catalog")
    tool_sub=tools.add_subparsers(dest="tools_action",required=True)
    listing=tool_sub.add_parser("list")
    listing.add_argument("--category")
    listing.add_argument("--mode",choices=("passive","active","local","hybrid"))
    detail=tool_sub.add_parser("show")
    detail.add_argument("tool_id")
    imported=sub.add_parser("import-output",help="Normalize an existing scanner report; does not run a scanner")
    imported.add_argument("--tool",required=True)
    imported.add_argument("--format",required=True,choices=tuple(PARSERS))
    imported.add_argument("--input",required=True,type=Path)
    imported.add_argument("--output",default="-")
    imported.add_argument("--report-format",choices=("json","html"),default="json")
    return parser

def main(argv: list[str] | None=None) -> int:
    args=_parser().parse_args(argv)
    try:
        if args.command=="tools":
            if args.tools_action=="list":
                rows=[{"tool_id":x.tool_id,"name":x.name,"category":x.category,
                       "repository":x.repository,"execution_mode":x.execution_mode,
                       "risk_level":x.risk_level.value,"status":x.status}
                      for x in list_tools(category=args.category,execution_mode=args.mode)]
                print(json.dumps(rows,indent=2))
                return 0
            item=get_tool(args.tool_id)
            print(json.dumps({"tool_id":item.tool_id,"name":item.name,"category":item.category,
                "repository":item.repository,"execution_mode":item.execution_mode,
                "risk_level":item.risk_level.value,"output_formats":item.output_formats,
                "status":item.status},indent=2))
            return 0
        if args.command=="import-output":
            definition=get_tool(args.tool)
            if args.format=="nuclei-jsonl" and definition.tool_id!="nuclei":
                raise ValueError("nuclei-jsonl format requires --tool nuclei.")
            if args.format=="httpx-jsonl" and definition.tool_id!="httpx":
                raise ValueError("httpx-jsonl format requires --tool httpx.")
            if args.format=="gitleaks-json" and definition.tool_id!="gitleaks":
                raise ValueError("gitleaks-json format requires --tool gitleaks.")
            expected_tool = {
                "trivy-json": "trivy", "bandit-json": "bandit",
                "osv-json": "osv-scanner", "checkov-json": "checkov",
                "grype-json": "grype", "trufflehog-jsonl": "trufflehog",
                "nmap-xml": "nmap",
            }.get(args.format)
            if expected_tool is not None and definition.tool_id != expected_tool:
                raise ValueError(f"{args.format} format requires --tool {expected_tool}.")
            raw=args.input.read_bytes()
            if len(raw)>MAX_INPUT_BYTES:
                raise ValueError("Input report exceeds the 10 MiB CLI limit.")
            content=raw.decode("utf-8")
            if args.format == "sarif":
                observations = normalize_sarif(content, tool_id=definition.tool_id)
            elif args.format in {"generic-json", "generic-jsonl", "text-lines", "sbom-json", "generic-xml"}:
                observations = PARSERS[args.format](definition.tool_id, content)
            elif args.format == "projectdiscovery-jsonl":
                observations = normalize_projectdiscovery_jsonl(definition.tool_id, content)
            else:
                observations = PARSERS[args.format](content)
            output=render_html_report(observations) if args.report_format=="html" else render_json_report(observations)
            if args.output=="-":
                sys.stdout.write(output)
            else:
                destination=Path(args.output)
                destination.write_text(output,encoding="utf-8")
            return 0
    except (OSError, UnicodeError, ValueError, KeyError) as exc:
        print(f"nexusai: {exc}",file=sys.stderr)
        return 2
    return 2
