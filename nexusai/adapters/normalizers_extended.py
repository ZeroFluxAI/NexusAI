"""Additional bounded Phase 1 output normalizers for common scanner formats."""
from __future__ import annotations
import json
import xml.etree.ElementTree as ET
from typing import Any
from nexusai.adapters.normalizers import OutputParseError, ToolObservation, _make, _strict_json_loads, parse_jsonl

def normalize_bandit_json(content: str, *, max_bytes: int=10*1024*1024) -> tuple[ToolObservation,...]:
    doc=_json_document(content,max_bytes,"Bandit")
    if not isinstance(doc,dict) or not isinstance(doc.get("results",[]),list):
        raise OutputParseError("Bandit results must be an array.")
    out=[]
    for item in doc.get("results",[]):
        if not isinstance(item,dict): raise OutputParseError("Bandit result must be an object.")
        target=f"{item.get('filename','unknown')}:{item.get('line_number','?')}"
        out.append(_make("bandit",f"{item.get('test_id','unknown')}:{target}",
            item.get("issue_text") or item.get("test_name"),item.get("issue_text"),
            item.get("issue_severity"),item.get("issue_confidence"),target,
            item.get("more_info"),item))
    return tuple(out)

def normalize_osv_json(content: str, *, max_bytes: int=10*1024*1024) -> tuple[ToolObservation,...]:
    doc=_json_document(content,max_bytes,"OSV-Scanner")
    if not isinstance(doc,dict) or not isinstance(doc.get("results",[]),list):
        raise OutputParseError("OSV-Scanner results must be an array.")
    out=[]
    for result in doc.get("results",[]):
        if not isinstance(result,dict): continue
        source=result.get("source") if isinstance(result.get("source"),dict) else {}
        source_path=source.get("path") or "unknown"
        packages=result.get("packages") or []
        if not isinstance(packages,list): raise OutputParseError("OSV packages must be an array.")
        for package in packages:
            if not isinstance(package,dict): continue
            p=package.get("package") if isinstance(package.get("package"),dict) else {}
            name=p.get("name") or "package"; version=p.get("version") or "unknown"
            vulns=package.get("vulnerabilities") or []
            if not isinstance(vulns,list): raise OutputParseError("OSV vulnerabilities must be an array.")
            for vuln in vulns:
                if not isinstance(vuln,dict): continue
                aliases=vuln.get("aliases") or []
                out.append(_make("osv-scanner",vuln.get("id") or f"{name}:{version}",
                    f"{vuln.get('id') or 'OSV advisory'} affects {name}",
                    vuln.get("summary") or vuln.get("details") or f"Affected dependency {name}@{version}",
                    "unknown","unknown",source_path,aliases,vuln))
                if len(out)>100000: raise OutputParseError("OSV finding count exceeds the parser limit.")
    return tuple(out)

def normalize_checkov_json(content: str, *, max_bytes: int=10*1024*1024) -> tuple[ToolObservation,...]:
    doc=_json_document(content,max_bytes,"Checkov")
    documents=doc if isinstance(doc,list) else [doc]
    out=[]
    for document in documents:
        if not isinstance(document,dict): continue
        results=document.get("results") if isinstance(document.get("results"),dict) else document
        failed=results.get("failed_checks",[]) if isinstance(results,dict) else []
        if not isinstance(failed,list): raise OutputParseError("Checkov failed_checks must be an array.")
        for item in failed:
            if not isinstance(item,dict): continue
            path=item.get("file_path") or item.get("repo_file_path") or "unknown"
            lines=item.get("file_line_range")
            target=f"{path}:{lines[0]}" if isinstance(lines,list) and lines else path
            out.append(_make("checkov",item.get("check_id"),item.get("check_name"),
                item.get("guideline") or item.get("check_name"),item.get("severity"),
                "unknown",target,(),item))
            if len(out)>100000: raise OutputParseError("Checkov finding count exceeds the parser limit.")
    return tuple(out)

def normalize_grype_json(content: str, *, max_bytes: int=10*1024*1024) -> tuple[ToolObservation,...]:
    doc=_json_document(content,max_bytes,"Grype")
    if not isinstance(doc,dict) or not isinstance(doc.get("matches",[]),list):
        raise OutputParseError("Grype matches must be an array.")
    out=[]
    for item in doc.get("matches",[]):
        if not isinstance(item,dict): continue
        vuln=item.get("vulnerability") if isinstance(item.get("vulnerability"),dict) else {}
        artifact=item.get("artifact") if isinstance(item.get("artifact"),dict) else {}
        locations=artifact.get("locations") or []
        path=locations[0].get("path") if locations and isinstance(locations[0],dict) else "unknown"
        name=artifact.get("name") or "package"; version=artifact.get("version") or "unknown"
        vid=vuln.get("id") or "unknown"
        out.append(_make("grype",f"{vid}:{name}:{version}",f"{vid} affects {name}",
            vuln.get("description") or f"Affected package {name}@{version}",
            vuln.get("severity"),"unknown",path,vuln.get("urls"),item))
        if len(out)>100000: raise OutputParseError("Grype match count exceeds the parser limit.")
    return tuple(out)

def normalize_trufflehog_jsonl(content: str, *, max_bytes: int=10*1024*1024) -> tuple[ToolObservation,...]:
    out=[]
    for item in parse_jsonl(content,max_bytes=max_bytes,max_records=100000):
        metadata=item.get("SourceMetadata") if isinstance(item.get("SourceMetadata"),dict) else {}
        data=metadata.get("Data") if isinstance(metadata.get("Data"),dict) else {}
        git=data.get("Git") if isinstance(data.get("Git"),dict) else {}
        filesystem=data.get("Filesystem") if isinstance(data.get("Filesystem"),dict) else {}
        target=git.get("file") or filesystem.get("file") or item.get("SourceName") or "unknown"
        verified=item.get("Verified") is True
        detector=item.get("DetectorName") or item.get("DetectorType") or "secret"
        out.append(_make("trufflehog",item.get("SourceMetadata") or detector,
            f"Potential secret: {detector}",
            f"Secret detector match at {target}. Secret material intentionally omitted. Source tool verified flag: {verified}.",
            "high" if verified else "medium","medium" if verified else "low",target,(),item))
    return tuple(out)

def normalize_nmap_xml(content: str, *, max_bytes: int=10*1024*1024, max_ports: int=100000) -> tuple[ToolObservation,...]:
    if not isinstance(content,str): raise TypeError("content must be text.")
    encoded=content.encode("utf-8")
    if len(encoded)>max_bytes: raise OutputParseError("Nmap XML exceeds the byte limit.")
    upper=content.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise OutputParseError("DTD and entity declarations are not permitted in Nmap XML.")
    try: root=ET.fromstring(content)
    except ET.ParseError as exc: raise OutputParseError("Nmap XML is malformed.") from exc
    if root.tag!="nmaprun": raise OutputParseError("Expected an Nmap nmaprun document.")
    out=[]
    for host in root.findall("host"):
        addresses=[node.get("addr") for node in host.findall("address") if node.get("addr")]
        address=addresses[0] if addresses else "unknown"
        for port in host.findall("./ports/port"):
            state=port.find("state")
            if state is None or state.get("state")!="open": continue
            service=port.find("service")
            port_id=port.get("portid") or "?"
            proto=port.get("protocol") or "tcp"
            service_name=service.get("name") if service is not None else "unknown"
            product=service.get("product") if service is not None else None
            version=service.get("version") if service is not None else None
            details=" ".join(x for x in (product,version) if x)
            target=f"{address}:{port_id}/{proto}"
            raw={"address":address,"port":port_id,"protocol":proto,"service":service_name,"details":details}
            out.append(_make("nmap",target,f"Open service: {service_name}",details,
                "informational","unknown",target,(),raw))
            if len(out)>max_ports: raise OutputParseError("Nmap open-port count exceeds the parser limit.")
    return tuple(out)

def _json_document(content: str, max_bytes: int, tool: str) -> Any:
    if not isinstance(content,str): raise TypeError("content must be text.")
    if len(content.encode("utf-8"))>max_bytes: raise OutputParseError(f"{tool} output exceeds the byte limit.")
    try: return _strict_json_loads(content)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc: raise OutputParseError(f"{tool} output is malformed JSON.") from exc
