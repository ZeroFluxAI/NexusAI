"""Strict bounded parsers for selected untrusted Phase 1 scanner outputs."""
from __future__ import annotations
import json
from dataclasses import dataclass
from typing import Any
from nexusai.core.digests import sha256_digest
from nexusai.core.findings import Confidence, Severity

class OutputParseError(ValueError):
    """Malformed or oversized scanner output."""

def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key.")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("Non-standard JSON constant.")


def _strict_json_loads(content: str):
    return json.loads(
        content, object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_constant,
    )

@dataclass(frozen=True, slots=True)
class ToolObservation:
    tool_id: str
    source_finding_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    target: str
    references: tuple[str, ...]
    raw_digest: str
    trust: str = "tool_reported"

    def __post_init__(self) -> None:
        for field in ("tool_id","source_finding_id","title","target","raw_digest"):
            if not isinstance(getattr(self, field), str) or not getattr(self, field).strip():
                raise ValueError(f"{field} is required.")
        if self.trust != "tool_reported":
            raise ValueError("Imported scanner observations must remain tool_reported.")
        if len(self.title)>500 or len(self.description)>20000 or len(self.target)>4096:
            raise ValueError("Observation text exceeds the supported bound.")
        if len(self.references)>100 or any(not isinstance(x,str) or len(x)>2048 for x in self.references):
            raise ValueError("Observation references are invalid or excessive.")

def _severity(value: Any) -> Severity:
    v=str(value or "").strip().lower()
    if v in {"critical","blocker"}: return Severity.CRITICAL
    if v in {"high","error"}: return Severity.HIGH
    if v in {"medium","moderate","warning"}: return Severity.MEDIUM
    if v=="low": return Severity.LOW
    if v in {"info","note","informational","informative"}: return Severity.INFORMATIONAL
    return Severity.UNKNOWN

def _confidence(value: Any) -> Confidence:
    v=str(value or "").strip().lower()
    if v in {"high","certain","confirmed"}: return Confidence.HIGH
    if v in {"medium","moderate"}: return Confidence.MEDIUM
    if v in {"low","tentative"}: return Confidence.LOW
    return Confidence.UNKNOWN

def _text(value: Any, limit: int=20000) -> str:
    return (value if isinstance(value,str) else str(value))[:limit] if value is not None else ""

def _refs(value: Any) -> tuple[str,...]:
    values=[value] if isinstance(value,str) else value if isinstance(value,list) else []
    result=[]
    for item in values:
        candidate=item if isinstance(item,str) else item.get("url") if isinstance(item,dict) else None
        if isinstance(candidate,str) and candidate.strip() and len(candidate)<=2048:
            result.append(candidate.strip())
        if len(result)>=100: break
    return tuple(dict.fromkeys(result))

def _make(tool: str, source_id: Any, title: Any, description: Any, severity: Any, confidence: Any, target: Any, references: Any, raw: Any) -> ToolObservation:
    return ToolObservation(tool, _text(source_id,512).strip() or sha256_digest(raw),
        _text(title,500).strip() or "Untitled tool observation", _text(description),
        _severity(severity), _confidence(confidence), _text(target,4096) or "unknown",
        _refs(references), sha256_digest(raw))

def parse_jsonl(content: str, *, max_bytes: int=10*1024*1024, max_records: int=10000) -> tuple[dict[str,Any],...]:
    if not isinstance(content,str): raise TypeError("content must be text.")
    if type(max_bytes) is not int or max_bytes<=0 or type(max_records) is not int or max_records<=0:
        raise ValueError("Parser limits must be positive integers.")
    if len(content.encode("utf-8"))>max_bytes: raise OutputParseError("JSONL output exceeds the byte limit.")
    records=[]
    for line_no,line in enumerate(content.splitlines(),1):
        if not line.strip(): continue
        if len(records)>=max_records: raise OutputParseError("JSONL output exceeds the record limit.")
        try: value=_strict_json_loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc: raise OutputParseError(f"Malformed JSONL record at line {line_no}.") from exc
        if not isinstance(value,dict): raise OutputParseError(f"JSONL record at line {line_no} must be an object.")
        records.append(value)
    return tuple(records)

def normalize_nuclei_jsonl(content: str, *, max_bytes: int=10*1024*1024) -> tuple[ToolObservation,...]:
    out=[]
    for item in parse_jsonl(content,max_bytes=max_bytes):
        info=item.get("info") if isinstance(item.get("info"),dict) else {}
        out.append(_make("nuclei",item.get("template-id"),info.get("name"),info.get("description"),
            info.get("severity"),info.get("confidence"),item.get("matched-at") or item.get("host"),
            info.get("reference"),item))
    return tuple(out)

def normalize_httpx_jsonl(content: str, *, max_bytes: int=10*1024*1024) -> tuple[ToolObservation,...]:
    out=[]
    for item in parse_jsonl(content,max_bytes=max_bytes):
        url=item.get("url") or item.get("input")
        out.append(_make("httpx",url,f"HTTP service discovered: {item.get('title') or url or 'endpoint'}",
            "Service discovery metadata; this is not a vulnerability finding.","informational","unknown",
            url or item.get("host"),(),item))
    return tuple(out)

def normalize_sarif(content: str, *, tool_id: str, max_bytes: int=10*1024*1024) -> tuple[ToolObservation,...]:
    if not isinstance(content,str): raise TypeError("content must be text.")
    if len(content.encode("utf-8"))>max_bytes: raise OutputParseError("SARIF output exceeds the byte limit.")
    try: doc=_strict_json_loads(content)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc: raise OutputParseError("SARIF document is malformed JSON.") from exc
    if not isinstance(doc,dict) or doc.get("version")!="2.1.0": raise OutputParseError("Only SARIF 2.1.0 is supported.")
    runs=doc.get("runs")
    if not isinstance(runs,list) or len(runs)>100: raise OutputParseError("SARIF runs must be a bounded array.")
    out=[]
    for run in runs:
        if not isinstance(run,dict) or not isinstance(run.get("results",[]),list): raise OutputParseError("Invalid SARIF run/results.")
        for item in run.get("results",[]):
            if not isinstance(item,dict): raise OutputParseError("SARIF result must be an object.")
            msg=item.get("message") if isinstance(item.get("message"),dict) else {}
            locs=item.get("locations") if isinstance(item.get("locations"),list) else []
            physical=locs[0].get("physicalLocation",{}) if locs and isinstance(locs[0],dict) else {}
            artifact=physical.get("artifactLocation",{}) if isinstance(physical,dict) else {}
            target=artifact.get("uri") if isinstance(artifact,dict) else None
            region=physical.get("region",{}) if isinstance(physical,dict) else {}
            if isinstance(region,dict) and region.get("startLine"): target=f"{target or 'unknown'}:{region['startLine']}"
            rule=item.get("ruleId") or "sarif-rule"
            out.append(_make(tool_id,rule,rule,msg.get("text"),item.get("level"),"unknown",target,(),item))
            if len(out)>100000: raise OutputParseError("SARIF result count exceeds the parser limit.")
    return tuple(out)

def normalize_gitleaks_json(content: str, *, max_bytes: int=10*1024*1024) -> tuple[ToolObservation,...]:
    if not isinstance(content,str): raise TypeError("content must be text.")
    if len(content.encode("utf-8"))>max_bytes: raise OutputParseError("Gitleaks output exceeds the byte limit.")
    try: records=_strict_json_loads(content)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc: raise OutputParseError("Gitleaks output is malformed JSON.") from exc
    if not isinstance(records,list) or len(records)>100000: raise OutputParseError("Gitleaks output must be a bounded array.")
    out=[]
    for item in records:
        if not isinstance(item,dict): raise OutputParseError("Gitleaks record must be an object.")
        desc=item.get("Description") or item.get("RuleID")
        out.append(_make("gitleaks",item.get("Fingerprint") or item.get("RuleID"),
            f"Potential secret: {_text(desc,300)}",
            f"Potential secret detected in {_text(item.get('File'),2048)} at line {_text(item.get('StartLine'),32)}. Secret value intentionally omitted.",
            "high","medium",item.get("File"),(),item))
    return tuple(out)

def normalize_trivy_json(content: str, *, max_bytes: int=10*1024*1024) -> tuple[ToolObservation,...]:
    if not isinstance(content,str): raise TypeError("content must be text.")
    if len(content.encode("utf-8"))>max_bytes: raise OutputParseError("Trivy output exceeds the byte limit.")
    try: doc=json.loads(content)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc: raise OutputParseError("Trivy output is malformed JSON.") from exc
    if not isinstance(doc,dict) or not isinstance(doc.get("Results",[]),list): raise OutputParseError("Trivy Results must be an array.")
    out=[]
    for result in doc.get("Results",[]):
        if not isinstance(result,dict): continue
        target=result.get("Target") or "unknown"
        vulns=result.get("Vulnerabilities") or []
        if not isinstance(vulns,list): raise OutputParseError("Trivy Vulnerabilities must be an array.")
        for vuln in vulns:
            if not isinstance(vuln,dict): continue
            vid=vuln.get("VulnerabilityID") or "unknown"; pkg=vuln.get("PkgName") or "package"
            desc=vuln.get("Description") or ""
            if vuln.get("FixedVersion"): desc=f"{desc}\nFixed version: {vuln['FixedVersion']}".strip()
            out.append(_make("trivy",f"{vid}:{pkg}:{target}",vuln.get("Title") or f"{vid} in {pkg}",
                desc,vuln.get("Severity"),"unknown",target,vuln.get("PrimaryURL") or vuln.get("References"),vuln))
            if len(out)>100000: raise OutputParseError("Trivy finding count exceeds the parser limit.")
    return tuple(out)
