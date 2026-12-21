import json
import pytest
from nexusai.adapters.normalizers import OutputParseError
from nexusai.adapters.normalizers_extended import (
    normalize_bandit_json, normalize_checkov_json, normalize_grype_json,
    normalize_nmap_xml, normalize_osv_json, normalize_trufflehog_jsonl,
)
from nexusai.core.findings import Severity

def test_bandit_json_maps_code_location():
    doc={"results":[{"test_id":"B602","test_name":"subprocess_popen_with_shell_equals_true","issue_text":"Possible shell injection","issue_severity":"HIGH","issue_confidence":"MEDIUM","filename":"app.py","line_number":17}]}
    result=normalize_bandit_json(json.dumps(doc))
    assert result[0].severity==Severity.HIGH and result[0].target=="app.py:17"

def test_osv_json_maps_dependency_advisory():
    doc={"results":[{"source":{"path":"package-lock.json"},"packages":[{"package":{"name":"demo","version":"1.0"},"vulnerabilities":[{"id":"GHSA-test","summary":"Affected dependency","aliases":["CVE-2099-0001"]}]}]}]}
    result=normalize_osv_json(json.dumps(doc))
    assert result[0].tool_id=="osv-scanner" and result[0].target=="package-lock.json"
    assert "CVE-2099-0001" in result[0].references

def test_checkov_json_maps_failed_check():
    doc={"results":{"failed_checks":[{"check_id":"CKV_AWS_1","check_name":"Example policy","file_path":"main.tf","file_line_range":[12,14],"guideline":"Use secure configuration"}]}}
    result=normalize_checkov_json(json.dumps(doc))
    assert result[0].target=="main.tf:12" and result[0].source_finding_id=="CKV_AWS_1"

def test_grype_json_maps_vulnerability_and_package():
    doc={"matches":[{"vulnerability":{"id":"CVE-2099-1111","severity":"Critical","description":"Affected package","urls":["https://example.test"]},"artifact":{"name":"libdemo","version":"1.2","locations":[{"path":"image:demo"}]}}]}
    result=normalize_grype_json(json.dumps(doc))
    assert result[0].severity==Severity.CRITICAL and result[0].target=="image:demo"

def test_trufflehog_never_exports_raw_secret():
    record={"DetectorName":"ExampleKey","Verified":True,"Raw":"DO_NOT_LEAK_THIS","SourceMetadata":{"Data":{"Git":{"file":"config.env"}}}}
    result=normalize_trufflehog_jsonl(json.dumps(record))
    assert result[0].target=="config.env" and "DO_NOT_LEAK_THIS" not in result[0].description

def test_nmap_xml_reports_open_services_only():
    xml='<nmaprun><host><address addr="203.0.113.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="server" version="1"/></port><port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>'
    result=normalize_nmap_xml(xml)
    assert len(result)==1 and result[0].target=="203.0.113.10:443/tcp"
    with pytest.raises(OutputParseError):
        normalize_nmap_xml('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><nmaprun/>')
