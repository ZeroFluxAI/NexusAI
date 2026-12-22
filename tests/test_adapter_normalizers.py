import json
import pytest
from nexusai.adapters.normalizers import OutputParseError, normalize_gitleaks_json, normalize_httpx_jsonl, normalize_nuclei_jsonl, normalize_sarif, normalize_trivy_json, parse_jsonl
from nexusai.core.findings import Severity

def test_jsonl_parser_is_strict_and_bounded():
    assert parse_jsonl('{"a":1}\n\n{"b":2}') == ({"a":1},{"b":2})
    with pytest.raises(OutputParseError): parse_jsonl('{"a":1}\nnot-json')
    with pytest.raises(OutputParseError): parse_jsonl('{"a":1}',max_bytes=2)
    with pytest.raises(OutputParseError): parse_jsonl('{"a":1}\n{"b":2}',max_records=1)

def test_nuclei_normalization_is_tool_reported():
    item={"template-id":"test-id","matched-at":"https://example.test/","info":{"name":"Example issue","severity":"critical","description":"Summary","reference":["https://advisory.test/"]}}
    result=normalize_nuclei_jsonl(json.dumps(item))
    assert result[0].severity==Severity.CRITICAL and result[0].trust=="tool_reported"
    assert result[0].target=="https://example.test/"

def test_httpx_is_discovery_not_vulnerability():
    result=normalize_httpx_jsonl('{"url":"https://example.test","status-code":200}')
    assert result[0].severity==Severity.INFORMATIONAL
    assert "not a vulnerability" in result[0].description

def test_sarif_location_and_severity():
    doc={"version":"2.1.0","runs":[{"results":[{"ruleId":"rule-x","level":"error","message":{"text":"Issue"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.py"},"region":{"startLine":42}}}]}]}]}
    result=normalize_sarif(json.dumps(doc),tool_id="semgrep")
    assert result[0].severity==Severity.HIGH and result[0].target=="app.py:42"

def test_gitleaks_does_not_expose_secret_match():
    item={"RuleID":"key","Description":"API key","File":"config.py","StartLine":9,"Match":"SUPER_SECRET","Fingerprint":"fingerprint"}
    result=normalize_gitleaks_json(json.dumps([item]))
    assert "SUPER_SECRET" not in result[0].description and "SUPER_SECRET" not in result[0].title

def test_trivy_finding_and_fix_version():
    doc={"Results":[{"Target":"requirements.txt","Vulnerabilities":[{"VulnerabilityID":"CVE-2099-1234","PkgName":"sample","Severity":"HIGH","FixedVersion":"2.0"}]}]}
    result=normalize_trivy_json(json.dumps(doc))
    assert result[0].severity==Severity.HIGH and "Fixed version: 2.0" in result[0].description

def test_sarif_rejects_other_versions():
    with pytest.raises(OutputParseError): normalize_sarif('{"version":"1.0","runs":[]}',tool_id="semgrep")


def test_all_normalizer_families_reject_duplicate_json_keys_and_nan():
    from nexusai.adapters.normalizers_additional import normalize_generic_json
    from nexusai.adapters.normalizers_extended import normalize_bandit_json

    with pytest.raises(OutputParseError):
        parse_jsonl('{"finding":1,"finding":2}')
    with pytest.raises(OutputParseError):
        normalize_gitleaks_json('[{"RuleID":"a","RuleID":"b"}]')
    with pytest.raises(OutputParseError):
        normalize_sarif('{"version":"2.1.0","version":"1.0","runs":[]}', tool_id="semgrep")
    with pytest.raises(OutputParseError):
        normalize_generic_json("whatweb", '{"results":[],"results":[{}]}')
    with pytest.raises(OutputParseError):
        normalize_bandit_json('{"results":[{"issue_confidence":NaN}]}')
