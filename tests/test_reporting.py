from nexusai.adapters.normalizers import normalize_gitleaks_json, normalize_nuclei_jsonl
from nexusai.reporting import render_html_report, render_json_report

def test_html_report_escapes_untrusted_output():
    item='{"template-id":"x","matched-at":"<script>alert(1)</script>","info":{"name":"<img src=x onerror=alert(1)>","severity":"high"}}'
    report=render_html_report(normalize_nuclei_jsonl(item))
    assert "<script>" not in report and "<img" not in report
    assert "&lt;script&gt;" in report

def test_json_report_keeps_tool_reported_trust_and_summary():
    result=normalize_gitleaks_json('[{"RuleID":"secret","Description":"token","File":"app.py","Match":"SENSITIVE"}]')
    report=render_json_report(result)
    assert '"trust": "tool_reported"' in report
    assert "SENSITIVE" not in report
    assert '"observation_count": 1' in report
