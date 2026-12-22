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


def test_report_includes_executive_priorities_and_non_attestation_evidence_register():
    import json

    items = normalize_nuclei_jsonl(
        '{"template-id":"critical-check","matched-at":"https://example.test",'
        '"info":{"name":"Critical issue","severity":"critical","confidence":"high"}}'
    )
    report = json.loads(render_json_report(items))

    assert report["schema_version"] == 2
    assert report["executive_summary"]["critical_and_high_count"] == 1
    assert report["executive_summary"]["review_priority"] == "urgent_human_review_required"
    assert report["priority_observations"][0]["title"] == "Critical issue"
    assert report["evidence_register"][0]["raw_digest"] == items[0].raw_digest
    assert report["assurance"]["compliance_attestation"] is False
    assert report["evidence_register"][0]["trust"] == "tool_reported"


def test_report_priority_is_stable_and_html_disclaims_compliance():
    import json

    observations = normalize_nuclei_jsonl(
        '{"template-id":"z","matched-at":"https://z.test",'
        '"info":{"name":"Low issue","severity":"low"} }\\n'
        '{"template-id":"a","matched-at":"https://a.test",'
        '"info":{"name":"High issue","severity":"high"} }'
    )
    payload = json.loads(render_json_report(observations))
    html = render_html_report(observations)

    assert payload["priority_observations"][0]["title"] == "High issue"
    assert payload["summary"]["distinct_target_count"] == 2
    assert "does not establish control effectiveness" in html
    assert "Critical/high: 1" in html
