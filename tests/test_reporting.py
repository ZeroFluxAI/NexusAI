from nexusai.adapters.normalizers import normalize_gitleaks_json, normalize_nuclei_jsonl
from nexusai.reporting import render_html_report, render_json_report
from nexusai.intelligence.attack_paths import AttackPathCandidate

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
        '"info":{"name":"Low issue","severity":"low"} }\n'
        '{"template-id":"a","matched-at":"https://a.test",'
        '"info":{"name":"High issue","severity":"high"} }'
    )
    payload = json.loads(render_json_report(observations))
    html = render_html_report(observations)

    assert payload["priority_observations"][0]["title"] == "High issue"
    assert payload["summary"]["distinct_target_count"] == 2
    assert "does not establish control effectiveness" in html
    assert "Critical/high: 1" in html

def test_reports_include_escaped_attack_path_provenance_and_safe_visualization():
    import json

    path = AttackPathCandidate(
        path_id="nexusai-path:test",
        entry_asset="<script>alert(1)</script>",
        target_asset="db.internal",
        assets=("<script>alert(1)</script>", "db.internal"),
        relationship_types=("can_access",),
        observation_ids=("obs-1",),
        evidence_ids=("evidence-1",),
        source_names=("scanner-a", "scanner-b"),
        independently_sourced=True,
        evidence_strength="multi-source",
    )
    payload = json.loads(render_json_report((), attack_paths=(path,)))
    html = render_html_report((), attack_paths=(path,))

    assert payload["attack_path_candidates"][0]["evidence_ids"] == ["evidence-1"]
    assert payload["attack_path_candidates"][0]["is_exploitability_proof"] is False
    assert "<script>" not in html
    assert "sandbox=\"\"" in html
    assert "Evidence-backed attack-path candidates" in html


def test_report_rejects_untyped_attack_path_candidates():
    import pytest

    with pytest.raises(TypeError, match="AttackPathCandidate"):
        render_json_report((), attack_paths=("untrusted",))

