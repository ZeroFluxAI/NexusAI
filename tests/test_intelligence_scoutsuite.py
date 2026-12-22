import json

import pytest

from nexusai.intelligence.domain_signals import SecurityDomain, SignalKind
from nexusai.intelligence.scoutsuite import parse_scoutsuite_report


def scout_report():
    return {
        "account_id": "123456789012",
        "services": {
            "ec2": {
                "regions": {
                    "us-east-1": {
                        "vpcs": {
                            "vpc-123": {
                                "security_groups": {
                                    "sg-456": {"id": "sg-456", "name": "public-web"}
                                }
                            }
                        }
                    }
                },
                "findings": {
                    "ec2-security-group-opens-all-ports-to-all": {
                        "description": "Security Group Opens All Ports to All",
                        "path": "ec2.regions.id.vpcs.id.security_groups.id.rules.id.protocols.id.ports.id.cidrs.id.CIDR",
                        "level": "danger",
                        "display_path": "ec2.regions.id.vpcs.id.security_groups.id",
                        "items": [
                            "ec2.regions.us-east-1.vpcs.vpc-123.security_groups.sg-456.rules.ingress.protocols.ALL.ports.N/A.cidrs.0.CIDR"
                        ],
                    }
                },
            }
        },
    }


def test_imports_scoutsuite_json_and_preserves_rule_resource_evidence():
    signal = parse_scoutsuite_report(json.dumps(scout_report()), provider="aws")[0]
    assert signal.domain is SecurityDomain.CLOUD
    assert signal.kind is SignalKind.CONFIGURATION
    assert signal.source == "scoutsuite.aws"
    assert signal.summary == "danger: Security Group Opens All Ports to All"
    attrs = dict(signal.attributes)
    assert attrs["account_id"] == "123456789012"
    assert attrs["service"] == "ec2"
    assert attrs["rule_key"] == "ec2-security-group-opens-all-ports-to-all"
    assert attrs["finding_path"].endswith("cidrs.0.CIDR")
    assert attrs["resource_path"] == "ec2.regions.us-east-1.vpcs.vpc-123.security_groups.sg-456"
    assert signal.evidence_ids[0].startswith("scoutsuite-report:")


def test_imports_documented_scoutsuite_assignment_without_evaluating_code():
    wrapped = "scoutsuite_results =\n" + json.dumps(scout_report()) + ";"
    assert len(parse_scoutsuite_report(wrapped, provider="aws")) == 1


def test_provider_is_explicit_and_kubernetes_domain_is_not_guessed():
    signal = parse_scoutsuite_report(json.dumps(scout_report()), provider="kubernetes")[0]
    assert signal.domain is SecurityDomain.KUBERNETES
    with pytest.raises(TypeError, match="provider"):
        parse_scoutsuite_report(json.dumps(scout_report()))


@pytest.mark.parametrize("payload", [
    "scoutsuite_results = process.exit(1)",
    "scoutsuite_results = {not json}",
    json.dumps([]),
    json.dumps({"services": []}),
])
def test_rejects_executable_or_malformed_report_wrappers(payload):
    with pytest.raises(ValueError):
        parse_scoutsuite_report(payload, provider="aws")


def test_rejects_duplicate_json_keys():
    payload = '{"account_id":"1","account_id":"2","services":{}}'
    with pytest.raises(ValueError, match="Duplicate JSON object key"):
        parse_scoutsuite_report(payload, provider="aws")


def test_rejects_malformed_finding_and_path():
    report = scout_report()
    report["services"]["ec2"]["findings"]["bad"] = {"description": "bad", "items": ["iam.users.user-1"]}
    with pytest.raises(ValueError, match="service"):
        parse_scoutsuite_report(json.dumps(report), provider="aws")
    report = scout_report()
    report["services"]["ec2"]["findings"]["bad"] = {"description": "bad", "items": [None]}
    with pytest.raises(ValueError, match="finding item path"):
        parse_scoutsuite_report(json.dumps(report), provider="aws")


def test_enforces_report_and_signal_limits():
    report = scout_report()
    report["services"]["ec2"]["findings"]["second"] = {
        "description": "Second finding",
        "items": [
            "ec2.regions.us-east-1.vpcs.vpc-123.security_groups.sg-456.name",
            "ec2.regions.us-east-1.vpcs.vpc-123.security_groups.sg-789.name",
        ],
    }
    with pytest.raises(ValueError, match="max_signals"):
        parse_scoutsuite_report(json.dumps(report), provider="aws", max_signals=1)


def test_signal_identity_is_stable_for_same_report_and_distinct_per_finding():
    report = scout_report()
    first = parse_scoutsuite_report(json.dumps(report), provider="aws")
    second = parse_scoutsuite_report(json.dumps(report), provider="aws")
    assert first[0].signal_id == second[0].signal_id
    report["services"]["ec2"]["findings"]["second"] = {
        "description": "Another issue",
        "items": ["ec2.regions.us-east-1.vpcs.vpc-123.security_groups.sg-456.name"],
    }
    expanded = parse_scoutsuite_report(json.dumps(report), provider="aws")
    assert len({item.signal_id for item in expanded}) == 2


def test_empty_findings_report_returns_empty_immutable_batch():
    payload = json.dumps({"account_id": "1", "services": {"ec2": {"findings": {}}}})
    assert parse_scoutsuite_report(payload, provider="aws") == ()



def test_display_path_produces_stable_asset_key_across_rules_on_same_resource():
    report = scout_report()
    report["services"]["ec2"]["findings"]["another-rule"] = {
        "description": "A second rule on the same security group",
        "display_path": "ec2.regions.id.vpcs.id.security_groups.id",
        "items": [
            "ec2.regions.us-east-1.vpcs.vpc-123.security_groups.sg-456.name"
        ],
    }
    signals = parse_scoutsuite_report(json.dumps(report), provider="aws")
    assert len(signals) == 2
    assert signals[0].asset_key == signals[1].asset_key


def test_skips_null_service_entries_retained_by_scoutsuite():
    report = scout_report()
    report["services"]["unsupported-service"] = None
    assert len(parse_scoutsuite_report(json.dumps(report), provider="aws")) == 1


def test_report_hash_and_signal_identity_ignore_json_whitespace():
    report = scout_report()
    compact = json.dumps(report, separators=(",", ":"))
    pretty = json.dumps(report, indent=2)
    compact_signal = parse_scoutsuite_report(compact, provider="aws")[0]
    pretty_signal = parse_scoutsuite_report(pretty, provider="aws")[0]
    assert compact_signal.signal_id == pretty_signal.signal_id
    assert compact_signal.evidence_ids == pretty_signal.evidence_ids
