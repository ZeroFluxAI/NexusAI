import json

import pytest

from nexusai.intelligence.domain_signals import SignalKind, relationship_from_signal
from nexusai.intelligence.sharphound import parse_sharphound_json


def file(data_type, data, version=6):
    return json.dumps({
        "data": data,
        "meta": {"count": len(data), "dataType": data_type, "version": version,
                 "collectorVersion": "2.0.0"},
    })


def test_imports_sharphound_nodes_group_membership_and_acl_edges():
    users = file("users", [{
        "ObjectIdentifier": "S-1-5-21-1-1001",
        "Properties": {"name": "alice@example.test", "domain": "example.test"},
        "Aces": [],
    }])
    groups = file("groups", [{
        "ObjectIdentifier": "S-1-5-21-1-2001",
        "Properties": {"name": "Domain Admins"},
        "Members": [{
            "ObjectIdentifier": "S-1-5-21-1-1001", "ObjectType": "User"
        }],
        "Aces": [{
            "PrincipalSID": "S-1-5-21-1-1001", "PrincipalType": "User",
            "RightName": "GenericAll", "IsInherited": False,
        }],
    }])
    signals = parse_sharphound_json((users, groups))
    assert len(signals) == 4
    assert sum(x.kind is SignalKind.ASSET for x in signals) == 2
    edges = [x for x in signals if x.kind is SignalKind.IDENTITY_EDGE]
    assert len(edges) == 2
    membership = next(x for x in edges if dict(x.attributes)["relationship_type"] == "MemberOf")
    ace = next(x for x in edges if dict(x.attributes)["relationship_type"] == "GenericAll")
    assert relationship_from_signal(membership).source_asset == "bloodhound:User:S-1-5-21-1-1001"
    assert relationship_from_signal(membership).target_asset == "bloodhound:Group:S-1-5-21-1-2001"
    assert relationship_from_signal(ace).source_asset == "bloodhound:User:S-1-5-21-1-1001"
    assert dict(ace.attributes)["is_inherited"] == "false"
    assert all(x.evidence_ids[0].startswith("sharphound:") for x in signals)


def test_imports_primary_group_and_explicit_containment_relationships():
    user = file("users", [{
        "ObjectIdentifier": "S-1-5-21-1-1001",
        "Properties": {"name": "alice"},
        "PrimaryGroupSID": "S-1-5-21-1-2001",
        "ContainedBy": {"ObjectIdentifier": "OU=Staff", "ObjectType": "OU"},
    }])
    group = file("groups", [{
        "ObjectIdentifier": "S-1-5-21-1-2001", "Properties": {"name": "Domain Users"},
    }])
    ou = file("ous", [{
        "ObjectIdentifier": "OU=Staff", "Properties": {"name": "Staff"},
        "ChildObjects": [{"ObjectIdentifier": "S-1-5-21-1-1001", "ObjectType": "User"}],
    }])
    signals = parse_sharphound_json((user, group, ou))
    edges = [x for x in signals if x.kind is SignalKind.IDENTITY_EDGE]
    assert len(edges) == 3
    relationships = [relationship_from_signal(x) for x in edges]
    assert any(x.relationship_type == "MemberOf" and x.target_asset == "bloodhound:Group:S-1-5-21-1-2001" for x in relationships)
    assert any(x.relationship_type == "ContainedBy" and x.target_asset == "bloodhound:OU:OU=Staff" for x in relationships)
    assert any(x.relationship_type == "Contains" and x.source_asset == "bloodhound:OU:OU=Staff" for x in relationships)


def test_imports_computer_sessions_and_local_administrator_membership():
    users = file("users", [{
        "ObjectIdentifier": "S-1-5-21-1-1001", "Properties": {"name": "alice"},
    }])
    computers = file("computers", [{
        "ObjectIdentifier": "S-1-5-21-1-3001", "Properties": {"name": "server01"},
        "Sessions": {"Results": [{
            "UserSID": "S-1-5-21-1-1001", "ComputerSID": "S-1-5-21-1-3001"
        }]},
        "LocalGroups": [{
            "Name": "Administrators", "ObjectIdentifier": "S-1-5-32-544",
            "Results": [{
                "ObjectIdentifier": "S-1-5-21-1-1001", "ObjectType": "User"
            }],
        }],
    }])
    signals = parse_sharphound_json((users, computers))
    edges = [x for x in signals if x.kind is SignalKind.IDENTITY_EDGE]
    assert len(edges) == 2
    relations = [relationship_from_signal(x) for x in edges]
    assert any(x.relationship_type == "HasSession" and
               x.source_asset == "bloodhound:Computer:S-1-5-21-1-3001" and
               x.target_asset == "bloodhound:User:S-1-5-21-1-1001" for x in relations)
    assert any(x.relationship_type == "AdminTo" and
               x.source_asset == "bloodhound:User:S-1-5-21-1-1001" and
               x.target_asset == "bloodhound:Computer:S-1-5-21-1-3001" for x in relations)


def test_rejects_session_with_mismatched_computer_identity():
    computers = file("computers", [{
        "ObjectIdentifier": "computer-1", "Properties": {"name": "server"},
        "Sessions": {"Results": [{
            "UserSID": "user-1", "ComputerSID": "different-computer"
        }]},
    }])
    with pytest.raises(ValueError, match="does not match its owning computer"):
        parse_sharphound_json((computers,))


def test_imports_domain_trusts_with_correct_explicit_direction():
    domain_a = file("domains", [{
        "ObjectIdentifier": "S-1-5-21-A", "Properties": {"name": "a.test"},
        "Trusts": [{
            "TargetDomainSid": "S-1-5-21-B", "TargetDomainName": "b.test",
            "TrustDirection": "Outbound", "TrustType": "External",
            "IsTransitive": False, "SidFilteringEnabled": True,
            "TGTDelegationEnabled": False,
        }],
    }])
    domain_b = file("domains", [{
        "ObjectIdentifier": "S-1-5-21-B", "Properties": {"name": "b.test"},
        "Trusts": [{
            "TargetDomainSid": "S-1-5-21-A", "TargetDomainName": "a.test",
            "TrustDirection": "Inbound", "TrustType": "External",
            "IsTransitive": False, "SidFilteringEnabled": True,
            "TGTDelegationEnabled": False,
        }],
    }])
    signals = parse_sharphound_json((domain_a, domain_b))
    trusts = [x for x in signals if x.kind is SignalKind.IDENTITY_EDGE]
    assert len(trusts) == 2
    relations = [relationship_from_signal(x) for x in trusts]
    assert all(x.relationship_type == "Trusts" for x in relations)
    assert {
        (x.source_asset, x.target_asset) for x in relations
    } == {
        ("bloodhound:Domain:S-1-5-21-A", "bloodhound:Domain:S-1-5-21-B"),
        ("bloodhound:Domain:S-1-5-21-B", "bloodhound:Domain:S-1-5-21-A"),
    }
    assert all(dict(signal.attributes)["sid_filtering_enabled"] == "true" for signal in trusts)


def test_ignores_disabled_or_unresolved_domain_trusts():
    domains = file("domains", [{
        "ObjectIdentifier": "domain-a", "Properties": {"name": "a.test"},
        "Trusts": [
            {"TargetDomainSid": "domain-b", "TrustDirection": "Disabled"},
            {"TargetDomainSid": "missing", "TrustDirection": "Outbound"},
        ],
    }])
    signals = parse_sharphound_json((domains,))
    assert len(signals) == 1
    assert signals[0].kind is SignalKind.ASSET


def test_supports_legacy_v3_meta_and_memberid_fields():
    users = file("users", [{
        "ObjectIdentifier": "S-1-5-21-1-1001",
        "Properties": {"name": "alice"},
    }], version=3)
    groups = file("groups", [{
        "ObjectIdentifier": "S-1-5-21-1-2001",
        "Properties": {"name": "operators"},
        "Members": [{"MemberId": "S-1-5-21-1-1001", "MemberType": "User"}],
    }], version=3)
    assert len(parse_sharphound_json((users, groups))) == 3


def test_ignores_unresolved_external_principals_without_inventing_assets():
    groups = file("groups", [{
        "ObjectIdentifier": "S-1-5-21-1-2001",
        "Properties": {"name": "admins"},
        "Members": [{"ObjectIdentifier": "S-1-5-21-1-9999", "ObjectType": "User"}],
        "Aces": [{"PrincipalSID": "S-1-5-21-1-8888", "RightName": "GenericAll"}],
    }])
    signals = parse_sharphound_json((groups,))
    assert len(signals) == 1
    assert signals[0].kind is SignalKind.ASSET


def test_rejects_duplicate_identifiers_bad_meta_count_and_unknown_type():
    duplicate = file("users", [
        {"ObjectIdentifier": "same", "Properties": {}},
        {"ObjectIdentifier": "same", "Properties": {}},
    ])
    with pytest.raises(ValueError, match="Duplicate SharpHound"):
        parse_sharphound_json((duplicate,))
    mismatch = json.dumps({"data": [], "meta": {"count": 1, "dataType": "users", "version": 6}})
    with pytest.raises(ValueError, match="meta.count"):
        parse_sharphound_json((mismatch,))
    unknown = file("not-a-type", [])
    with pytest.raises(ValueError, match="Unsupported SharpHound"):
        parse_sharphound_json((unknown,))


def test_rejects_duplicate_json_keys_invalid_versions_and_payload_types():
    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_sharphound_json(('{"data":[],"data":[],"meta":{}}',))
    with pytest.raises(ValueError, match="version"):
        parse_sharphound_json((file("users", [], version=99),))
    with pytest.raises(TypeError):
        parse_sharphound_json((b"{}",))
    with pytest.raises(ValueError, match="1 to 100"):
        parse_sharphound_json(())
