import json

import pytest

from nexusai.intelligence.identity_providers import (
    parse_aws_cloudtrail_json,
    parse_entra_directory_audit_json,
    parse_entra_signin_csv,
    parse_okta_system_log_jsonl,
    parse_windows_security_event_xml,
)


def test_okta_system_log_import_minimizes_identity_pii_and_hashes_ip():
    event = {
        "uuid": "event-001",
        "eventType": "user.session.start",
        "published": "2026-12-21T12:00:00Z",
        "actor": {"id": "00u123", "displayName": "Sensitive Person", "alternateId": "person@example.org"},
        "client": {"ipAddress": "192.0.2.44"},
        "outcome": {"result": "SUCCESS"},
        "target": [],
    }
    signals = parse_okta_system_log_jsonl(json.dumps(event), pseudonymization_key=b"K" * 32)
    assert len(signals) == 1
    signal = signals[0]
    assert signal.asset_key == "okta:user:00u123"
    assert "person@example.org" not in signal.summary
    assert "Sensitive Person" not in str(signal.attributes)
    attrs = dict(signal.attributes)
    assert attrs["source_ip_hmac"] != "192.0.2.44"
    assert attrs["outcome"] == "SUCCESS"


def test_okta_import_rejects_duplicate_keys_duplicate_events_and_bad_ip():
    with pytest.raises(ValueError, match="Duplicate JSON"):
        parse_okta_system_log_jsonl('{"uuid":"a","uuid":"b"}')
    event = {
        "uuid": "event-1", "eventType": "user.session.start",
        "published": "2026-12-21T12:00:00Z", "actor": {"id": "u1"},
        "outcome": {"result": "SUCCESS"}, "target": [],
    }
    with pytest.raises(ValueError, match="Duplicate Okta event"):
        parse_okta_system_log_jsonl(json.dumps(event) + "\n" + json.dumps(event))
    event["client"] = {"ipAddress": "not-an-ip"}
    with pytest.raises(ValueError, match="IP address"):
        parse_okta_system_log_jsonl(json.dumps(event), pseudonymization_key=b"K" * 32)


def test_okta_membership_edge_requires_explicit_user_and_group_targets():
    event = {
        "uuid": "event-2", "eventType": "group.user_membership.add",
        "published": "2026-12-21T12:00:00Z", "actor": {"id": "admin-1"},
        "outcome": {"result": "SUCCESS"},
        "target": [{"type": "User", "id": "user-1"}, {"type": "Group", "id": "group-1"}],
    }
    signals = parse_okta_system_log_jsonl(json.dumps(event))
    edge = next(item for item in signals if item.kind.value == "identity_edge")
    assert edge.asset_key == "okta:user:user-1"
    assert dict(edge.attributes)["target_asset"] == "okta:group:group-1"


def test_entra_signin_csv_supports_actual_export_headers_and_redacts_pii():
    csv_payload = (
        "Date (UTC),User ID,User,Application,Application ID,IP address,Status\n"
        "2026-12-21T12:00:00Z,11111111-2222-3333-4444-555555555555,"
        "private.user@example.org,Office Portal,app-123,198.51.100.8,Success\n"
    )
    signals = parse_entra_signin_csv(csv_payload, pseudonymization_key=b"K" * 32)
    assert len(signals) == 1
    signal = signals[0]
    assert signal.asset_key.startswith("entra:user:")
    assert "private.user@example.org" not in signal.summary
    attrs = dict(signal.attributes)
    assert attrs["status"] == "Success"
    assert attrs["app_id"] == "app-123"
    assert attrs["source_ip_hmac"] != "198.51.100.8"


def test_entra_import_rejects_duplicate_headers_and_missing_timezone():
    with pytest.raises(ValueError, match="duplicate normalized"):
        parse_entra_signin_csv(
            "User ID,UserID,Date,Application,Status\n"
            "u1,u1,2026-12-21T12:00:00Z,App,Success\n"
        )
    with pytest.raises(ValueError, match="timezone"):
        parse_entra_signin_csv(
            "User ID,Date,Application,Status\n"
            "u1,2026-12-21T12:00:00,App,Success\n"
        )


def test_entra_import_is_bounded():
    with pytest.raises(ValueError, match="25 MiB"):
        parse_entra_signin_csv("x" * (25 * 1024 * 1024 + 1))



def test_entra_directory_audit_import_creates_explicit_membership_edge_without_pii():
    event = {
        "id": "audit-001",
        "activityDisplayName": "Add member to group",
        "activityDateTime": "2026-12-21T12:00:00Z",
        "result": "success",
        "initiatedBy": {
            "user": {"id": "admin-id", "userPrincipalName": "private.admin@example.org"}
        },
        "targetResources": [
            {"id": "user-id", "type": "User", "userPrincipalName": "private.user@example.org"},
            {"id": "group-id", "type": "Group", "displayName": "Privileged Group"},
        ],
    }
    signals = parse_entra_directory_audit_json(json.dumps({"value": [event]}))
    edge = next(item for item in signals if item.kind.value == "identity_edge")
    assert edge.asset_key == "entra:user:user-id"
    assert dict(edge.attributes)["target_asset"] == "entra:group:group-id"
    assert "private.user@example.org" not in str(signals)
    assert "private.admin@example.org" not in str(signals)
    assert "Privileged Group" not in str(signals)


def test_entra_directory_audit_rejects_duplicate_event_ids_and_oversized_targets():
    event = {
        "id": "audit-1", "activityDisplayName": "Update user",
        "activityDateTime": "2026-12-21T12:00:00Z", "result": "success",
        "initiatedBy": {"app": {"appId": "app-id"}}, "targetResources": [],
    }
    with pytest.raises(ValueError, match="Duplicate Entra"):
        parse_entra_directory_audit_json(json.dumps({"value": [event, event]}))
    event["targetResources"] = [{}] * 65
    with pytest.raises(ValueError, match="targetResources"):
        parse_entra_directory_audit_json(json.dumps({"value": [event]}))



def test_windows_security_xml_imports_explicit_group_membership_without_usernames():
    xml = """<Events xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <Event><System>
        <Provider Name="Microsoft-Windows-Security-Auditing" />
        <EventID>4728</EventID><EventRecordID>9001</EventRecordID>
        <TimeCreated SystemTime="2026-12-21T12:00:00.000Z" />
      </System><EventData>
        <Data Name="SubjectUserSid">S-1-5-21-1-2-3-500</Data>
        <Data Name="SubjectUserName">sensitive.admin</Data>
        <Data Name="MemberSid">S-1-5-21-1-2-3-1101</Data>
        <Data Name="MemberName">private.user</Data>
        <Data Name="TargetSid">S-1-5-21-1-2-3-2000</Data>
        <Data Name="TargetUserName">Sensitive-Group</Data>
        <Data Name="IpAddress">203.0.113.15</Data>
      </EventData></Event></Events>"""
    signals = parse_windows_security_event_xml(xml)
    edge = next(item for item in signals if item.kind.value == "identity_edge")
    assert edge.asset_key == "ad:sid:S-1-5-21-1-2-3-1101"
    attrs = dict(edge.attributes)
    assert attrs["target_asset"] == "ad:group:S-1-5-21-1-2-3-2000"
    assert attrs["relationship_action"] == "added"
    assert "private.user" not in str(signals)
    assert "sensitive.admin" not in str(signals)
    assert "Sensitive-Group" not in str(signals)
    assert "203.0.113.15" not in str(signals)


def test_windows_security_xml_rejects_entities_duplicate_records_and_bad_sids():
    with pytest.raises(ValueError, match="DTD and entity"):
        parse_windows_security_event_xml("<!DOCTYPE x [<!ENTITY y 'z'>]><Events />")
    event = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="Microsoft-Windows-Security-Auditing" />
      <EventID>4728</EventID><EventRecordID>1</EventRecordID>
      <TimeCreated SystemTime="2026-12-21T12:00:00Z" /></System>
      <EventData><Data Name="SubjectUserSid">S-1-5-21-1</Data>
      <Data Name="MemberSid">S-1-5-21-2</Data>
      <Data Name="TargetSid">S-1-5-21-3</Data></EventData></Event>"""
    with pytest.raises(ValueError, match="Duplicate Windows"):
        parse_windows_security_event_xml(f"<Events>{event}{event}</Events>")
    invalid = event.replace("S-1-5-21-2", "not-a-sid")
    with pytest.raises(ValueError, match="valid Windows SID"):
        parse_windows_security_event_xml(invalid)



def test_okta_membership_removal_is_not_emitted_as_active_relationship():
    event = {
        "uuid": "event-remove-1",
        "eventType": "group.user_membership.remove",
        "published": "2026-12-21T12:00:00Z",
        "actor": {"id": "admin-1"},
        "outcome": {"result": "SUCCESS"},
        "target": [{"type": "User", "id": "user-1"}, {"type": "Group", "id": "group-1"}],
    }
    signals = parse_okta_system_log_jsonl(json.dumps(event))
    assert len(signals) == 1
    assert signals[0].kind.value == "detection"



def test_entra_signin_csv_handles_bom_and_unknown_ip_without_raw_address():
    payload = "\ufeffDate (UTC),User ID,Application,Status,IP Address\n2026-12-21T12:00:00Z,user-1,app-1,Success,-\n"
    signals = parse_entra_signin_csv(payload)
    assert len(signals) == 1
    assert "source_ip_hmac" not in dict(signals[0].attributes)



def test_aws_cloudtrail_iam_membership_is_hashed_and_success_only():
    event = {
        "eventVersion": "1.08",
        "eventSource": "iam.amazonaws.com",
        "eventName": "AddUserToGroup",
        "awsRegion": "us-east-1",
        "eventTime": "2026-12-21T12:00:00Z",
        "eventID": "cloudtrail-event-1",
        "recipientAccountId": "123456789012",
        "sourceIPAddress": "203.0.113.77",
        "userIdentity": {
            "type": "IAMUser", "principalId": "AIDAEXAMPLE",
            "arn": "arn:aws:iam::123456789012:user/private.admin",
            "userName": "private.admin",
        },
        "requestParameters": {"groupName": "SensitiveAdmins", "userName": "private.user"},
    }
    signals = parse_aws_cloudtrail_json(json.dumps({"Records": [event]}), pseudonymization_key=b"K" * 32)
    assert len(signals) == 2
    detection = next(item for item in signals if item.kind.value == "detection")
    edge = next(item for item in signals if item.kind.value == "identity_edge")
    assert detection.asset_key.startswith("aws:principal:")
    assert edge.asset_key.startswith("aws:user:")
    attrs = dict(edge.attributes)
    assert attrs["target_asset"].startswith("aws:group:")
    assert attrs["relationship_action"] == "added"
    rendered = str(signals)
    for private in ("private.admin", "private.user", "SensitiveAdmins", "203.0.113.77"):
        assert private not in rendered


def test_aws_cloudtrail_rejects_bad_account_duplicate_event_and_failed_membership():
    event = {
        "eventSource": "iam.amazonaws.com", "eventName": "AddUserToGroup",
        "eventTime": "2026-12-21T12:00:00Z", "eventID": "ct-1",
        "recipientAccountId": "123456789012", "userIdentity": {"principalId": "p1"},
        "requestParameters": {"groupName": "g1", "userName": "u1"},
    }
    failed = dict(event, errorCode="AccessDenied")
    signals = parse_aws_cloudtrail_json(json.dumps({"Records": [failed]}), pseudonymization_key=b"K" * 32)
    assert len(signals) == 1
    assert signals[0].kind.value == "detection"
    with pytest.raises(ValueError, match="12-digit"):
        parse_aws_cloudtrail_json(json.dumps({"Records": [dict(event, recipientAccountId="1234")]}), pseudonymization_key=b"K" * 32)
    with pytest.raises(ValueError, match="Duplicate AWS"):
        parse_aws_cloudtrail_json(json.dumps({"Records": [event, event]}), pseudonymization_key=b"K" * 32)


def test_identity_membership_edges_require_successful_provider_outcomes():
    okta = {
        "uuid": "event-failed", "eventType": "group.user_membership.add",
        "published": "2026-12-21T12:00:00Z", "actor": {"id": "admin"},
        "outcome": {"result": "FAILURE"},
        "target": [{"type": "User", "id": "u1"}, {"type": "Group", "id": "g1"}],
    }
    assert len(parse_okta_system_log_jsonl(json.dumps(okta))) == 1

    entra = {
        "id": "audit-failed", "activityDisplayName": "Add member to group",
        "activityDateTime": "2026-12-21T12:00:00Z", "result": "failure",
        "initiatedBy": {"user": {"id": "admin"}},
        "targetResources": [{"id": "u1", "type": "User"}, {"id": "g1", "type": "Group"}],
    }
    assert len(parse_entra_directory_audit_json(json.dumps({"value": [entra]}))) == 1


def test_identity_ip_hmac_is_stable_across_importers_only_with_shared_key():
    key = b"Q" * 32
    okta = {
        "uuid": "cross-source-1", "eventType": "user.session.start",
        "published": "2026-12-21T12:00:00Z", "actor": {"id": "okta-user"},
        "client": {"ipAddress": "192.0.2.77"},
        "outcome": {"result": "SUCCESS"}, "target": [],
    }
    okta_signal = parse_okta_system_log_jsonl(
        json.dumps(okta), pseudonymization_key=key
    )[0]
    entra_payload = (
        "Date (UTC),User ID,Application,Status,IP Address\n"
        "2026-12-21T12:00:00Z,entra-user,Portal,Success,192.0.2.77\n"
    )
    entra_signal = parse_entra_signin_csv(
        entra_payload, pseudonymization_key=key
    )[0]
    okta_hmac = dict(okta_signal.attributes)["source_ip_hmac"]
    entra_hmac = dict(entra_signal.attributes)["source_ip_hmac"]
    assert okta_hmac == entra_hmac
    other_key_signal = parse_okta_system_log_jsonl(
        json.dumps(okta), pseudonymization_key=b"Z" * 32
    )[0]
    assert dict(other_key_signal.attributes)["source_ip_hmac"] != okta_hmac
