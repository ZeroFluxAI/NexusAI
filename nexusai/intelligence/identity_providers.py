"""Privacy-minimizing native identity-provider export importers.

Supported offline formats:
- Okta System Log JSON Lines export.
- Microsoft Entra ID sign-in CSV and directory-audit JSON exports.
- Windows Security-Auditing event XML (SID-only group membership events).
- AWS CloudTrail IAM/STS identity-event JSON exports.

Raw user principal names and raw source IP addresses are never copied into
normalized attributes. Stable provider object IDs remain for identity linking;
source IPs are omitted by default. A caller-supplied 32-byte pseudonymization key enables HMAC-SHA256 pseudonyms for cross-record correlation; AWS identity names are also HMAC-pseudonymized.
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from nexusai.intelligence.domain_signals import DomainSignal, SecurityDomain, SignalKind, validate_domain_signal_batch

MAX_EXPORT_BYTES = 25 * 1024 * 1024
MAX_EVENTS = 50_000
MAX_LINE_BYTES = 256 * 1024
MAX_FIELD_LENGTH = 2048


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key!r}.")
        result[key] = value
    return result


def _text(value: object, field: str, *, required: bool = True, limit: int = MAX_FIELD_LENGTH) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or len(value) > limit or (required and not value.strip()):
        raise ValueError(f"{field} must be a {'non-empty ' if required else ''}string up to {limit} characters.")
    if any(ord(char) < 32 and char not in "\t" for char in value):
        raise ValueError(f"{field} contains control characters.")
    return value.strip()


def _timestamp(value: str, field: str) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include a timezone.")
    return parsed.astimezone(UTC).isoformat()


def _privacy_key(value: bytes | None, *, required: bool = False) -> bytes | None:
    if value is None and not required:
        return None
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError("pseudonymization_key must contain exactly 32 random bytes.")
    return value


def _ip_digest(value: str, key: bytes | None) -> str:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("source IP address must be a bounded string.")
    if not value or value.strip().casefold() in {"-", "unknown", "n/a", "none"}:
        return ""
    import ipaddress
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("source IP address is invalid.") from exc
    if key is None:
        return ""
    return hmac.new(key, parsed.compressed.encode("ascii"), hashlib.sha256).hexdigest()


def parse_okta_system_log_jsonl(payload: str, *, pseudonymization_key: bytes | None = None) -> tuple[DomainSignal, ...]:
    """Parse Okta System Log JSONL into user-scoped detections and explicit edges."""
    if not isinstance(payload, str):
        raise TypeError("Okta export must be text.")
    pseudonymization_key = _privacy_key(pseudonymization_key)
    raw = payload.encode("utf-8")
    if len(raw) > MAX_EXPORT_BYTES:
        raise ValueError("Okta export exceeds the 25 MiB limit.")
    digest = hashlib.sha256(raw).hexdigest()
    evidence_id = f"okta-system-log:{digest}"
    signals: list[DomainSignal] = []
    seen: set[str] = set()
    lines = payload.splitlines()
    if len(lines) > MAX_EVENTS:
        raise ValueError("Okta export exceeds the 50000 event limit.")
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            raise ValueError(f"Okta event line {line_number} exceeds the 256 KiB limit.")
        try:
            event = json.loads(line, object_pairs_hook=_pairs)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"Okta event line {line_number} is invalid JSON.") from exc
        if not isinstance(event, Mapping):
            raise ValueError(f"Okta event line {line_number} must be a JSON object.")
        event_id = _text(event.get("uuid"), "Okta uuid", limit=128)
        if event_id in seen:
            raise ValueError("Duplicate Okta event UUID.")
        seen.add(event_id)
        event_type = _text(event.get("eventType"), "Okta eventType", limit=256)
        published = _timestamp(_text(event.get("published"), "Okta published", limit=64), "published")
        actor = event.get("actor")
        if not isinstance(actor, Mapping):
            raise ValueError("Okta actor must be an object.")
        actor_id = _text(actor.get("id"), "Okta actor.id", limit=256)
        outcome = event.get("outcome", {})
        if not isinstance(outcome, Mapping):
            raise ValueError("Okta outcome must be an object.")
        outcome_result = _text(outcome.get("result", "UNKNOWN"), "Okta outcome.result", limit=64)
        source_ip = ""
        client = event.get("client")
        if client is not None:
            if not isinstance(client, Mapping):
                raise ValueError("Okta client must be an object.")
            source_ip = _ip_digest(_text(client.get("ipAddress", ""), "Okta client.ipAddress", required=False, limit=64), pseudonymization_key)
        actor_asset = f"okta:user:{actor_id}"
        signal_id = "okta-event:" + hashlib.sha256(f"{event_id}:{digest}".encode()).hexdigest()
        attrs = [("event_type", event_type), ("outcome", outcome_result), ("published", published)]
        if source_ip:
            attrs.append(("source_ip_hmac", source_ip))
        signals.append(DomainSignal(
            signal_id=signal_id, domain=SecurityDomain.IDENTITY, kind=SignalKind.DETECTION,
            source="okta_system_log", asset_key=actor_asset,
            summary=f"Okta identity event: {event_type}"[:500],
            evidence_ids=(evidence_id,), attributes=tuple(attrs),
        ))
        targets = event.get("target", [])
        if not isinstance(targets, list) or len(targets) > 64:
            raise ValueError("Okta target must be a list of at most 64 entries.")
        if event_type.endswith(".add") and outcome_result.casefold() in {"success", "succeeded"}:
            users = [x for x in targets if isinstance(x, Mapping) and x.get("type") == "User"]
            groups = [x for x in targets if isinstance(x, Mapping) and x.get("type") in {"Group", "AppGroup"}]
            for user in users:
                for group in groups:
                    user_id = _text(user.get("id"), "Okta target user id", limit=256)
                    group_id = _text(group.get("id"), "Okta target group id", limit=256)
                    edge_id = hashlib.sha256(f"{event_id}:membership:{user_id}:{group_id}".encode()).hexdigest()
                    signals.append(DomainSignal(
                        signal_id=f"okta-edge:{edge_id}", domain=SecurityDomain.IDENTITY,
                        kind=SignalKind.IDENTITY_EDGE, source="okta_system_log",
                        asset_key=f"okta:user:{user_id}",
                        summary="Explicit Okta group membership event",
                        evidence_ids=(evidence_id,),
                        attributes=(("target_asset", f"okta:group:{group_id}"),
                                    ("relationship_type", event_type)),
                    ))
    return validate_domain_signal_batch(tuple(signals), max_signals=MAX_EVENTS * 2)


def parse_entra_signin_csv(payload: str, *, pseudonymization_key: bytes | None = None) -> tuple[DomainSignal, ...]:
    """Parse Microsoft Entra sign-in CSV without retaining UPNs or raw IPs."""
    if not isinstance(payload, str):
        raise TypeError("Entra sign-in export must be text.")
    pseudonymization_key = _privacy_key(pseudonymization_key)
    raw = payload.encode("utf-8-sig")
    if len(raw) > MAX_EXPORT_BYTES:
        raise ValueError("Entra sign-in export exceeds the 25 MiB limit.")
    evidence_id = f"entra-signins:{hashlib.sha256(raw).hexdigest()}"
    reader = csv.DictReader(io.StringIO(payload.lstrip("\ufeff"), newline=""))
    if reader.fieldnames is None or len(reader.fieldnames) > 128:
        raise ValueError("Entra CSV must contain a bounded header.")
    import re
    headers = list(reader.fieldnames)
    if any(not isinstance(name, str) or not name.strip() for name in headers):
        raise ValueError("Entra CSV contains an empty column name.")
    normalized = [re.sub(r"[^a-z0-9]", "", name.lower()) for name in headers]
    if len(normalized) != len(set(normalized)):
        raise ValueError("Entra CSV contains duplicate normalized column names.")
    names = dict(zip(normalized, headers))
    aliases = {
        "userid": ("userid",),
        "createddatetime": ("createddatetime", "dateutc", "date"),
        "appdisplayname": ("appdisplayname", "application"),
        "status": ("status",),
        "appid": ("appid", "applicationid"),
        "ipaddress": ("ipaddress",),
    }
    def column(name: str) -> str | None:
        return next((names[key] for key in aliases[name] if key in names), None)
    if any(column(key) is None for key in ("userid", "createddatetime", "appdisplayname", "status")):
        raise ValueError("Entra CSV is missing required sign-in columns.")
    signals: list[DomainSignal] = []
    seen: set[str] = set()
    for index, row in enumerate(reader, 1):
        if index > MAX_EVENTS:
            raise ValueError("Entra sign-in export exceeds the 50000 row limit.")
        if None in row or any(value is not None and len(value) > MAX_FIELD_LENGTH for value in row.values()):
            raise ValueError(f"Entra CSV row {index} has excess columns or an oversized field.")
        def field(name: str, *, required_value: bool = True) -> str:
            header = column(name)
            raw_value = row.get(header, "") if header else ""
            return _text(raw_value or "", f"Entra {name}", required=required_value, limit=MAX_FIELD_LENGTH)
        user_id = field("userid")
        created = _timestamp(field("createddatetime"), "createdDateTime")
        app = field("appdisplayname", required_value=False)
        status = field("status")
        app_id = field("appid", required_value=False)
        ip_value = field("ipaddress", required_value=False)
        ip_hash = _ip_digest(ip_value, pseudonymization_key)
        event_key = hashlib.sha256(f"{user_id}:{created}:{app_id}:{status}:{index}".encode()).hexdigest()
        if event_key in seen:
            raise ValueError("Duplicate Entra sign-in event identity.")
        seen.add(event_key)
        attrs = [("created_datetime", created), ("status", status)]
        if app_id:
            attrs.append(("app_id", app_id))
        if app:
            attrs.append(("app_display_name", app[:256]))
        if ip_hash:
            attrs.append(("source_ip_hmac", ip_hash))
        signals.append(DomainSignal(
            signal_id=f"entra-signin:{event_key}", domain=SecurityDomain.IDENTITY,
            kind=SignalKind.DETECTION, source="microsoft_entra_signins",
            asset_key=f"entra:user:{user_id}",
            summary="Microsoft Entra identity sign-in event",
            evidence_ids=(evidence_id,), attributes=tuple(attrs),
        ))
    return validate_domain_signal_batch(tuple(signals), max_signals=MAX_EVENTS)



def parse_entra_directory_audit_json(payload: str) -> tuple[DomainSignal, ...]:
    """Parse Microsoft Graph directory audit JSON with explicit membership edges."""
    if not isinstance(payload, str):
        raise TypeError("Entra directory audit export must be text.")
    raw = payload.encode("utf-8")
    if len(raw) > MAX_EXPORT_BYTES:
        raise ValueError("Entra directory audit export exceeds the 25 MiB limit.")
    try:
        document = json.loads(payload, object_pairs_hook=_pairs)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Entra directory audit export is invalid JSON.") from exc
    if isinstance(document, Mapping):
        events = document.get("value")
    else:
        events = document
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise ValueError("Entra directory audit must contain at most 50000 events.")
    evidence_id = f"entra-directory-audit:{hashlib.sha256(raw).hexdigest()}"
    signals: list[DomainSignal] = []
    seen: set[str] = set()
    for index, event in enumerate(events, 1):
        if not isinstance(event, Mapping):
            raise ValueError(f"Entra audit event {index} must be an object.")
        event_id = _text(event.get("id"), "Entra audit id", limit=128)
        if event_id in seen:
            raise ValueError("Duplicate Entra directory audit event ID.")
        seen.add(event_id)
        event_type = _text(event.get("activityDisplayName"), "Entra activityDisplayName", limit=256)
        published = _timestamp(_text(event.get("activityDateTime"), "Entra activityDateTime", limit=64), "activityDateTime")
        result = _text(event.get("result", "UNKNOWN"), "Entra result", limit=64)
        initiated = event.get("initiatedBy")
        if not isinstance(initiated, Mapping):
            raise ValueError("Entra initiatedBy must be an object.")
        user_actor = initiated.get("user")
        app_actor = initiated.get("app")
        if isinstance(user_actor, Mapping) and user_actor.get("id"):
            actor_kind = "user"
            actor_id = _text(user_actor.get("id"), "Entra initiator user ID", limit=256)
        elif isinstance(app_actor, Mapping) and (app_actor.get("servicePrincipalId") or app_actor.get("appId")):
            actor_kind = "app"
            actor_id = _text(app_actor.get("servicePrincipalId") or app_actor.get("appId"), "Entra initiator app ID", limit=256)
        else:
            raise ValueError("Entra audit event must identify a user or application initiator.")
        actor_asset = f"entra:{actor_kind}:{actor_id}"
        signal_id = "entra-audit:" + hashlib.sha256(f"{event_id}:{evidence_id}".encode()).hexdigest()
        signals.append(DomainSignal(
            signal_id=signal_id, domain=SecurityDomain.IDENTITY, kind=SignalKind.DETECTION,
            source="microsoft_entra_directory_audit", asset_key=actor_asset,
            summary=f"Microsoft Entra directory event: {event_type}"[:500],
            evidence_ids=(evidence_id,),
            attributes=(("activity_type", event_type), ("result", result), ("published", published)),
        ))
        targets = event.get("targetResources", [])
        if not isinstance(targets, list) or len(targets) > 64:
            raise ValueError("Entra targetResources must be a list of at most 64 entries.")
        normalized_event = event_type.casefold()
        if "add member to group" in normalized_event and result.casefold() in {"success", "succeeded"}:
            users = [x for x in targets if isinstance(x, Mapping) and str(x.get("type", "")).casefold() == "user"]
            groups = [x for x in targets if isinstance(x, Mapping) and str(x.get("type", "")).casefold() == "group"]
            for user in users:
                for group in groups:
                    user_id = _text(user.get("id"), "Entra target user ID", limit=256)
                    group_id = _text(group.get("id"), "Entra target group ID", limit=256)
                    edge_id = hashlib.sha256(f"{event_id}:member:{user_id}:{group_id}".encode()).hexdigest()
                    signals.append(DomainSignal(
                        signal_id=f"entra-edge:{edge_id}", domain=SecurityDomain.IDENTITY,
                        kind=SignalKind.IDENTITY_EDGE, source="microsoft_entra_directory_audit",
                        asset_key=f"entra:user:{user_id}",
                        summary="Explicit Microsoft Entra group membership audit event",
                        evidence_ids=(evidence_id,),
                        attributes=(("target_asset", f"entra:group:{group_id}"),
                                    ("relationship_type", "member_of")),
                    ))
    return validate_domain_signal_batch(tuple(signals), max_signals=MAX_EVENTS * 2)



def parse_windows_security_event_xml(payload: str, *, pseudonymization_key: bytes | None = None) -> tuple[DomainSignal, ...]:
    """Parse exported Windows Security-Auditing XML with SID-only identities."""
    import io
    import re
    import xml.etree.ElementTree as ET

    if not isinstance(payload, str):
        raise TypeError("Windows event export must be text.")
    pseudonymization_key = _privacy_key(pseudonymization_key)
    raw = payload.encode("utf-8")
    if len(raw) > MAX_EXPORT_BYTES:
        raise ValueError("Windows event export exceeds the 25 MiB limit.")
    upper = raw.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ValueError("DTD and entity declarations are prohibited in Windows event XML.")
    sid_pattern = re.compile(r"S-1-(?:[0-9]+-)*[0-9]+", re.IGNORECASE)
    add_events = {4728, 4732, 4756}
    remove_events = {4729, 4733, 4757}
    digest = hashlib.sha256(raw).hexdigest()
    evidence_id = f"windows-security-events:{digest}"
    signals: list[DomainSignal] = []
    seen_records: set[str] = set()
    count = 0

    def local_name(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    def valid_sid(value: object, field_name: str) -> str:
        sid = _text(value, field_name, limit=184)
        if not sid_pattern.fullmatch(sid):
            raise ValueError(f"{field_name} must be a valid Windows SID.")
        return sid.upper()

    try:
        parser = ET.iterparse(io.BytesIO(raw), events=("end",))
        for _, element in parser:
            if local_name(element.tag) != "Event":
                continue
            count += 1
            if count > MAX_EVENTS:
                raise ValueError("Windows event export exceeds the 50000 event limit.")
            system: dict[str, object] = {}
            event_data: dict[str, str] = {}
            for node in element.iter():
                tag = local_name(node.tag)
                if tag == "Provider":
                    system["provider"] = node.attrib.get("Name", "")
                elif tag == "EventID":
                    system["event_id"] = node.text or ""
                elif tag == "EventRecordID":
                    system["record_id"] = node.text or ""
                elif tag == "TimeCreated":
                    system["timestamp"] = node.attrib.get("SystemTime", "")
                elif tag == "Data":
                    name = node.attrib.get("Name", "")
                    if name:
                        if name in event_data:
                            raise ValueError("Windows event contains duplicate named EventData fields.")
                        event_data[name] = node.text or ""
            if system.get("provider") != "Microsoft-Windows-Security-Auditing":
                raise ValueError("Only Microsoft-Windows-Security-Auditing events are supported.")
            try:
                event_id = int(str(system.get("event_id", "")))
            except ValueError as exc:
                raise ValueError("Windows event ID must be numeric.") from exc
            record_id = _text(system.get("record_id"), "Windows EventRecordID", limit=64)
            if record_id in seen_records:
                raise ValueError("Duplicate Windows EventRecordID.")
            seen_records.add(record_id)
            published = _timestamp(_text(system.get("timestamp"), "Windows SystemTime", limit=64), "SystemTime")
            actor_sid = valid_sid(event_data.get("SubjectUserSid"), "SubjectUserSid")
            ip_value = event_data.get("IpAddress", "")
            ip_hash = _ip_digest(ip_value, pseudonymization_key) if ip_value and ip_value != "-" else ""
            actor_asset = f"ad:sid:{actor_sid}"
            signal_id = "windows-event:" + hashlib.sha256(f"{record_id}:{digest}".encode()).hexdigest()
            attrs = [("event_id", str(event_id)), ("event_record_id", record_id), ("published", published)]
            if ip_hash:
                attrs.append(("source_ip_hmac", ip_hash))
            signals.append(DomainSignal(
                signal_id=signal_id, domain=SecurityDomain.IDENTITY, kind=SignalKind.DETECTION,
                source="windows_security_event_xml", asset_key=actor_asset,
                summary=f"Windows Security-Auditing event {event_id}",
                evidence_ids=(evidence_id,), attributes=tuple(attrs),
            ))
            if event_id in add_events | remove_events:
                member_sid = valid_sid(event_data.get("MemberSid"), "MemberSid")
                group_sid = valid_sid(event_data.get("TargetSid"), "TargetSid")
                action = "added" if event_id in add_events else "removed"
                edge_id = hashlib.sha256(f"{record_id}:{member_sid}:{group_sid}:{action}".encode()).hexdigest()
                signals.append(DomainSignal(
                    signal_id=f"ad-edge:{edge_id}", domain=SecurityDomain.IDENTITY,
                    kind=SignalKind.IDENTITY_EDGE, source="windows_security_event_xml",
                    asset_key=f"ad:sid:{member_sid}",
                    summary="Explicit Active Directory group membership audit event",
                    evidence_ids=(evidence_id,),
                    attributes=(("target_asset", f"ad:group:{group_sid}"),
                                ("relationship_type", "member_of"),
                                ("relationship_action", action),
                                ("event_id", str(event_id))),
                ))
            element.clear()
    except ET.ParseError as exc:
        raise ValueError("Windows event export is malformed XML.") from exc
    if count == 0:
        raise ValueError("Windows event export contains no Event elements.")
    return validate_domain_signal_batch(tuple(signals), max_signals=MAX_EVENTS * 2)


def parse_aws_cloudtrail_json(payload: str, *, pseudonymization_key: bytes) -> tuple[DomainSignal, ...]:
    """Parse AWS CloudTrail IAM/STS events without retaining human-readable identities.

    IAM user/group names and principal identifiers are represented as stable
    HMAC-SHA256 opaque asset keys using a caller-managed pseudonymization key. Only explicit membership and role-profile
    events create relationship edges; policy attachment and access-key events
    remain detections, not inferred privilege edges.
    """
    import re

    if not isinstance(payload, str):
        raise TypeError("AWS CloudTrail export must be text.")
    pseudonymization_key = _privacy_key(pseudonymization_key, required=True)
    raw = payload.encode("utf-8")
    if len(raw) > MAX_EXPORT_BYTES:
        raise ValueError("AWS CloudTrail export exceeds the 25 MiB limit.")
    try:
        document = json.loads(payload, object_pairs_hook=_pairs)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("AWS CloudTrail export is invalid JSON.") from exc
    if isinstance(document, Mapping):
        events = document.get("Records")
        if events is None and "eventSource" in document:
            events = [document]
    else:
        events = document
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise ValueError("AWS CloudTrail export must contain at most 50000 Records.")
    evidence_id = f"aws-cloudtrail:{hashlib.sha256(raw).hexdigest()}"
    signals: list[DomainSignal] = []
    seen: set[str] = set()
    identity_events = {
        "AddUserToGroup", "RemoveUserFromGroup", "CreateUser", "DeleteUser",
        "CreateGroup", "DeleteGroup", "AttachUserPolicy", "DetachUserPolicy",
        "AttachGroupPolicy", "DetachGroupPolicy", "AttachRolePolicy",
        "DetachRolePolicy", "AddRoleToInstanceProfile",
        "RemoveRoleFromInstanceProfile", "CreateAccessKey", "DeleteAccessKey",
        "UpdateAccessKey", "AssumeRole", "AssumeRoleWithSAML",
        "AssumeRoleWithWebIdentity", "CreateLoginProfile", "DeleteLoginProfile",
        "UpdateLoginProfile", "PutUserPolicy", "DeleteUserPolicy",
        "PutGroupPolicy", "DeleteGroupPolicy", "PutRolePolicy", "DeleteRolePolicy",
    }
    relationship_events = {
        "AddUserToGroup": ("userName", "groupName", "member_of", "added"),
        "RemoveUserFromGroup": ("userName", "groupName", "member_of", "removed"),
        "AddRoleToInstanceProfile": ("roleName", "instanceProfileName", "attached_to", "added"),
        "RemoveRoleFromInstanceProfile": ("roleName", "instanceProfileName", "attached_to", "removed"),
    }

    def opaque(kind: str, account: str, identifier: str) -> str:
        digest = hmac.new(
            pseudonymization_key,
            f"aws:{account}:{kind}:{identifier}".encode(),
            hashlib.sha256,
        ).hexdigest()
        return f"aws:{kind}:{digest}"

    for index, event in enumerate(events, 1):
        if not isinstance(event, Mapping):
            raise ValueError(f"AWS CloudTrail record {index} must be an object.")
        event_source = _text(event.get("eventSource", ""), "CloudTrail eventSource", limit=128)
        if event_source not in {"iam.amazonaws.com", "sts.amazonaws.com"}:
            continue
        event_name = _text(event.get("eventName"), "CloudTrail eventName", limit=128)
        if event_name not in identity_events:
            continue
        event_id = _text(event.get("eventID"), "CloudTrail eventID", limit=128)
        if event_id in seen:
            raise ValueError("Duplicate AWS CloudTrail eventID.")
        seen.add(event_id)
        account = _text(event.get("recipientAccountId"), "CloudTrail recipientAccountId", limit=12)
        if not re.fullmatch(r"[0-9]{12}", account):
            raise ValueError("CloudTrail recipientAccountId must be a 12-digit AWS account ID.")
        published = _timestamp(_text(event.get("eventTime"), "CloudTrail eventTime", limit=64), "eventTime")
        identity = event.get("userIdentity")
        if not isinstance(identity, Mapping):
            raise ValueError("CloudTrail userIdentity must be an object.")
        principal = identity.get("principalId") or identity.get("arn") or identity.get("accountId")
        principal = _text(principal, "CloudTrail principal identity", limit=512)
        actor_asset = opaque("principal", account, principal)
        source_ip = event.get("sourceIPAddress", "")
        if source_ip is not None and (
            not isinstance(source_ip, str) or len(source_ip) > 512
            or any(ord(char) < 32 for char in source_ip)
        ):
            raise ValueError("CloudTrail sourceIPAddress must be a bounded safe string.")
        ip_hash = ""
        if isinstance(source_ip, str) and source_ip and source_ip not in {"AWS Internal", "AWS Internal #"}:
            try:
                ip_hash = _ip_digest(source_ip, pseudonymization_key)
            except ValueError:
                # CloudTrail may report a service name instead of an IP address.
                ip_hash = hmac.new(pseudonymization_key, source_ip.encode("utf-8"), hashlib.sha256).hexdigest()
        attrs = [
            ("event_name", event_name),
            ("event_source", event_source),
            ("aws_region", _text(event.get("awsRegion", ""), "CloudTrail awsRegion", required=False, limit=64)),
            ("account_id", account),
            ("published", published),
        ]
        if ip_hash:
            attrs.append(("source_ip_or_service_hmac", ip_hash))
        error_code = event.get("errorCode")
        if error_code is not None:
            attrs.append(("error_code", _text(error_code, "CloudTrail errorCode", limit=128)))
        signals.append(DomainSignal(
            signal_id="aws-cloudtrail:" + hashlib.sha256(f"{event_id}:{evidence_id}".encode()).hexdigest(),
            domain=SecurityDomain.IDENTITY, kind=SignalKind.DETECTION,
            source="aws_cloudtrail_identity", asset_key=actor_asset,
            summary=f"AWS identity event: {event_name}",
            evidence_ids=(evidence_id,), attributes=tuple(attrs),
        ))
        relationship = relationship_events.get(event_name)
        if relationship is None or error_code is not None:
            continue
        request = event.get("requestParameters", {})
        if not isinstance(request, Mapping):
            raise ValueError("CloudTrail requestParameters must be an object.")
        source_field, target_field, relation, action = relationship
        source_name = _text(request.get(source_field), f"CloudTrail {source_field}", limit=256)
        target_name = _text(request.get(target_field), f"CloudTrail {target_field}", limit=256)
        source_kind = "user" if source_field == "userName" else "role"
        target_kind = "group" if target_field == "groupName" else "instance-profile"
        source_asset = opaque(source_kind, account, source_name)
        target_asset = opaque(target_kind, account, target_name)
        edge_id = hashlib.sha256(f"{event_id}:{source_asset}:{target_asset}:{action}".encode()).hexdigest()
        signals.append(DomainSignal(
            signal_id=f"aws-identity-edge:{edge_id}",
            domain=SecurityDomain.IDENTITY, kind=SignalKind.IDENTITY_EDGE,
            source="aws_cloudtrail_identity", asset_key=source_asset,
            summary="Explicit AWS IAM membership or instance-profile relationship event",
            evidence_ids=(evidence_id,),
            attributes=(("target_asset", target_asset),
                        ("relationship_type", relation),
                        ("relationship_action", action)),
        ))
    if not signals:
        raise ValueError("AWS CloudTrail export contains no supported IAM/STS identity events.")
    return validate_domain_signal_batch(tuple(signals), max_signals=MAX_EVENTS * 2)
