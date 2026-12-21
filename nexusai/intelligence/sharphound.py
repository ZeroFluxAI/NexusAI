"""Offline SharpHound JSON collection importer for BloodHound identity data.

Accepts a sequence of individual SharpHound JSON collection files (for
example users, groups, computers, and domains). It emits identity assets,
explicit group-membership edges, and explicit ACE edges only when both
endpoints are present in the supplied collection set.
"""
from __future__ import annotations

import hashlib
import io
import json
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath
import zipfile
from typing import Any

from nexusai.intelligence.domain_signals import (
    DomainSignal, SecurityDomain, SignalKind, validate_domain_signal_batch,
)

MAX_FILES = 100
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_TOTAL_BYTES = 200 * 1024 * 1024
MAX_OBJECTS = 100_000
MAX_SIGNALS = 100_000
_SUPPORTED_TYPES = {
    "users": "User", "computers": "Computer", "groups": "Group",
    "domains": "Domain", "ous": "OU", "gpos": "GPO",
    "containers": "Container", "certtemplates": "CertTemplate",
    "enterprisecas": "EnterpriseCA", "rootcas": "RootCA",
    "aiacas": "AIACA", "ntauthstores": "NTAuthStore",
    "issuancepolicies": "IssuancePolicy",
}


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key!r}.")
        result[key] = value
    return result


def _obj(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be an object.")
    return value


def _text(value: Any, field: str, limit: int, *, required: bool = True) -> str:
    if not isinstance(value, str) or len(value) > limit or (required and not value.strip()):
        raise ValueError(f"{field} must be a {'non-empty ' if required else ''}string up to {limit} characters.")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} contains control characters.")
    return value.strip()


def _first_text(obj: Mapping[str, Any], keys: tuple[str, ...], field: str, limit: int) -> str:
    for key in keys:
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            return _text(value, field, limit)
    raise ValueError(f"{field} is required.")


def parse_sharphound_json(payloads: Sequence[str]) -> tuple[DomainSignal, ...]:
    """Parse bounded SharpHound files and preserve explicit identity edges.

    Multiple files must be supplied together so cross-file group members and
    ACE principals can be resolved using exact object identifiers.
    """
    if not isinstance(payloads, Sequence) or isinstance(payloads, (str, bytes)):
        raise TypeError("payloads must be a sequence of SharpHound JSON strings.")
    if not 1 <= len(payloads) <= MAX_FILES:
        raise ValueError("SharpHound import requires 1 to 100 JSON files.")
    total_bytes = 0
    total_objects = 0
    documents: list[tuple[str, str, tuple[Mapping[str, Any], ...]]] = []
    digests: list[str] = []
    for file_index, payload in enumerate(payloads):
        if not isinstance(payload, str):
            raise TypeError("Every SharpHound payload must be a string.")
        size = len(payload.encode("utf-8"))
        if size > MAX_FILE_BYTES:
            raise ValueError("A SharpHound file exceeds the 50 MiB limit.")
        total_bytes += size
        if total_bytes > MAX_TOTAL_BYTES:
            raise ValueError("SharpHound collection set exceeds the 200 MiB total limit.")
        try:
            root = json.loads(payload, object_pairs_hook=_pairs)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"SharpHound file {file_index} must be valid JSON.") from exc
        root = _obj(root, f"file[{file_index}]")
        meta = _obj(root.get("meta"), f"file[{file_index}].meta")
        data_type = _first_text(meta, ("dataType", "datatype", "type"),
                                f"file[{file_index}].meta.dataType", 64).casefold()
        if data_type not in _SUPPORTED_TYPES:
            raise ValueError(f"Unsupported SharpHound data type {data_type!r}.")
        version = meta.get("version")
        if type(version) is not int or not 3 <= version <= 6:
            raise ValueError("SharpHound meta.version must be an integer from 3 to 6.")
        data = root.get("data")
        if not isinstance(data, list):
            raise ValueError(f"file[{file_index}].data must be a list.")
        count = meta.get("count")
        if count is not None and (type(count) is not int or count != len(data)):
            raise ValueError(f"file[{file_index}] meta.count does not match data length.")
        total_objects += len(data)
        if total_objects > MAX_OBJECTS:
            raise ValueError("SharpHound collection exceeds 100000 objects.")
        objects = tuple(_obj(item, f"file[{file_index}].data[]") for item in data)
        digest = hashlib.sha256(
            json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).hexdigest()
        digests.append(digest)
        documents.append((_SUPPORTED_TYPES[data_type], data_type, objects))

    report_digest = hashlib.sha256("|".join(sorted(digests)).encode()).hexdigest()
    evidence_id = f"sharphound:{report_digest}"
    nodes: dict[str, tuple[str, str, Mapping[str, Any]]] = {}
    object_records: list[tuple[str, Mapping[str, Any]]] = []

    for node_type, data_type, objects in documents:
        for index, item in enumerate(objects):
            node_id = _first_text(item, ("ObjectIdentifier", "objectid", "objectIdentifier"),
                                  f"{data_type}[{index}].ObjectIdentifier", 512)
            if node_id in nodes:
                raise ValueError(f"Duplicate SharpHound object identifier {node_id!r}.")
            properties_value = item.get("Properties", item.get("properties", {}))
            properties = _obj(properties_value, "object.Properties")
            display_name = ""
            for name_key in ("name", "Name", "samaccountname", "distinguishedname"):
                candidate = properties.get(name_key)
                if isinstance(candidate, str) and candidate.strip():
                    display_name = _text(candidate, "object display name", 256)
                    break
            display_name = display_name or node_id
            asset_key = f"bloodhound:{node_type}:{node_id}"
            if len(asset_key) > 512:
                raise ValueError("SharpHound normalized asset identity exceeds 512 characters.")
            nodes[node_id] = (asset_key, node_type, properties)
            object_records.append((node_id, item))

    signals: list[DomainSignal] = []
    seen_trust_edges: dict[tuple[str, str, str], tuple[bool, bool, bool]] = {}
    for node_id, (asset_key, node_type, properties) in sorted(nodes.items()):
        display = next(
            (value for key in ("name", "Name", "samaccountname", "distinguishedname")
             if isinstance((value := properties.get(key)), str) and value.strip()),
            node_id,
        )
        node_hash = hashlib.sha256(f"{report_digest}:node:{node_id}".encode()).hexdigest()
        signals.append(DomainSignal(
            signal_id=f"sharphound-node:{node_hash}",
            domain=SecurityDomain.IDENTITY,
            kind=SignalKind.ASSET,
            source="SharpHound",
            asset_key=asset_key,
            summary=f"SharpHound identity asset: {display}"[:500],
            evidence_ids=(evidence_id,),
            attributes=(("object_identifier", node_id), ("object_type", node_type)),
        ))

    for owner_id, item in object_records:
        owner_asset = nodes[owner_id][0]
        # Group membership: member -> group, represented as MemberOf.
        members = item.get("Members", item.get("members", []))
        if members is not None:
            if not isinstance(members, list) or len(members) > 100_000:
                raise ValueError("SharpHound Members must be a list of at most 100000 entries.")
            for member_index, member_value in enumerate(members):
                member = _obj(member_value, "group.Members[]")
                member_id = _first_text(
                    member, ("ObjectIdentifier", "MemberId", "objectid", "memberid"),
                    "group member identifier", 512,
                )
                if member_id not in nodes:
                    continue
                member_type = _first_text(
                    member, ("ObjectType", "MemberType", "objecttype", "membertype"),
                    "group member type", 64,
                )
                if nodes[member_id][1].casefold() != member_type.casefold():
                    raise ValueError("SharpHound group member type does not match its declared object.")
                edge_hash = hashlib.sha256(
                    f"{report_digest}:member:{owner_id}:{member_id}:{member_index}".encode()
                ).hexdigest()
                if len(signals) >= MAX_SIGNALS:
                    raise ValueError("SharpHound normalized signal count exceeds 100000.")
                signals.append(DomainSignal(
                    signal_id=f"sharphound-edge:{edge_hash}",
                    domain=SecurityDomain.IDENTITY,
                    kind=SignalKind.IDENTITY_EDGE,
                    source="SharpHound",
                    asset_key=nodes[member_id][0],
                    summary="SharpHound explicit group membership",
                    evidence_ids=(evidence_id,),
                    attributes=(
                        ("target_asset", owner_asset),
                        ("relationship_type", "MemberOf"),
                        ("source_node_id", member_id),
                        ("target_node_id", owner_id),
                    ),
                ))
        # Primary group membership is explicit on user/computer records.
        primary_group_sid = item.get("PrimaryGroupSID", item.get("primaryGroupSID"))
        if primary_group_sid == "":
            primary_group_sid = None
        if primary_group_sid is not None:
            primary_group_sid = _text(primary_group_sid, "PrimaryGroupSID", 512)
            if primary_group_sid in nodes:
                if nodes[primary_group_sid][1] != "Group":
                    raise ValueError("SharpHound PrimaryGroupSID does not reference a Group object.")
                if len(signals) >= MAX_SIGNALS:
                    raise ValueError("SharpHound normalized signal count exceeds 100000.")
                edge_hash = hashlib.sha256(
                    f"{report_digest}:primary-group:{owner_id}:{primary_group_sid}".encode()
                ).hexdigest()
                signals.append(DomainSignal(
                    signal_id=f"sharphound-edge:{edge_hash}",
                    domain=SecurityDomain.IDENTITY,
                    kind=SignalKind.IDENTITY_EDGE,
                    source="SharpHound",
                    asset_key=owner_asset,
                    summary="SharpHound explicit primary group membership",
                    evidence_ids=(evidence_id,),
                    attributes=(
                        ("target_asset", nodes[primary_group_sid][0]),
                        ("relationship_type", "MemberOf"),
                        ("source_node_id", owner_id),
                        ("target_node_id", primary_group_sid),
                    ),
                ))

        # Containment is an explicit object reference, not a guessed hierarchy.
        contained_by = item.get("ContainedBy", item.get("containedBy"))
        if contained_by is not None:
            container = _obj(contained_by, "object.ContainedBy")
            container_id = _first_text(
                container, ("ObjectIdentifier", "objectIdentifier"),
                "ContainedBy.ObjectIdentifier", 512,
            )
            container_type = _first_text(
                container, ("ObjectType", "objectType"),
                "ContainedBy.ObjectType", 64,
            )
            if container_id in nodes:
                if nodes[container_id][1].casefold() != container_type.casefold():
                    raise ValueError("SharpHound ContainedBy type does not match its declared object.")
                if len(signals) >= MAX_SIGNALS:
                    raise ValueError("SharpHound normalized signal count exceeds 100000.")
                edge_hash = hashlib.sha256(
                    f"{report_digest}:contained-by:{owner_id}:{container_id}".encode()
                ).hexdigest()
                signals.append(DomainSignal(
                    signal_id=f"sharphound-edge:{edge_hash}",
                    domain=SecurityDomain.IDENTITY,
                    kind=SignalKind.IDENTITY_EDGE,
                    source="SharpHound",
                    asset_key=owner_asset,
                    summary="SharpHound explicit object containment",
                    evidence_ids=(evidence_id,),
                    attributes=(
                        ("target_asset", nodes[container_id][0]),
                        ("relationship_type", "ContainedBy"),
                        ("source_node_id", owner_id),
                        ("target_node_id", container_id),
                    ),
                ))

        # Container/domain ChildObjects arrays preserve explicit parent links.
        child_objects = item.get("ChildObjects", item.get("childObjects", []))
        if child_objects is not None:
            if not isinstance(child_objects, list) or len(child_objects) > 100_000:
                raise ValueError("SharpHound ChildObjects must be a list of at most 100000 entries.")
            for child_index, child_value in enumerate(child_objects):
                child = _obj(child_value, "object.ChildObjects[]")
                child_id = _first_text(
                    child, ("ObjectIdentifier", "objectIdentifier"),
                    "ChildObjects.ObjectIdentifier", 512,
                )
                child_type = _first_text(
                    child, ("ObjectType", "objectType"),
                    "ChildObjects.ObjectType", 64,
                )
                if child_id not in nodes:
                    continue
                if nodes[child_id][1].casefold() != child_type.casefold():
                    raise ValueError("SharpHound ChildObjects type does not match its declared object.")
                if len(signals) >= MAX_SIGNALS:
                    raise ValueError("SharpHound normalized signal count exceeds 100000.")
                edge_hash = hashlib.sha256(
                    f"{report_digest}:child:{owner_id}:{child_id}:{child_index}".encode()
                ).hexdigest()
                signals.append(DomainSignal(
                    signal_id=f"sharphound-edge:{edge_hash}",
                    domain=SecurityDomain.IDENTITY,
                    kind=SignalKind.IDENTITY_EDGE,
                    source="SharpHound",
                    asset_key=owner_asset,
                    summary="SharpHound explicit child-object relationship",
                    evidence_ids=(evidence_id,),
                    attributes=(
                        ("target_asset", nodes[child_id][0]),
                        ("relationship_type", "Contains"),
                        ("source_node_id", owner_id),
                        ("target_node_id", child_id),
                    ),
                ))

        # Active sessions: the computer has a session for the user.
        sessions_value = item.get("Sessions", item.get("sessions", {}))
        if sessions_value is not None:
            sessions_obj = _obj(sessions_value, "computer.Sessions")
            sessions = sessions_obj.get("Results", sessions_obj.get("results", []))
            if not isinstance(sessions, list) or len(sessions) > 100_000:
                raise ValueError("SharpHound Sessions.Results must be a list of at most 100000 entries.")
            for session_index, session_value in enumerate(sessions):
                session = _obj(session_value, "computer.Sessions.Results[]")
                session_user = _first_text(session, ("UserSID", "userSID"), "Session.UserSID", 512)
                session_computer = _first_text(session, ("ComputerSID", "computerSID"), "Session.ComputerSID", 512)
                if session_computer != owner_id:
                    raise ValueError("SharpHound session ComputerSID does not match its owning computer.")
                if session_user not in nodes:
                    continue
                if nodes[session_user][1] != "User":
                    raise ValueError("SharpHound session UserSID does not reference a User object.")
                if len(signals) >= MAX_SIGNALS:
                    raise ValueError("SharpHound normalized signal count exceeds 100000.")
                edge_hash = hashlib.sha256(
                    f"{report_digest}:session:{owner_id}:{session_user}:{session_index}".encode()
                ).hexdigest()
                signals.append(DomainSignal(
                    signal_id=f"sharphound-edge:{edge_hash}",
                    domain=SecurityDomain.IDENTITY,
                    kind=SignalKind.IDENTITY_EDGE,
                    source="SharpHound",
                    asset_key=owner_asset,
                    summary="SharpHound explicit active user session",
                    evidence_ids=(evidence_id,),
                    attributes=(
                        ("target_asset", nodes[session_user][0]),
                        ("relationship_type", "HasSession"),
                        ("source_node_id", owner_id),
                        ("target_node_id", session_user),
                    ),
                ))

        # Local group membership on a computer; only the well-known
        # Administrators group is promoted to the established AdminTo edge.
        local_groups = item.get("LocalGroups", item.get("localGroups", []))
        if local_groups is not None:
            if not isinstance(local_groups, list) or len(local_groups) > 10_000:
                raise ValueError("SharpHound LocalGroups must be a list of at most 10000 entries.")
            for group_index, group_value in enumerate(local_groups):
                local_group = _obj(group_value, "computer.LocalGroups[]")
                group_name = _first_text(local_group, ("Name", "name"), "LocalGroup.Name", 128)
                principals = local_group.get("Results", local_group.get("results", []))
                if not isinstance(principals, list) or len(principals) > 100_000:
                    raise ValueError("LocalGroup.Results must be a list of at most 100000 entries.")
                relationship_type = "AdminTo" if group_name.casefold() == "administrators" else "LocalGroupMember"
                for principal_index, principal_value in enumerate(principals):
                    principal = _obj(principal_value, "LocalGroup.Results[]")
                    principal_id = _first_text(
                        principal, ("ObjectIdentifier", "objectIdentifier"),
                        "LocalGroup principal ObjectIdentifier", 512,
                    )
                    principal_type = _first_text(
                        principal, ("ObjectType", "objectType"),
                        "LocalGroup principal ObjectType", 64,
                    )
                    if principal_id not in nodes:
                        continue
                    if nodes[principal_id][1].casefold() != principal_type.casefold():
                        raise ValueError("LocalGroup principal type does not match its declared object.")
                    if len(signals) >= MAX_SIGNALS:
                        raise ValueError("SharpHound normalized signal count exceeds 100000.")
                    edge_hash = hashlib.sha256(
                        f"{report_digest}:localgroup:{owner_id}:{group_index}:{principal_id}:{principal_index}".encode()
                    ).hexdigest()
                    signals.append(DomainSignal(
                        signal_id=f"sharphound-edge:{edge_hash}",
                        domain=SecurityDomain.IDENTITY,
                        kind=SignalKind.IDENTITY_EDGE,
                        source="SharpHound",
                        asset_key=nodes[principal_id][0],
                        summary=f"SharpHound explicit local group membership: {group_name}",
                        evidence_ids=(evidence_id,),
                        attributes=(
                            ("target_asset", owner_asset),
                            ("relationship_type", relationship_type),
                            ("local_group_name", group_name),
                            ("source_node_id", principal_id),
                            ("target_node_id", owner_id),
                        ),
                    ))

        # Domain trusts are directed from the local domain's perspective:
        # inbound means the target trusts this domain; outbound means this
        # domain trusts the target. Bidirectional emits both explicit edges.
        trusts = item.get("Trusts", item.get("trusts", []))
        if trusts is not None:
            if not isinstance(trusts, list) or len(trusts) > 10_000:
                raise ValueError("SharpHound Trusts must be a list of at most 10000 entries.")
            for trust_index, trust_value in enumerate(trusts):
                trust = _obj(trust_value, "domain.Trusts[]")
                target_domain_id = _first_text(
                    trust, ("TargetDomainSid", "targetDomainSid"),
                    "Trust.TargetDomainSid", 512,
                )
                direction_value = trust.get("TrustDirection", trust.get("trustDirection"))
                directions = {
                    0: "disabled", 1: "inbound", 2: "outbound", 3: "bidirectional",
                    "disabled": "disabled", "inbound": "inbound",
                    "outbound": "outbound", "bidirectional": "bidirectional",
                }
                if type(direction_value) is int:
                    direction = directions.get(direction_value)
                elif isinstance(direction_value, str):
                    direction = directions.get(direction_value.casefold())
                else:
                    direction = None
                if direction is None:
                    raise ValueError("TrustDirection must be Disabled, Inbound, Outbound, or Bidirectional.")
                if direction == "disabled" or target_domain_id not in nodes:
                    continue
                if nodes[target_domain_id][1] != "Domain":
                    raise ValueError("Trust target SID does not reference a Domain object.")
                if target_domain_id == owner_id:
                    continue
                transitive = trust.get("IsTransitive", trust.get("isTransitive", False))
                sid_filtering = trust.get("SidFilteringEnabled", trust.get("sidFilteringEnabled", False))
                tgt_delegation = trust.get("TGTDelegationEnabled", trust.get("tgtDelegationEnabled", False))
                if any(type(flag) is not bool for flag in (transitive, sid_filtering, tgt_delegation)):
                    raise ValueError("Trust transitivity and security flags must be booleans.")
                trust_type = trust.get("TrustType", trust.get("trustType", ""))
                if not isinstance(trust_type, (str, int)) or isinstance(trust_type, bool):
                    raise ValueError("TrustType must be a string or integer.")
                trust_type = str(trust_type)[:128]
                edge_directions = (
                    ((target_domain_id, owner_id),) if direction == "inbound" else
                    ((owner_id, target_domain_id),) if direction == "outbound" else
                    ((owner_id, target_domain_id), (target_domain_id, owner_id))
                )
                trust_signature = (transitive, sid_filtering, tgt_delegation)
                for edge_direction_index, (source_id, destination_id) in enumerate(edge_directions):
                    trust_key = (source_id, destination_id, trust_type)
                    previous_signature = seen_trust_edges.get(trust_key)
                    if previous_signature is not None:
                        if previous_signature != trust_signature:
                            raise ValueError("Conflicting duplicate SharpHound domain trust records.")
                        continue
                    seen_trust_edges[trust_key] = trust_signature
                    if len(signals) >= MAX_SIGNALS:
                        raise ValueError("SharpHound normalized signal count exceeds 100000.")
                    edge_hash = hashlib.sha256(
                        f"{report_digest}:trust:{owner_id}:{target_domain_id}:{direction}:{edge_direction_index}:{trust_index}".encode()
                    ).hexdigest()
                    signals.append(DomainSignal(
                        signal_id=f"sharphound-edge:{edge_hash}",
                        domain=SecurityDomain.IDENTITY,
                        kind=SignalKind.IDENTITY_EDGE,
                        source="SharpHound",
                        asset_key=nodes[source_id][0],
                        summary=f"SharpHound explicit domain trust: {direction}",
                        evidence_ids=(evidence_id,),
                        attributes=(
                            ("target_asset", nodes[destination_id][0]),
                            ("relationship_type", "Trusts"),
                            ("source_node_id", source_id),
                            ("target_node_id", destination_id),
                            ("trust_direction", direction),
                            ("trust_type", trust_type),
                            ("is_transitive", str(transitive).lower()),
                            ("sid_filtering_enabled", str(sid_filtering).lower()),
                            ("tgt_delegation_enabled", str(tgt_delegation).lower()),
                        ),
                    ))

        # ACL ACE: principal -> object with the explicitly reported right.
        aces = item.get("Aces", item.get("aces", []))
        if aces is not None:
            if not isinstance(aces, list) or len(aces) > 100_000:
                raise ValueError("SharpHound Aces must be a list of at most 100000 entries.")
            for ace_index, ace_value in enumerate(aces):
                ace = _obj(ace_value, "object.Aces[]")
                principal_id = _first_text(ace, ("PrincipalSID", "principalSid"),
                                           "ACE PrincipalSID", 512)
                right_name = _first_text(ace, ("RightName", "rightName"),
                                          "ACE RightName", 100)
                if principal_id not in nodes:
                    continue
                inherited = ace.get("IsInherited", ace.get("isInherited", False))
                if type(inherited) is not bool:
                    raise ValueError("ACE IsInherited must be a boolean.")
                edge_hash = hashlib.sha256(
                    f"{report_digest}:ace:{owner_id}:{principal_id}:{right_name}:{ace_index}".encode()
                ).hexdigest()
                if len(signals) >= MAX_SIGNALS:
                    raise ValueError("SharpHound normalized signal count exceeds 100000.")
                signals.append(DomainSignal(
                    signal_id=f"sharphound-edge:{edge_hash}",
                    domain=SecurityDomain.IDENTITY,
                    kind=SignalKind.IDENTITY_EDGE,
                    source="SharpHound",
                    asset_key=nodes[principal_id][0],
                    summary=f"SharpHound explicit ACL right: {right_name}",
                    evidence_ids=(evidence_id,),
                    attributes=(
                        ("target_asset", owner_asset),
                        ("relationship_type", right_name),
                        ("source_node_id", principal_id),
                        ("target_node_id", owner_id),
                        ("is_inherited", str(inherited).lower()),
                    ),
                ))
        if len(signals) > MAX_SIGNALS:
            raise ValueError("SharpHound normalized signal count exceeds 100000.")
    return validate_domain_signal_batch(tuple(signals), max_signals=MAX_SIGNALS)



def parse_sharphound_zip(payload: bytes) -> tuple[DomainSignal, ...]:
    """Safely read a bounded SharpHound ZIP archive without extracting files."""
    if not isinstance(payload, bytes):
        raise TypeError("SharpHound archive payload must be bytes.")
    if not payload or len(payload) > MAX_FILE_BYTES:
        raise ValueError("SharpHound ZIP archive must be between 1 byte and 50 MiB.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(payload))
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError("SharpHound archive must be a valid ZIP file.") from exc

    payloads: list[str] = []
    names: set[str] = set()
    total_uncompressed = 0
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_FILES:
            raise ValueError("SharpHound archive contains more than 100 entries.")
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts or "\\" in name:
                raise ValueError("SharpHound archive contains an unsafe entry path.")
            if name in names:
                raise ValueError("SharpHound archive contains duplicate entry names.")
            names.add(name)
            if info.flag_bits & 0x1:
                raise ValueError("Encrypted SharpHound ZIP entries are not supported.")
            if name.casefold().endswith(".zip"):
                raise ValueError("Nested ZIP archives are not supported.")
            if not name.casefold().endswith(".json"):
                continue
            if info.file_size > MAX_FILE_BYTES:
                raise ValueError("A SharpHound ZIP JSON entry exceeds 50 MiB.")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_TOTAL_BYTES:
                raise ValueError("SharpHound ZIP uncompressed data exceeds 200 MiB.")
            with archive.open(info, "r") as entry:
                raw = entry.read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError("A SharpHound ZIP JSON entry exceeds 50 MiB.")
            try:
                payloads.append(raw.decode("utf-8"))
            except UnicodeDecodeError as exc:
                raise ValueError("SharpHound ZIP JSON entries must use UTF-8.") from exc
    if not payloads:
        raise ValueError("SharpHound ZIP archive contains no JSON collection files.")
    return parse_sharphound_json(tuple(payloads))
