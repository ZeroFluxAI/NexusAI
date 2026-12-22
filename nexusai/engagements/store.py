"""Persistent engagement, membership, scope and two-person approval store.

Only authorization metadata is stored here. Authentication credentials,
access tokens, raw scan input and scanner output are deliberately excluded.
All writes append a tamper-evident event to the engagement audit chain.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock

from nexusai.core.digests import canonical_json_bytes, sha256_digest
from nexusai.core.encrypted_sqlite import backup_encrypted_database, connect_database
from nexusai.core.sqlite_security import backup_sqlite_connection, prepare_private_sqlite_path
from nexusai.core.models import ScopeRule
from nexusai.core.sqlite_security import prepare_private_sqlite_path


ROLES = frozenset({"owner", "admin", "operator", "reviewer", "viewer"})
_ADMIN_ROLES = frozenset({"owner", "admin"})
_REVIEW_ROLES = frozenset({"owner", "admin", "reviewer"})


class EngagementAccessDenied(PermissionError):
    """Raised when an actor lacks engagement membership or required role."""


class EngagementNotFound(KeyError):
    """Raised when an engagement or approval does not exist."""


class EngagementConflict(ValueError):
    """Raised for conflicting engagement, membership or approval state."""


@dataclass(frozen=True, slots=True)
class EngagementRecord:
    engagement_id: str
    name: str
    owner: str
    status: str
    policy_profile: str
    approval_policy: str
    created_at: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class Membership:
    engagement_id: str
    subject: str
    role: str
    added_by: str
    added_at: str


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    approval_id: str
    engagement_id: str
    request_digest: str
    requester: str
    designated_approver: str
    status: str
    reason_digest: str
    created_at: str
    expires_at: str
    decided_at: str | None
    decision_reason_digest: str
    request_summary: dict[str, object] = field(default_factory=dict, repr=False)


class EngagementStore:
    """SQLite store with owner/admin RBAC, exact scope rules and approval ledger."""

    def __init__(self, database_path: str | Path, *, encryption_key: bytes | None = None) -> None:
        path = str(database_path)
        if not path:
            raise ValueError("database_path must not be empty.")
        if path != ":memory:":
            expanded = Path(path).expanduser()
            expanded.parent.mkdir(parents=True, exist_ok=True)
            path = prepare_private_sqlite_path(expanded, encrypted=encryption_key is not None)
        self._path = path
        self._database_path = path
        self._encryption_key = encryption_key
        self._db = connect_database(path, timeout=5, encryption_key=encryption_key, check_same_thread=False)
        self._lock = RLock()
        self._audit_cache_sequence = -1
        self._audit_cache_digest = None
        self._audit_cache_data_version = None
        with self._lock:
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA trusted_schema=OFF")
            self._db.execute("PRAGMA busy_timeout=5000")
            self._db.execute("PRAGMA synchronous=FULL")
            if path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS engagements (
                    engagement_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 160),
                    owner TEXT NOT NULL CHECK(length(owner) BETWEEN 1 AND 128),
                    status TEXT NOT NULL CHECK(status IN ('draft','active','paused','closed')),
                    policy_profile TEXT NOT NULL,
                    approval_policy TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS memberships (
                    engagement_id TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('owner','admin','operator','reviewer','viewer')),
                    added_by TEXT NOT NULL,
                    added_at TEXT NOT NULL,
                    PRIMARY KEY(engagement_id,subject),
                    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id)
                );
                CREATE TABLE IF NOT EXISTS scope_rules (
                    engagement_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    effect TEXT NOT NULL CHECK(effect IN ('allow','deny')),
                    target_pattern TEXT NOT NULL,
                    operations_json TEXT NOT NULL,
                    PRIMARY KEY(engagement_id,rule_id),
                    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id)
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    request_digest TEXT NOT NULL CHECK(length(request_digest)=64),
                    requester TEXT NOT NULL,
                    designated_approver TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected','consumed','expired','cancelled')),
                    reason_digest TEXT NOT NULL CHECK(length(reason_digest)=64),
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    decided_at TEXT,
                    decision_reason_digest TEXT NOT NULL DEFAULT '',
                    request_summary_json TEXT NOT NULL DEFAULT '{}',
                    request_summary_digest TEXT NOT NULL DEFAULT '44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a',
                    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id)
                );
                CREATE TABLE IF NOT EXISTS engagement_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    engagement_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_digest TEXT NOT NULL CHECK(length(payload_digest)=64),
                    occurred_at TEXT NOT NULL,
                    previous_digest TEXT,
                    event_digest TEXT NOT NULL CHECK(length(event_digest)=64),
                    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id)
                );
                PRAGMA user_version=2;
            """)
            approval_columns = {
                row["name"] for row in self._db.execute("PRAGMA table_info(approvals)")
            }
            if "request_summary_json" not in approval_columns:
                self._db.execute(
                    "ALTER TABLE approvals ADD COLUMN request_summary_json TEXT NOT NULL DEFAULT '{}'"
                )
            if "request_summary_digest" not in approval_columns:
                self._db.execute(
                    "ALTER TABLE approvals ADD COLUMN request_summary_digest TEXT NOT NULL DEFAULT '44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a'"
                )
            self._db.execute("PRAGMA user_version=2")

    @staticmethod
    def _uuid(value: str, field: str) -> str:
        try:
            parsed = str(uuid.UUID(value))
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValueError(f"{field} must be a UUID.") from exc
        if parsed != value:
            raise ValueError(f"{field} must use canonical UUID formatting.")
        return parsed

    @staticmethod
    def _subject(value: str) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > 128 or any(ord(c) < 33 for c in value):
            raise ValueError("Actor subject must be a bounded, trimmed identifier.")
        return value

    @staticmethod
    def _digest(value: str) -> str:
        if not isinstance(value, str) or len(value) != 64:
            raise ValueError("request_digest must be a SHA-256 hex digest.")
        try:
            int(value, 16)
        except ValueError as exc:
            raise ValueError("request_digest must be hexadecimal.") from exc
        return value

    def _event(self, engagement_id: str, actor: str, event_type: str, payload: object) -> None:
        if not self._audit_chain_valid_for_write():
            raise EngagementConflict("Engagement audit chain is invalid; refusing writes.")
        now = datetime.now(timezone.utc).isoformat()
        digest = sha256_digest(payload)
        previous_row = self._db.execute(
            "SELECT event_digest FROM engagement_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous = previous_row["event_digest"] if previous_row else None
        fields = {
            "event_id": str(uuid.uuid4()), "engagement_id": engagement_id,
            "actor": actor, "event_type": event_type, "payload_digest": digest,
            "occurred_at": now, "previous_digest": previous,
        }
        event_digest = sha256_digest(fields)
        self._db.execute(
            """INSERT INTO engagement_events(
                event_id,engagement_id,actor,event_type,payload_digest,occurred_at,
                previous_digest,event_digest
            ) VALUES(?,?,?,?,?,?,?,?)""",
            (fields["event_id"], engagement_id, actor, event_type, digest, now, previous, event_digest),
        )

    def _audit_chain_valid_for_write(self) -> bool:
        with self._lock:
            data_version = self._db.execute("PRAGMA data_version").fetchone()[0]
            latest = self._db.execute(
                "SELECT sequence,event_digest FROM engagement_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            sequence = int(latest["sequence"]) if latest else 0
            digest = latest["event_digest"] if latest else None
            if data_version == self._audit_cache_data_version:
                if sequence == self._audit_cache_sequence and digest == self._audit_cache_digest:
                    return True
                if sequence == self._audit_cache_sequence + 1:
                    row = self._db.execute(
                        "SELECT * FROM engagement_events WHERE sequence=?", (sequence,)
                    ).fetchone()
                    fields = {
                        "event_id": row["event_id"], "engagement_id": row["engagement_id"],
                        "actor": row["actor"], "event_type": row["event_type"],
                        "payload_digest": row["payload_digest"], "occurred_at": row["occurred_at"],
                        "previous_digest": self._audit_cache_digest,
                    }
                    if (
                        row["previous_digest"] == self._audit_cache_digest
                        and sha256_digest(fields) == row["event_digest"]
                    ):
                        self._audit_cache_sequence = sequence
                        self._audit_cache_digest = row["event_digest"]
                        return True
            return self.verify_audit_chain()

    def verify_audit_chain(self) -> bool:
        with self._lock:
            previous = None
            sequence = 0
            for row in self._db.execute("SELECT * FROM engagement_events ORDER BY sequence"):
                fields = {
                    "event_id": row["event_id"], "engagement_id": row["engagement_id"],
                    "actor": row["actor"], "event_type": row["event_type"],
                    "payload_digest": row["payload_digest"], "occurred_at": row["occurred_at"],
                    "previous_digest": previous,
                }
                if row["previous_digest"] != previous or sha256_digest(fields) != row["event_digest"]:
                    self._audit_cache_sequence = -1
                    self._audit_cache_digest = None
                    self._audit_cache_data_version = None
                    return False
                previous = row["event_digest"]
                sequence = int(row["sequence"])
            self._audit_cache_sequence = sequence
            self._audit_cache_digest = previous
            self._audit_cache_data_version = self._db.execute("PRAGMA data_version").fetchone()[0]
            return True

    def _member(self, engagement_id: str, subject: str) -> Membership:
        row = self._db.execute(
            "SELECT * FROM memberships WHERE engagement_id=? AND subject=?",
            (engagement_id, subject),
        ).fetchone()
        if row is None:
            raise EngagementAccessDenied("Actor is not a member of this engagement.")
        return Membership(row["engagement_id"], row["subject"], row["role"], row["added_by"], row["added_at"])

    def create(
        self, *, name: str, owner: str, scope: tuple[ScopeRule, ...],
        policy_profile: str = "default", approval_policy: str = "two_person",
        status: str = "draft", engagement_id: str | None = None,
    ) -> EngagementRecord:
        owner = self._subject(owner)
        if not isinstance(name, str) or not name.strip() or len(name) > 160:
            raise ValueError("Engagement name must be 1..160 characters.")
        if status not in {"draft", "active"}:
            raise ValueError("New engagements may only be draft or active.")
        if not isinstance(policy_profile, str) or not policy_profile.strip() or len(policy_profile) > 128:
            raise ValueError("policy_profile is required and bounded.")
        if approval_policy != "two_person":
            raise ValueError("Only the two_person approval policy is supported.")
        if not isinstance(scope, tuple) or not scope or len(scope) > 10_000:
            raise ValueError("scope must be a non-empty tuple of at most 10000 ScopeRule values.")
        engagement_id = engagement_id or str(uuid.uuid4())
        self._uuid(engagement_id, "engagement_id")
        if any(not isinstance(rule, ScopeRule) or rule.engagement_id != engagement_id for rule in scope):
            raise ValueError("Every scope rule must belong to this engagement.")
        if len({rule.rule_id for rule in scope}) != len(scope):
            raise ValueError("Scope rule IDs must be unique.")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "INSERT INTO engagements VALUES(?,?,?,?,?,?,?,?)",
                    (engagement_id, name.strip(), owner, status, policy_profile, approval_policy, now, now),
                )
                self._db.execute(
                    "INSERT INTO memberships VALUES(?,?,?,?,?)",
                    (engagement_id, owner, "owner", owner, now),
                )
                for rule in scope:
                    self._db.execute(
                        "INSERT INTO scope_rules VALUES(?,?,?,?,?)",
                        (engagement_id, rule.rule_id, rule.effect, rule.target_pattern,
                         json.dumps(list(rule.operations), separators=(",", ":"))),
                    )
                self._event(engagement_id, owner, "engagement.created", {
                    "name": name.strip(), "status": status,
                    "scope_rule_ids": sorted(rule.rule_id for rule in scope),
                })
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return self.get(engagement_id)

    def list_for_member(self, subject: str, *, limit: int = 100) -> tuple[EngagementRecord, ...]:
        subject = self._subject(subject)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100.")
        with self._lock:
            rows = self._db.execute(
                """SELECT e.* FROM engagements e
                   JOIN memberships m ON m.engagement_id=e.engagement_id
                   WHERE m.subject=?
                   ORDER BY e.updated_at DESC,e.engagement_id DESC LIMIT ?""",
                (subject, limit),
            ).fetchall()
        return tuple(EngagementRecord(*(row[key] for key in (
            "engagement_id","name","owner","status","policy_profile",
            "approval_policy","created_at","updated_at",
        ))) for row in rows)

    def get(self, engagement_id: str) -> EngagementRecord:
        self._uuid(engagement_id, "engagement_id")
        row = self._db.execute("SELECT * FROM engagements WHERE engagement_id=?", (engagement_id,)).fetchone()
        if row is None:
            raise EngagementNotFound(engagement_id)
        return EngagementRecord(*(row[key] for key in (
            "engagement_id","name","owner","status","policy_profile","approval_policy","created_at","updated_at"
        )))

    def active_membership_matches(
        self, engagement_id: str, subject: str, expected_role: str,
    ) -> bool:
        """One-query execution guard for current engagement state and RBAC role."""
        self._uuid(engagement_id, "engagement_id")
        subject = self._subject(subject)
        if expected_role not in {"owner", "admin", "operator", "reviewer", "viewer"}:
            return False
        with self._lock:
            row = self._db.execute(
                """SELECT e.status,m.role FROM engagements e
                   JOIN memberships m ON m.engagement_id=e.engagement_id
                   WHERE e.engagement_id=? AND m.subject=?""",
                (engagement_id, subject),
            ).fetchone()
        return row is not None and row["status"] == "active" and row["role"] == expected_role

    def membership(self, engagement_id: str, subject: str) -> Membership:
        self._uuid(engagement_id, "engagement_id")
        return self._member(engagement_id, self._subject(subject))

    def list_members(self, engagement_id: str, *, actor: str, limit: int = 100) -> tuple[Membership, ...]:
        """Return a bounded roster only to a current engagement member."""
        self._uuid(engagement_id, "engagement_id")
        actor = self._subject(actor)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100.")
        with self._lock:
            self._member(engagement_id, actor)
            rows = self._db.execute(
                """SELECT * FROM memberships WHERE engagement_id=?
                   ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END,
                   subject LIMIT ?""",
                (engagement_id, limit),
            ).fetchall()
        return tuple(Membership(
            row["engagement_id"], row["subject"], row["role"],
            row["added_by"], row["added_at"],
        ) for row in rows)

    def add_member(self, engagement_id: str, subject: str, role: str, *, actor: str) -> Membership:
        self._uuid(engagement_id, "engagement_id")
        actor, subject = self._subject(actor), self._subject(subject)
        if not isinstance(role, str) or role not in ROLES - {"owner"}:
            raise ValueError("Only admin, operator, reviewer or viewer roles may be assigned.")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                actor_role = self._member(engagement_id, actor).role
                if actor_role not in _ADMIN_ROLES:
                    raise EngagementAccessDenied("Only engagement owners and admins may manage members.")
                if role == "admin" and actor_role != "owner":
                    raise EngagementAccessDenied("Only the engagement owner may appoint an admin.")
                self._db.execute(
                    "INSERT INTO memberships VALUES(?,?,?,?,?)",
                    (engagement_id, subject, role, actor, now),
                )
                self._event(engagement_id, actor, "membership.added", {
                    "subject": subject, "role": role,
                })
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return self.membership(engagement_id, subject)

    def set_status(self, engagement_id: str, status: str, *, actor: str) -> EngagementRecord:
        if status not in {"draft", "active", "paused", "closed"}:
            raise ValueError("Unsupported engagement status.")
        actor = self._subject(actor)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                current = self.get(engagement_id).status
                allowed = {
                    "draft": {"active", "closed"},
                    "active": {"paused", "closed"},
                    "paused": {"active", "closed"},
                    "closed": set(),
                }
                if self._member(engagement_id, actor).role not in _ADMIN_ROLES:
                    raise EngagementAccessDenied("Only engagement owners and admins may change status.")
                if status != current and status not in allowed[current]:
                    raise EngagementConflict(f"Invalid engagement status transition: {current} -> {status}.")
                self._db.execute(
                    "UPDATE engagements SET status=?,updated_at=? WHERE engagement_id=?",
                    (status, datetime.now(timezone.utc).isoformat(), engagement_id),
                )
                self._event(engagement_id, actor, "engagement.status_changed", {"status": status})
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return self.get(engagement_id)

    def scope_rules(self, engagement_id: str, *, actor: str) -> tuple[ScopeRule, ...]:
        self._member(engagement_id, self._subject(actor))
        rows = self._db.execute(
            "SELECT * FROM scope_rules WHERE engagement_id=? ORDER BY rule_id", (engagement_id,)
        ).fetchall()
        return tuple(ScopeRule(
            engagement_id=row["engagement_id"], rule_id=row["rule_id"],
            effect=row["effect"], target_pattern=row["target_pattern"],
            operations=tuple(json.loads(row["operations_json"])),
        ) for row in rows)

    def change_member_role(
        self, engagement_id: str, subject: str, role: str, *, actor: str,
    ) -> Membership:
        self._uuid(engagement_id, "engagement_id")
        actor, subject = self._subject(actor), self._subject(subject)
        if role not in ROLES - {"owner"}:
            raise ValueError("Only admin, operator, reviewer or viewer roles may be assigned.")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                actor_role = self._member(engagement_id, actor).role
                target_role = self._member(engagement_id, subject).role
                if target_role == "owner":
                    raise EngagementAccessDenied("The engagement owner role cannot be changed.")
                if actor_role not in _ADMIN_ROLES or (role == "admin" and actor_role != "owner"):
                    raise EngagementAccessDenied("Actor cannot assign this engagement role.")
                self._db.execute(
                    "UPDATE memberships SET role=? WHERE engagement_id=? AND subject=?",
                    (role, engagement_id, subject),
                )
                if role != target_role:
                    self._event(engagement_id, actor, "membership.role_changed", {
                        "subject": subject, "previous_role": target_role, "new_role": role,
                    })
                self._db.commit()
            except Exception:
                if self._db.in_transaction:
                    self._db.rollback()
                raise
        return self.membership(engagement_id, subject)

    def remove_member(self, engagement_id: str, subject: str, *, actor: str) -> None:
        self._uuid(engagement_id, "engagement_id")
        subject, actor = self._subject(subject), self._subject(actor)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                actor_role = self._member(engagement_id, actor).role
                target_role = self._member(engagement_id, subject).role
                if target_role == "owner":
                    raise EngagementAccessDenied("The engagement owner cannot be removed.")
                if actor_role not in _ADMIN_ROLES or (target_role == "admin" and actor_role != "owner"):
                    raise EngagementAccessDenied("Actor cannot remove this engagement member.")
                self._db.execute(
                    "DELETE FROM memberships WHERE engagement_id=? AND subject=?",
                    (engagement_id, subject),
                )
                self._event(engagement_id, actor, "membership.removed", {"subject": subject})
                self._db.commit()
            except Exception:
                if self._db.in_transaction:
                    self._db.rollback()
                raise

    def replace_scope(self, engagement_id: str, scope: tuple[ScopeRule, ...], *, actor: str) -> None:
        self._uuid(engagement_id, "engagement_id")
        actor = self._subject(actor)
        if not isinstance(scope, tuple) or not scope or len(scope) > 10_000:
            raise ValueError("scope must be a non-empty tuple of at most 10000 ScopeRule values.")
        if any(not isinstance(rule, ScopeRule) or rule.engagement_id != engagement_id for rule in scope):
            raise ValueError("Every scope rule must belong to this engagement.")
        if len({rule.rule_id for rule in scope}) != len(scope):
            raise ValueError("Scope rule IDs must be unique.")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                if self._member(engagement_id, actor).role not in _ADMIN_ROLES:
                    raise EngagementAccessDenied("Only engagement owners and admins may modify scope.")
                self._db.execute("DELETE FROM scope_rules WHERE engagement_id=?", (engagement_id,))
                for rule in scope:
                    self._db.execute(
                        "INSERT INTO scope_rules VALUES(?,?,?,?,?)",
                        (engagement_id, rule.rule_id, rule.effect, rule.target_pattern,
                         json.dumps(list(rule.operations), separators=(",", ":"))),
                    )
                self._event(engagement_id, actor, "engagement.scope_replaced", {
                    "scope_rule_ids": sorted(rule.rule_id for rule in scope),
                })
                self._db.commit()
            except Exception:
                if self._db.in_transaction:
                    self._db.rollback()
                raise

    def request_approval(
        self, engagement_id: str, request_digest: str, *,
        requester: str, designated_approver: str, reason: str,
        ttl_seconds: int = 900,
        request_summary: Mapping[str, object] | None = None,
    ) -> ApprovalRequest:
        self._uuid(engagement_id, "engagement_id")
        request_digest = self._digest(request_digest)
        requester = self._subject(requester)
        designated_approver = self._subject(designated_approver)
        if requester == designated_approver:
            raise EngagementAccessDenied("Requester cannot approve their own request.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
            raise ValueError("Approval reason must be 1..1000 characters.")
        if type(ttl_seconds) is not int or not 60 <= ttl_seconds <= 86_400:
            raise ValueError("Approval TTL must be between 60 and 86400 seconds.")
        if request_summary is not None and not isinstance(request_summary, Mapping):
            raise ValueError("Approval request summary must be a mapping.")
        summary = dict(request_summary or {})
        allowed_summary_fields = {
            "capability_id", "adapter_id", "adapter_version", "risk_level",
            "targets", "operations", "side_effects", "budget", "parameters",
        }
        if set(summary) - allowed_summary_fields:
            raise ValueError("Approval request summary contains unsupported fields.")
        if (
            not isinstance(summary.get("capability_id", ""), str)
            or not 1 <= len(summary.get("capability_id", "")) <= 128
            or not isinstance(summary.get("adapter_id", ""), str)
            or not 1 <= len(summary.get("adapter_id", "")) <= 128
            or not isinstance(summary.get("adapter_version", ""), str)
            or not 1 <= len(summary.get("adapter_version", "")) <= 128
            or not isinstance(summary.get("risk_level", ""), str)
            or not 1 <= len(summary.get("risk_level", "")) <= 32
            or not isinstance(summary.get("targets", []), list)
            or len(summary.get("targets", [])) > 256
            or not isinstance(summary.get("operations", []), list)
            or len(summary.get("operations", [])) > 64
            or not isinstance(summary.get("side_effects", []), list)
            or len(summary.get("side_effects", [])) > 64
            or not isinstance(summary.get("budget", {}), dict)
            or not isinstance(summary.get("parameters", {}), dict)
            or len(summary.get("parameters", {})) > 32
            or any(
                not isinstance(key, str) or not 1 <= len(key) <= 128
                or not isinstance(value, (str, int, float, bool, list, tuple))
                for key, value in summary.get("parameters", {}).items()
            )
            or any(
                not isinstance(value, str) or not value or len(value) > 256
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
                for field_name in ("targets", "operations", "side_effects")
                for value in summary.get(field_name, [])
            )
        ):
            raise ValueError("Approval request summary is malformed or oversized.")
        summary_json = canonical_json_bytes(summary)
        if len(summary_json) > 32_768:
            raise ValueError("Approval request summary exceeds 32 KiB.")
        summary_digest = sha256_digest(summary)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=ttl_seconds)
        approval_id = str(uuid.uuid4())
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                if self._member(engagement_id, requester).role not in {"owner", "admin", "operator"}:
                    raise EngagementAccessDenied("Only an operator or administrator may request approval.")
                if self._member(engagement_id, designated_approver).role not in _REVIEW_ROLES:
                    raise EngagementAccessDenied("Designated approver must be a reviewer or administrator.")
                self._db.execute(
                    """INSERT INTO approvals(
                        approval_id,engagement_id,request_digest,requester,designated_approver,
                        status,reason_digest,created_at,expires_at,decided_at,
                        decision_reason_digest,request_summary_json,request_summary_digest
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (approval_id, engagement_id, request_digest, requester, designated_approver,
                     "pending", sha256_digest(reason.strip()), now.isoformat(), expires.isoformat(),
                     None, "", summary_json.decode("utf-8"), summary_digest),
                )
                self._event(engagement_id, requester, "approval.requested", {
                    "approval_id": approval_id, "request_digest": request_digest,
                    "request_summary_digest": summary_digest,
                    "designated_approver": designated_approver,
                })
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return self.get_approval(approval_id)

    def decide_approval(
        self, approval_id: str, *, approver: str, approve: bool, reason: str = "",
    ) -> ApprovalRequest:
        self._uuid(approval_id, "approval_id")
        approver = self._subject(approver)
        if type(approve) is not bool or not isinstance(reason, str) or len(reason) > 1000:
            raise ValueError("Approval decision or reason is invalid.")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT * FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()
                if row is None:
                    raise EngagementNotFound(approval_id)
                if row["status"] != "pending":
                    raise EngagementConflict("Only pending approvals may be decided.")
                if row["designated_approver"] != approver or row["requester"] == approver:
                    raise EngagementAccessDenied("Only the designated independent approver may decide this request.")
                try:
                    approver_membership = self._member(row["engagement_id"], approver)
                except EngagementAccessDenied as exc:
                    raise EngagementAccessDenied("Approver no longer has an authorized reviewer role.") from exc
                if approver_membership.role not in _REVIEW_ROLES:
                    raise EngagementAccessDenied("Approver no longer has an authorized reviewer role.")
                now = datetime.now(timezone.utc)
                if datetime.fromisoformat(row["expires_at"]) <= now:
                    self._db.execute(
                        "UPDATE approvals SET status='expired',decided_at=? WHERE approval_id=?",
                        (now.isoformat(), approval_id),
                    )
                    self._event(row["engagement_id"], approver, "approval.expired", {"approval_id": approval_id})
                    self._db.commit()
                    raise EngagementConflict("Approval request has expired.")
                status = "approved" if approve else "rejected"
                self._db.execute(
                    "UPDATE approvals SET status=?,decided_at=?,decision_reason_digest=? WHERE approval_id=?",
                    (status, now.isoformat(), sha256_digest(reason.strip()) if reason.strip() else "", approval_id),
                )
                self._event(row["engagement_id"], approver, f"approval.{status}", {
                    "approval_id": approval_id, "reason_digest": sha256_digest(reason),
                })
                self._db.commit()
            except Exception:
                if self._db.in_transaction:
                    self._db.rollback()
                raise
        return self.get_approval(approval_id)

    def consume_approval(self, approval_id: str, *, requester: str, request_digest: str) -> ApprovalRequest:
        self._uuid(approval_id, "approval_id")
        requester = self._subject(requester)
        request_digest = self._digest(request_digest)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT * FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()
                if row is None:
                    raise EngagementNotFound(approval_id)
                if (
                    row["status"] != "approved" or row["requester"] != requester
                    or row["request_digest"] != request_digest
                    or row["designated_approver"] == requester
                    or datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc)
                ):
                    raise EngagementAccessDenied("Approval is not valid for this exact request.")
                if self._member(row["engagement_id"], requester).role not in {"owner", "admin", "operator"}:
                    raise EngagementAccessDenied("Requester no longer has permission to submit this request.")
                try:
                    approver_membership = self._member(row["engagement_id"], row["designated_approver"])
                except EngagementAccessDenied as exc:
                    raise EngagementAccessDenied("Approver no longer has an authorized reviewer role.") from exc
                if approver_membership.role not in _REVIEW_ROLES:
                    raise EngagementAccessDenied("Approver no longer has an authorized reviewer role.")
                now = datetime.now(timezone.utc).isoformat()
                self._db.execute(
                    "UPDATE approvals SET status='consumed',decided_at=? WHERE approval_id=?",
                    (now, approval_id),
                )
                self._event(row["engagement_id"], requester, "approval.consumed", {
                    "approval_id": approval_id, "request_digest": request_digest,
                })
                self._db.commit()
            except Exception:
                if self._db.in_transaction:
                    self._db.rollback()
                raise
        return self.get_approval(approval_id)

    @staticmethod
    def _approval_from_row(row) -> ApprovalRequest:
        try:
            summary = json.loads(
                row["request_summary_json"],
                object_pairs_hook=EngagementStore._strict_object,
                parse_constant=EngagementStore._reject_json_constant,
            )
        except (TypeError, ValueError):
            raise EngagementConflict("Approval request summary is malformed.") from None
        if not isinstance(summary, dict) or sha256_digest(summary) != row["request_summary_digest"]:
            raise EngagementConflict("Approval request summary integrity check failed.")
        return ApprovalRequest(
            approval_id=row["approval_id"],
            engagement_id=row["engagement_id"],
            request_digest=row["request_digest"],
            requester=row["requester"],
            designated_approver=row["designated_approver"],
            status=row["status"],
            reason_digest=row["reason_digest"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            decided_at=row["decided_at"],
            decision_reason_digest=row["decision_reason_digest"],
            request_summary=summary,
        )

    @staticmethod
    def _strict_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate approval summary key.")
            result[key] = value
        return result

    @staticmethod
    def _reject_json_constant(_value):
        raise ValueError("Non-standard approval summary JSON constant.")

    def list_pending_approvals(
        self, approver: str, *, limit: int = 100,
    ) -> tuple[ApprovalRequest, ...]:
        approver = self._subject(approver)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Approval list limit must be between 1 and 100.")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            rows = self._db.execute(
                """SELECT a.* FROM approvals a
                   JOIN memberships m ON m.engagement_id=a.engagement_id
                   WHERE a.designated_approver=? AND a.status='pending'
                     AND a.expires_at>? AND m.subject=?
                     AND m.role IN ('reviewer','admin')
                   ORDER BY a.created_at,a.approval_id LIMIT ?""",
                (approver, now, approver, limit),
            ).fetchall()
        return tuple(self._approval_from_row(row) for row in rows)

    def get_approval(self, approval_id: str) -> ApprovalRequest:
        self._uuid(approval_id, "approval_id")
        row = self._db.execute("SELECT * FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()
        if row is None:
            raise EngagementNotFound(approval_id)
        return self._approval_from_row(row)

    def record_policy_event(self, engagement_id: str, actor: str, event_type: str, payload_digest: str) -> None:
        self._uuid(engagement_id, "engagement_id")
        self._digest(payload_digest)
        actor = self._subject(actor)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._member(engagement_id, actor)
                self._event(engagement_id, actor, event_type, {"payload_digest": payload_digest})
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise

    def backup_to(self, destination: str | Path) -> str:
        with self._lock:
            if self._encryption_key is not None:
                return backup_encrypted_database(
                    self._database_path, destination, source_key=self._encryption_key
                )
            return backup_sqlite_connection(
                self._db, destination, source_path=self._database_path
            )

    def close(self) -> None:
        self._db.close()
