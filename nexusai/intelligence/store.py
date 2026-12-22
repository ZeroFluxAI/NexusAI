"""Transactional SQLite persistence for findings and append-only lifecycle events.

The store persists caller-supplied findings and validated workflow events. It
does not run scanners, auto-close findings, approve remediation, or execute
changes against target systems.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from nexusai.core.encrypted_sqlite import backup_encrypted_database, connect_database
from nexusai.core.sqlite_security import (
    backup_sqlite_connection,
    prepare_private_sqlite_path,
)

from nexusai.intelligence.approvals import ApprovalEvent, ApprovalRecord, ApprovalStatus
from nexusai.intelligence.lifecycle import (
    FindingLifecycleEvent,
    FindingLifecycleSnapshot,
    FindingStatus,
    finding_fingerprint,
    replay_finding_lifecycle,
)


@dataclass(frozen=True, slots=True)
class FindingRecord:
    finding_id: str
    fingerprint: str
    asset_key: str
    weakness_key: str
    title: str
    status: FindingStatus
    evidence_ids: tuple[str, ...]
    created_at: str
    updated_at: str


def _json_tuple(values: tuple[str, ...]) -> str:
    if not isinstance(values, tuple) or not values or any(not isinstance(x, str) or not x.strip() for x in values):
        raise ValueError("evidence_ids must be a non-empty tuple of non-empty strings.")
    if len(set(values)) != len(values):
        raise ValueError("evidence_ids must not contain duplicates.")
    if len(values) > 10_000:
        raise ValueError("evidence_ids exceeds 10000 entries.")
    if any(len(x) > 128 for x in values):
        raise ValueError("Each evidence ID is limited to 128 characters.")
    return json.dumps(values, separators=(",", ":"), ensure_ascii=False)


def _record(row: sqlite3.Row) -> FindingRecord:
    try:
        evidence = json.loads(row["evidence_json"])
    except (TypeError, json.JSONDecodeError) as exc:
        raise RuntimeError("Stored finding evidence JSON is corrupt.") from exc
    if not isinstance(evidence, list) or any(not isinstance(x, str) for x in evidence):
        raise RuntimeError("Stored finding evidence JSON has an invalid shape.")
    return FindingRecord(
        finding_id=row["finding_id"],
        fingerprint=row["fingerprint"],
        asset_key=row["asset_key"],
        weakness_key=row["weakness_key"],
        title=row["title"],
        status=FindingStatus(row["status"]),
        evidence_ids=tuple(evidence),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


class SQLiteFindingStore:
    """Small local store with atomic event append and lifecycle replay."""

    SCHEMA_VERSION = 2

    def __init__(self, database: str | Path, *, timeout: float = 5.0, encryption_key: bytes | None = None) -> None:
        if not isinstance(database, (str, Path)) or not str(database).strip():
            raise ValueError("database must be a non-empty path.")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 60:
            raise ValueError("timeout must be between 0.1 and 60 seconds.")
        database_path = (
            ":memory:" if str(database) == ":memory:"
            else prepare_private_sqlite_path(database, encrypted=encryption_key is not None)
        )
        self._database_path = database_path
        self._lock = threading.RLock()
        self._encryption_key = encryption_key
        self._connection = connect_database(
            database_path, timeout=float(timeout), encryption_key=encryption_key,
            check_same_thread=False,
        )
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.execute("PRAGMA trusted_schema = OFF")
        self._connection.execute(f"PRAGMA busy_timeout = {int(timeout * 1000)}")
        if str(database) != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._connection.execute("PRAGMA synchronous = FULL")
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._connection.executescript("""
                CREATE TABLE IF NOT EXISTS schema_meta (
                    version INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL UNIQUE,
                    asset_key TEXT NOT NULL,
                    weakness_key TEXT NOT NULL,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS lifecycle_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                    from_status TEXT NOT NULL,
                    to_status TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    evidence_json TEXT NOT NULL
                );
            """)
            rows = self._connection.execute("SELECT version FROM schema_meta").fetchall()
            if len(rows) > 1:
                raise RuntimeError("Unsupported NexusAI finding-store schema version.")
            version = rows[0]["version"] if rows else self.SCHEMA_VERSION
            if version not in {1, self.SCHEMA_VERSION}:
                raise RuntimeError("Unsupported NexusAI finding-store schema version.")

            event_columns = {
                row["name"] for row in self._connection.execute(
                    "PRAGMA table_info(lifecycle_events)"
                ).fetchall()
            }
            if "sequence" not in event_columns:
                # v1 used event_id as the primary key and had no stable append order.
                # Preserve the existing row insertion order while upgrading.
                self._connection.executescript("""
                    BEGIN IMMEDIATE;
                    ALTER TABLE lifecycle_events RENAME TO lifecycle_events_legacy_v1;
                    CREATE TABLE lifecycle_events (
                        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id TEXT NOT NULL UNIQUE,
                        finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                        from_status TEXT NOT NULL,
                        to_status TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        occurred_at TEXT NOT NULL,
                        evidence_json TEXT NOT NULL
                    );
                    INSERT INTO lifecycle_events
                    (event_id,finding_id,from_status,to_status,actor,reason,occurred_at,evidence_json)
                    SELECT event_id,finding_id,from_status,to_status,actor,reason,occurred_at,evidence_json
                    FROM lifecycle_events_legacy_v1 ORDER BY rowid;
                    DROP TABLE lifecycle_events_legacy_v1;
                    COMMIT;
                """)

            self._connection.executescript("""
                CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
                CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_key);
                CREATE INDEX IF NOT EXISTS idx_events_finding_time
                    ON lifecycle_events(finding_id, sequence);
                CREATE TABLE IF NOT EXISTS approval_requests (
                    approval_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                    requester TEXT NOT NULL,
                    approver TEXT NOT NULL,
                    status TEXT NOT NULL,
                    request_reason TEXT NOT NULL,
                    requested_at TEXT NOT NULL,
                    decided_at TEXT,
                    decision_reason TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS approval_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    approval_id TEXT NOT NULL REFERENCES approval_requests(approval_id),
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    occurred_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_approval_finding
                    ON approval_requests(finding_id, status);
                CREATE INDEX IF NOT EXISTS idx_approval_events
                    ON approval_events(approval_id, sequence);
            """)
            if not rows:
                self._connection.execute(
                    "INSERT INTO schema_meta(version) VALUES (?)", (self.SCHEMA_VERSION,)
                )
            elif version == 1:
                self._connection.execute(
                    "UPDATE schema_meta SET version = ?", (self.SCHEMA_VERSION,)
                )

    @staticmethod
    def _validate_timestamp(value: str, field: str) -> datetime:
        if not isinstance(value, str) or not value.strip() or len(value) > 64:
            raise ValueError(f"{field} must be a non-empty ISO-8601 timestamp.")
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"{field} must be a valid ISO-8601 timestamp.") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError(f"{field} must include a timezone offset.")
        return parsed

    @staticmethod
    def _approval_record(row: sqlite3.Row) -> ApprovalRecord:
        return ApprovalRecord(
            approval_id=row["approval_id"], finding_id=row["finding_id"],
            requester=row["requester"], approver=row["approver"],
            status=ApprovalStatus(row["status"]), request_reason=row["request_reason"],
            requested_at=row["requested_at"], decided_at=row["decided_at"],
            decision_reason=row["decision_reason"],
        )

    @staticmethod
    def _approval_event(row: sqlite3.Row) -> ApprovalEvent:
        return ApprovalEvent(
            event_id=row["event_id"], approval_id=row["approval_id"],
            action=row["action"], actor=row["actor"], reason=row["reason"],
            occurred_at=row["occurred_at"],
        )

    def create_approval_request(
        self, *, approval_id: str, event_id: str, finding_id: str,
        requester: str, approver: str, reason: str, requested_at: str,
    ) -> ApprovalRecord:
        for field, value, limit in (
            ("approval_id", approval_id, 128), ("event_id", event_id, 128),
            ("finding_id", finding_id, 128), ("requester", requester, 128),
            ("approver", approver, 128), ("reason", reason, 1000),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{field} must be a non-empty string up to {limit} characters.")
        if any(ord(char) < 32 for value in (approval_id, event_id, finding_id, requester, approver, reason) for char in value):
            raise ValueError("Approval text fields must not contain control characters.")
        requester = requester.strip()
        approver = approver.strip()
        if requester.casefold() == approver.casefold():
            raise ValueError("Requester and approver must be different people (four-eyes rule).")
        self._validate_timestamp(requested_at, "requested_at")
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                if self._connection.execute(
                    "SELECT 1 FROM findings WHERE finding_id=?", (finding_id,)
                ).fetchone() is None:
                    raise ValueError("Finding does not exist.")
                self._connection.execute(
                    """INSERT INTO approval_requests
                    (approval_id,finding_id,requester,approver,status,request_reason,requested_at)
                    VALUES (?,?,?,?,?,?,?)""",
                    (approval_id, finding_id, requester, approver,
                     ApprovalStatus.PENDING.value, reason, requested_at),
                )
                self._connection.execute(
                    """INSERT INTO approval_events
                    (event_id,approval_id,action,actor,reason,occurred_at)
                    VALUES (?,?,?,?,?,?)""",
                    (event_id, approval_id, "requested", requester, reason, requested_at),
                )
                self._connection.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise ValueError("Approval or audit event ID already exists.") from exc
            except Exception:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise
        record = self.get_approval_request(approval_id)
        assert record is not None
        return record

    def get_approval_request(self, approval_id: str) -> ApprovalRecord | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM approval_requests WHERE approval_id=?", (approval_id,)
            ).fetchone()
        return None if row is None else self._approval_record(row)

    def list_approval_events(self, approval_id: str) -> tuple[ApprovalEvent, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM approval_events WHERE approval_id=? ORDER BY sequence",
                (approval_id,),
            ).fetchall()
        return tuple(self._approval_event(row) for row in rows)

    def decide_approval(
        self, *, approval_id: str, event_id: str, actor: str,
        decision: ApprovalStatus, reason: str, occurred_at: str,
    ) -> ApprovalRecord:
        if not isinstance(decision, ApprovalStatus) or decision not in {ApprovalStatus.APPROVED, ApprovalStatus.REJECTED}:
            raise ValueError("Decision must be an ApprovalStatus of approved or rejected.")
        for field, value, limit in (
            ("approval_id", approval_id, 128), ("event_id", event_id, 128),
            ("actor", actor, 128), ("reason", reason, 1000),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{field} must be a non-empty string up to {limit} characters.")
        if any(ord(char) < 32 for value in (approval_id, event_id, actor, reason) for char in value):
            raise ValueError("Approval decision text fields must not contain control characters.")
        decision_time = self._validate_timestamp(occurred_at, "occurred_at")
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                row = self._connection.execute(
                    "SELECT * FROM approval_requests WHERE approval_id=?", (approval_id,)
                ).fetchone()
                if row is None:
                    raise ValueError("Approval request does not exist.")
                if row["status"] != ApprovalStatus.PENDING.value:
                    raise ValueError("Only pending approval requests can be decided.")
                if row["approver"].casefold() != actor.strip().casefold():
                    raise ValueError("Only the designated approver may decide this request.")
                requested_time = self._validate_timestamp(row["requested_at"], "requested_at")
                if decision_time < requested_time:
                    raise ValueError("Decision timestamp cannot precede the request.")
                self._connection.execute(
                    """INSERT INTO approval_events
                    (event_id,approval_id,action,actor,reason,occurred_at)
                    VALUES (?,?,?,?,?,?)""",
                    (event_id, approval_id, decision.value, actor, reason, occurred_at),
                )
                self._connection.execute(
                    """UPDATE approval_requests SET status=?,decided_at=?,decision_reason=?
                    WHERE approval_id=?""",
                    (decision.value, occurred_at, reason, approval_id),
                )
                self._connection.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise ValueError("Approval audit event ID already exists.") from exc
            except Exception:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise
        record = self.get_approval_request(approval_id)
        assert record is not None
        return record

    def cancel_approval_request(
        self, *, approval_id: str, event_id: str, actor: str,
        reason: str, occurred_at: str,
    ) -> ApprovalRecord:
        for field, value, limit in (
            ("approval_id", approval_id, 128), ("event_id", event_id, 128),
            ("actor", actor, 128), ("reason", reason, 1000),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{field} must be a non-empty string up to {limit} characters.")
        if any(ord(char) < 32 for value in (approval_id, event_id, actor, reason) for char in value):
            raise ValueError("Approval cancellation text fields must not contain control characters.")
        self._validate_timestamp(occurred_at, "occurred_at")
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                row = self._connection.execute(
                    "SELECT * FROM approval_requests WHERE approval_id=?", (approval_id,)
                ).fetchone()
                if row is None:
                    raise ValueError("Approval request does not exist.")
                if row["status"] != ApprovalStatus.PENDING.value:
                    raise ValueError("Only pending approval requests can be cancelled.")
                if row["requester"].casefold() != actor.strip().casefold():
                    raise ValueError("Only the requester may cancel this approval request.")
                requested_time = self._validate_timestamp(row["requested_at"], "requested_at")
                if self._validate_timestamp(occurred_at, "occurred_at") < requested_time:
                    raise ValueError("Cancellation timestamp cannot precede the request.")
                self._connection.execute(
                    """INSERT INTO approval_events
                    (event_id,approval_id,action,actor,reason,occurred_at)
                    VALUES (?,?,?,?,?,?)""",
                    (event_id, approval_id, ApprovalStatus.CANCELLED.value, actor, reason, occurred_at),
                )
                self._connection.execute(
                    """UPDATE approval_requests SET status=?,decided_at=?,decision_reason=?
                    WHERE approval_id=?""",
                    (ApprovalStatus.CANCELLED.value, occurred_at, reason, approval_id),
                )
                self._connection.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise ValueError("Approval audit event ID already exists.") from exc
            except Exception:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise
        record = self.get_approval_request(approval_id)
        assert record is not None
        return record

    def backup_to(self, destination: str | Path) -> str:
        """Write an atomic, integrity-checked snapshot of this store."""
        with self._lock:
            if self._encryption_key is not None:
                return backup_encrypted_database(
                    self._database_path, destination, source_key=self._encryption_key
                )
            return backup_sqlite_connection(
                self._connection, destination, source_path=self._database_path
            )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> SQLiteFindingStore:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def create_finding(
        self, *, finding_id: str, asset_key: str, weakness_key: str,
        title: str, occurred_at: str, evidence_ids: tuple[str, ...],
    ) -> FindingRecord:
        for field, value, limit in (
            ("finding_id", finding_id, 128), ("asset_key", asset_key, 512),
            ("weakness_key", weakness_key, 256), ("title", title, 300),
            ("occurred_at", occurred_at, 64),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{field} must be a non-empty string up to {limit} characters.")
        if any(ord(c) < 32 for v in (finding_id, asset_key, weakness_key, title) for c in v):
            raise ValueError("Finding text fields must not contain control characters.")
        try:
            timestamp = datetime.fromisoformat(occurred_at.strip().replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("occurred_at must be a valid ISO-8601 timestamp.") from exc
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone offset.")
        evidence_json = _json_tuple(evidence_ids)
        fingerprint = finding_fingerprint(asset_key, weakness_key)
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                self._connection.execute(
                    """INSERT INTO findings
                    (finding_id,fingerprint,asset_key,weakness_key,title,status,evidence_json,created_at,updated_at)
                    VALUES (?,?,?,?,?,?,?,?,?)""",
                    (finding_id, fingerprint, asset_key, weakness_key, title,
                     FindingStatus.OBSERVED.value, evidence_json, occurred_at, occurred_at),
                )
                self._connection.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                self._connection.execute("ROLLBACK")
                raise ValueError("Finding ID or asset/weakness fingerprint already exists.") from exc
            except Exception:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise
        record = self.get_finding(finding_id)
        assert record is not None
        return record

    def get_finding(self, finding_id: str) -> FindingRecord | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        return None if row is None else _record(row)

    def get_finding_by_fingerprint(self, fingerprint: str) -> FindingRecord | None:
        if not isinstance(fingerprint, str) or not fingerprint.strip():
            raise ValueError("fingerprint must be a non-empty string.")
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM findings WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
        return None if row is None else _record(row)

    def append_evidence(
        self, finding_id: str, evidence_ids: tuple[str, ...]
    ) -> FindingRecord:
        """Append new evidence references without deleting or changing lifecycle state."""
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("finding_id must be a non-empty string.")
        additions = json.loads(_json_tuple(evidence_ids))
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                row = self._connection.execute(
                    "SELECT evidence_json FROM findings WHERE finding_id = ?",
                    (finding_id,),
                ).fetchone()
                if row is None:
                    raise ValueError("Finding does not exist.")
                try:
                    existing = json.loads(row["evidence_json"])
                except (TypeError, json.JSONDecodeError) as exc:
                    raise RuntimeError("Stored finding evidence JSON is corrupt.") from exc
                if not isinstance(existing, list) or any(not isinstance(x, str) for x in existing):
                    raise RuntimeError("Stored finding evidence JSON has an invalid shape.")
                merged = list(dict.fromkeys(existing + additions))
                if len(merged) > 10_000:
                    raise ValueError("Finding evidence exceeds 10000 unique references.")
                self._connection.execute(
                    "UPDATE findings SET evidence_json = ? WHERE finding_id = ?",
                    (json.dumps(merged, separators=(",", ":"), ensure_ascii=False), finding_id),
                )
                self._connection.execute("COMMIT")
            except Exception:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise
        record = self.get_finding(finding_id)
        assert record is not None
        return record

    def list_findings(self, *, status: FindingStatus | None = None, limit: int = 100) -> tuple[FindingRecord, ...]:
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise ValueError("limit must be an integer from 1 to 10000.")
        if status is not None and not isinstance(status, FindingStatus):
            raise TypeError("status must be a FindingStatus or None.")
        with self._lock:
            if status is None:
                rows = self._connection.execute(
                    "SELECT * FROM findings ORDER BY created_at,finding_id LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = self._connection.execute(
                    "SELECT * FROM findings WHERE status=? ORDER BY created_at,finding_id LIMIT ?",
                    (status.value, limit),
                ).fetchall()
        return tuple(_record(row) for row in rows)

    def append_lifecycle_event(self, event: FindingLifecycleEvent) -> FindingLifecycleSnapshot:
        if not isinstance(event, FindingLifecycleEvent):
            raise TypeError("event must be a FindingLifecycleEvent.")
        evidence_json = _json_tuple(event.evidence_ids)
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                row = self._connection.execute(
                    "SELECT status FROM findings WHERE finding_id=?", (event.finding_id,)
                ).fetchone()
                if row is None:
                    raise ValueError("Finding does not exist.")
                current = FindingStatus(row["status"])
                if event.from_status is not current:
                    raise ValueError("Event from_status does not match the stored finding status.")
                existing_rows = self._connection.execute(
                    """SELECT event_id,finding_id,from_status,to_status,actor,reason,occurred_at,evidence_json
                    FROM lifecycle_events WHERE finding_id=? ORDER BY sequence""",
                    (event.finding_id,),
                ).fetchall()
                events = tuple(self._decode_event(item) for item in existing_rows) + (event,)
                snapshot = replay_finding_lifecycle(event.finding_id, events)
                self._connection.execute(
                    """INSERT INTO lifecycle_events
                    (event_id,finding_id,from_status,to_status,actor,reason,occurred_at,evidence_json)
                    VALUES (?,?,?,?,?,?,?,?)""",
                    (event.event_id, event.finding_id, event.from_status.value,
                     event.to_status.value, event.actor, event.reason, event.occurred_at, evidence_json),
                )
                self._connection.execute(
                    "UPDATE findings SET status=?,updated_at=? WHERE finding_id=?",
                    (snapshot.status.value, event.occurred_at, event.finding_id),
                )
                self._connection.execute("COMMIT")
                return snapshot
            except sqlite3.IntegrityError as exc:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise ValueError("Lifecycle event ID already exists or references an invalid finding.") from exc
            except Exception:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise

    @staticmethod
    def _decode_event(row: sqlite3.Row) -> FindingLifecycleEvent:
        try:
            evidence = json.loads(row["evidence_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise RuntimeError("Stored lifecycle evidence JSON is corrupt.") from exc
        if not isinstance(evidence, list):
            raise RuntimeError("Stored lifecycle evidence JSON is not a list.")
        return FindingLifecycleEvent(
            event_id=row["event_id"], finding_id=row["finding_id"],
            from_status=FindingStatus(row["from_status"]),
            to_status=FindingStatus(row["to_status"]), actor=row["actor"],
            reason=row["reason"], occurred_at=row["occurred_at"],
            evidence_ids=tuple(evidence),
        )

    def lifecycle_snapshot(self, finding_id: str) -> FindingLifecycleSnapshot:
        with self._lock:
            row = self._connection.execute(
                "SELECT status FROM findings WHERE finding_id=?", (finding_id,)
            ).fetchone()
            if row is None:
                raise ValueError("Finding does not exist.")
            events_rows = self._connection.execute(
                """SELECT event_id,finding_id,from_status,to_status,actor,reason,occurred_at,evidence_json
                FROM lifecycle_events WHERE finding_id=? ORDER BY sequence""",
                (finding_id,),
            ).fetchall()
        events = tuple(self._decode_event(item) for item in events_rows)
        snapshot = replay_finding_lifecycle(finding_id, events)
        if snapshot.status is not FindingStatus(row["status"]):
            raise RuntimeError("Stored finding status does not match its lifecycle event history.")
        return snapshot
