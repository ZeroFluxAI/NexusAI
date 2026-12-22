"""Append-only, hash-chained in-memory audit ledger.

This is a development primitive, not durable tamper-proof storage. Production
must persist events transactionally to an access-controlled append-only store.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import RLock

from nexusai.core.digests import canonical_json_bytes


@dataclass(frozen=True, slots=True)
class AuditRecord:
    event_id: str
    schema_version: int
    engagement_id: str
    event_type: str
    actor: str
    occurred_at: str
    correlation_id: str
    payload_digest: str
    previous_event_digest: str | None
    event_digest: str


class AuditLedger:
    """Thread-safe hash chain; records digests and metadata, never raw payloads."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []
        self._lock = RLock()

    @staticmethod
    def _event_digest(fields: dict) -> str:
        return hashlib.sha256(canonical_json_bytes(fields)).hexdigest()

    def append(
        self,
        *,
        engagement_id: str,
        event_type: str,
        actor: str,
        correlation_id: str,
        payload_digest: str,
    ) -> AuditRecord:
        if not all(isinstance(value, str) and value.strip() for value in (
            engagement_id, event_type, actor, correlation_id, payload_digest
        )):
            raise ValueError("Audit event fields must be non-empty strings.")
        if len(payload_digest) != 64:
            raise ValueError("payload_digest must be a SHA-256 hex digest.")
        try:
            int(payload_digest, 16)
        except ValueError as exc:
            raise ValueError("payload_digest is malformed.") from exc

        with self._lock:
            previous = self._records[-1].event_digest if self._records else None
            fields = {
                "event_id": str(uuid.uuid4()),
                "schema_version": 1,
                "engagement_id": engagement_id,
                "event_type": event_type,
                "actor": actor,
                "occurred_at": datetime.now(timezone.utc).isoformat(),
                "correlation_id": correlation_id,
                "payload_digest": payload_digest,
                "previous_event_digest": previous,
            }
            record = AuditRecord(**fields, event_digest=self._event_digest(fields))
            self._records.append(record)
            return record

    def record_policy_decision(
        self,
        engagement_id: str,
        actor: str,
        reason_code: str,
        request_digest: str,
    ) -> AuditRecord:
        return self.append(
            engagement_id=engagement_id,
            event_type=f"policy.decision.{reason_code.lower()}",
            actor=actor,
            correlation_id=request_digest,
            payload_digest=request_digest,
        )

    def record_evidence_event(
        self,
        engagement_id: str,
        actor: str,
        event_type: str,
        payload_digest: str,
    ) -> AuditRecord:
        return self.append(
            engagement_id=engagement_id,
            event_type=event_type,
            actor=actor,
            correlation_id=payload_digest,
            payload_digest=payload_digest,
        )

    def snapshot(self) -> tuple[AuditRecord, ...]:
        with self._lock:
            return tuple(self._records)

    def verify(self) -> bool:
        with self._lock:
            previous = None
            for record in self._records:
                fields = {
                    "event_id": record.event_id,
                    "schema_version": record.schema_version,
                    "engagement_id": record.engagement_id,
                    "event_type": record.event_type,
                    "actor": record.actor,
                    "occurred_at": record.occurred_at,
                    "correlation_id": record.correlation_id,
                    "payload_digest": record.payload_digest,
                    "previous_event_digest": previous,
                }
                if record.previous_event_digest != previous:
                    return False
                if self._event_digest(fields) != record.event_digest:
                    return False
                previous = record.event_digest
            return True


class SQLiteAuditLedger:
    """Transactional durable ledger over a caller-owned SQLite/SQLCipher connection.

    Production callers must supply a SQLCipher connection opened with the
    deployment's encrypted metadata key. The class never stores key material.
    """

    def __init__(self, connection) -> None:
        if not callable(getattr(connection, "execute", None)):
            raise TypeError("connection must be a SQLite-compatible connection.")
        self._connection = connection
        self._lock = RLock()
        self._connection.execute("""
            CREATE TABLE IF NOT EXISTS nexus_audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                schema_version INTEGER NOT NULL,
                engagement_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                correlation_id TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                previous_event_digest TEXT,
                event_digest TEXT NOT NULL UNIQUE
            )
        """)

    @staticmethod
    def _validate_fields(
        engagement_id: str, event_type: str, actor: str,
        correlation_id: str, payload_digest: str,
    ) -> None:
        for name, value, limit in (
            ("engagement_id", engagement_id, 128),
            ("event_type", event_type, 128),
            ("actor", actor, 128),
            ("correlation_id", correlation_id, 128),
            ("payload_digest", payload_digest, 64),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{name} must be a non-empty string up to {limit} characters.")
        if len(payload_digest) != 64:
            raise ValueError("payload_digest must be a SHA-256 hex digest.")
        try:
            int(payload_digest, 16)
        except ValueError as exc:
            raise ValueError("payload_digest is malformed.") from exc

    def append(
        self, *, engagement_id: str, event_type: str, actor: str,
        correlation_id: str, payload_digest: str,
    ) -> AuditRecord:
        self._validate_fields(
            engagement_id, event_type, actor, correlation_id, payload_digest
        )
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT event_digest FROM nexus_audit_events "
                    "ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                previous = row[0] if row is not None else None
                fields = {
                    "event_id": str(uuid.uuid4()),
                    "schema_version": 1,
                    "engagement_id": engagement_id,
                    "event_type": event_type,
                    "actor": actor,
                    "occurred_at": datetime.now(timezone.utc).isoformat(),
                    "correlation_id": correlation_id,
                    "payload_digest": payload_digest.lower(),
                    "previous_event_digest": previous,
                }
                record = AuditRecord(
                    **fields, event_digest=AuditLedger._event_digest(fields)
                )
                self._connection.execute(
                    "INSERT INTO nexus_audit_events (event_id,schema_version,"
                    "engagement_id,event_type,actor,occurred_at,correlation_id,"
                    "payload_digest,previous_event_digest,event_digest) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        record.event_id, record.schema_version, record.engagement_id,
                        record.event_type, record.actor, record.occurred_at,
                        record.correlation_id, record.payload_digest,
                        record.previous_event_digest, record.event_digest,
                    ),
                )
                self._connection.commit()
                return record
            except Exception:
                self._connection.rollback()
                raise

    def record_policy_decision(
        self, engagement_id: str, actor: str, reason_code: str, request_digest: str
    ) -> AuditRecord:
        if not isinstance(reason_code, str) or not reason_code.strip() or len(reason_code) > 64:
            raise ValueError("reason_code must be a bounded non-empty string.")
        return self.append(
            engagement_id=engagement_id,
            event_type=f"policy.decision.{reason_code.lower()}",
            actor=actor, correlation_id=request_digest, payload_digest=request_digest,
        )

    def record_evidence_event(
        self, engagement_id: str, actor: str, event_type: str, payload_digest: str
    ) -> AuditRecord:
        return self.append(
            engagement_id=engagement_id, event_type=event_type, actor=actor,
            correlation_id=payload_digest, payload_digest=payload_digest,
        )

    def snapshot(self) -> tuple[AuditRecord, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT event_id,schema_version,engagement_id,event_type,actor,"
                "occurred_at,correlation_id,payload_digest,previous_event_digest,"
                "event_digest FROM nexus_audit_events ORDER BY sequence"
            ).fetchall()
            return tuple(AuditRecord(*tuple(row)) for row in rows)

    def verify(self) -> bool:
        with self._lock:
            previous = None
            for record in self.snapshot():
                fields = {
                    "event_id": record.event_id,
                    "schema_version": record.schema_version,
                    "engagement_id": record.engagement_id,
                    "event_type": record.event_type,
                    "actor": record.actor,
                    "occurred_at": record.occurred_at,
                    "correlation_id": record.correlation_id,
                    "payload_digest": record.payload_digest,
                    "previous_event_digest": previous,
                }
                if record.previous_event_digest != previous:
                    return False
                if AuditLedger._event_digest(fields) != record.event_digest:
                    return False
                previous = record.event_digest
            return True
