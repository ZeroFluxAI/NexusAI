"""Untrusted observation ingestion bound to completed jobs and evidence."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Callable

from nexusai.core.digests import sha256_digest
from nexusai.core.models import CapabilityDescriptor, JobStatus
from nexusai.evidence.service import EvidenceKind, EvidenceService, RedactionState


@dataclass(frozen=True, slots=True)
class ObservationRecord:
    observation_id: str
    engagement_id: str
    job_id: str
    source: str
    adapter_version: str
    observed_at: str
    kind: str
    payload_digest: str
    trust_level: str
    evidence_ids: tuple[str, ...]


class ObservationCatalog:
    """SQLite metadata index; raw observation bytes remain in EvidenceService."""

    def __init__(self, database_path: str | Path) -> None:
        path = str(database_path)
        if not path:
            raise ValueError("database_path must not be empty.")
        if path != ":memory:":
            path = str(Path(path).expanduser())
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(
            path, timeout=5.0, isolation_level=None, check_same_thread=False
        )
        self._db.row_factory = sqlite3.Row
        self._lock = RLock()
        with self._lock:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.execute("PRAGMA busy_timeout = 5000")
            self._db.execute("PRAGMA synchronous = FULL")
            if path != ":memory:":
                self._db.execute("PRAGMA journal_mode = WAL")
            version = self._db.execute("PRAGMA user_version").fetchone()[0]
            if version > 1:
                raise RuntimeError("Observation catalog schema is newer than this application.")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS observations (
                    observation_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    adapter_version TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    payload_digest TEXT NOT NULL CHECK(length(payload_digest) = 64),
                    trust_level TEXT NOT NULL CHECK(trust_level = 'tool_reported'),
                    evidence_ids_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_observations_job
                ON observations(job_id, observed_at);
            """)
            self._db.execute("PRAGMA user_version = 1")

    @staticmethod
    def _record(row: sqlite3.Row) -> ObservationRecord:
        return ObservationRecord(
            observation_id=row["observation_id"],
            engagement_id=row["engagement_id"],
            job_id=row["job_id"],
            source=row["source"],
            adapter_version=row["adapter_version"],
            observed_at=row["observed_at"],
            kind=row["kind"],
            payload_digest=row["payload_digest"],
            trust_level=row["trust_level"],
            evidence_ids=tuple(json.loads(row["evidence_ids_json"])),
        )

    def register(self, record: ObservationRecord) -> ObservationRecord:
        for field, value in (
            ("observation_id", record.observation_id),
            ("engagement_id", record.engagement_id),
            ("job_id", record.job_id),
        ):
            if str(uuid.UUID(value)) != value:
                raise ValueError(f"{field} must be a canonical UUID.")
        if record.trust_level != "tool_reported":
            raise ValueError("Imported observations must remain tool_reported.")
        if not record.source.strip() or not record.adapter_version.strip() or not record.kind.strip():
            raise ValueError("Observation source, version, and kind are required.")
        if not re.fullmatch(r"[a-f0-9]{64}", record.payload_digest):
            raise ValueError("payload_digest must be a lowercase SHA-256 digest.")
        if not record.evidence_ids:
            raise ValueError("Every observation must reference raw evidence.")
        evidence_ids = tuple(str(uuid.UUID(item)) for item in record.evidence_ids)
        if evidence_ids != record.evidence_ids or len(set(evidence_ids)) != len(evidence_ids):
            raise ValueError("Evidence IDs must be unique canonical UUIDs.")
        timestamp = datetime.fromisoformat(record.observed_at)
        if timestamp.tzinfo is None:
            raise ValueError("observed_at must include a timezone.")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    """INSERT INTO observations (
                        observation_id, engagement_id, job_id, source,
                        adapter_version, observed_at, kind, payload_digest,
                        trust_level, evidence_ids_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        record.observation_id, record.engagement_id, record.job_id,
                        record.source, record.adapter_version, record.observed_at,
                        record.kind, record.payload_digest, record.trust_level,
                        json.dumps(list(record.evidence_ids), separators=(",", ":")),
                    ),
                )
                self._db.execute("COMMIT")
                return record
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def _rollback_uncommitted(self, observation_id: str) -> None:
        with self._lock:
            self._db.execute(
                "DELETE FROM observations WHERE observation_id=?", (observation_id,)
            )

    def get(self, observation_id: str) -> ObservationRecord:
        observation_id = str(uuid.UUID(observation_id))
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM observations WHERE observation_id=?",
                (observation_id,),
            ).fetchone()
        if row is None:
            raise KeyError(observation_id)
        return self._record(row)

    def list_for_job(self, job_id: str) -> tuple[ObservationRecord, ...]:
        job_id = str(uuid.UUID(job_id))
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM observations WHERE job_id=? ORDER BY observed_at, observation_id",
                (job_id,),
            ).fetchall()
        return tuple(self._record(row) for row in rows)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "ObservationCatalog":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


class ObservationService:
    """Accept attributable tool output without treating it as validated truth."""

    _INGESTIBLE_STATES = {
        JobStatus.SUCCEEDED,
        JobStatus.FAILED,
        JobStatus.CANCELLED,
        JobStatus.TIMED_OUT,
    }

    def __init__(
        self,
        catalog: ObservationCatalog,
        evidence_service: EvidenceService,
        *,
        job_lookup: Callable[[str], object],
        capability_lookup: Callable[[str], CapabilityDescriptor],
        audit_recorder: Callable[[str, str, str, str], object],
        max_bytes: int = 10_485_760,
    ) -> None:
        for name, callback in (
            ("job_lookup", job_lookup),
            ("capability_lookup", capability_lookup),
            ("audit_recorder", audit_recorder),
        ):
            if not callable(callback):
                raise TypeError(f"{name} must be callable.")
        if type(max_bytes) is not int or not 1 <= max_bytes <= 1_073_741_824:
            raise ValueError("max_bytes must be between 1 and 1 GiB.")
        self._catalog = catalog
        self._evidence = evidence_service
        self._job_lookup = job_lookup
        self._capability_lookup = capability_lookup
        self._audit = audit_recorder
        self._max_bytes = max_bytes

    @property
    def evidence_service(self) -> EvidenceService:
        """Expose the exact evidence service used for provenance checks."""
        return self._evidence

    def ingest_evidence(
        self,
        *,
        evidence_id: str,
        job_id: str,
        adapter_id: str,
        adapter_version: str,
        kind: str,
        actor: str,
    ) -> ObservationRecord:
        """Link already-captured output evidence to a completed tool observation."""
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required.")
        if not isinstance(adapter_id, str) or not adapter_id.strip():
            raise ValueError("adapter_id is required.")
        if not isinstance(adapter_version, str) or not adapter_version.strip():
            raise ValueError("adapter_version is required.")
        if not isinstance(kind, str) or not kind.strip() or len(kind) > 128:
            raise ValueError("Observation kind must be 1-128 characters.")
        job_id = str(uuid.UUID(job_id))
        job = self._job_lookup(job_id)
        if job.status not in self._INGESTIBLE_STATES:
            raise ValueError("Observations can only be linked to completed jobs.")
        capability = self._capability_lookup(job.capability_id)
        if (
            capability.capability_id != job.capability_id
            or capability.adapter_id != adapter_id
            or capability.adapter_version != adapter_version
            or job.adapter_id != adapter_id
            or job.adapter_version != adapter_version
        ):
            raise ValueError("Adapter identity/version does not match the completed job capability.")
        evidence = self._evidence.get_ref(evidence_id, actor=actor)
        if (
            evidence.engagement_id != job.engagement_id
            or evidence.source_job_id != job.job_id
            or evidence.kind != EvidenceKind.SCANNER_REPORT
            or evidence.redaction_state != RedactionState.NOT_REVIEWED
        ):
            raise ValueError("Evidence must be an unreviewed scanner report from this exact job and engagement.")
        record = ObservationRecord(
            observation_id=str(uuid.uuid4()),
            engagement_id=job.engagement_id,
            job_id=job.job_id,
            source=adapter_id,
            adapter_version=adapter_version,
            observed_at=datetime.now(timezone.utc).isoformat(),
            kind=kind,
            payload_digest=evidence.sha256,
            trust_level="tool_reported",
            evidence_ids=(evidence.evidence_id,),
        )
        try:
            registered = self._catalog.register(record)
            try:
                self._audit(
                    job.engagement_id, actor, "observation.linked_to_evidence",
                    evidence.sha256,
                )
            except Exception:
                self._catalog._rollback_uncommitted(record.observation_id)
                raise
            return registered
        except Exception:
            raise

    def ingest(
        self,
        payload: bytes,
        *,
        job_id: str,
        adapter_id: str,
        adapter_version: str,
        kind: str,
        media_type: str,
        actor: str,
    ) -> ObservationRecord:
        if not isinstance(payload, bytes):
            raise TypeError("Observation payload must be bytes.")
        if len(payload) > self._max_bytes:
            raise ValueError("Observation payload exceeds the configured size limit.")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required.")
        if not isinstance(adapter_id, str) or not adapter_id.strip():
            raise ValueError("adapter_id is required.")
        if not isinstance(adapter_version, str) or not adapter_version.strip():
            raise ValueError("adapter_version is required.")
        if not isinstance(kind, str) or not kind.strip() or len(kind) > 128:
            raise ValueError("Observation kind must be 1-128 characters.")
        job_id = str(uuid.UUID(job_id))
        job = self._job_lookup(job_id)
        if job.status not in self._INGESTIBLE_STATES:
            raise ValueError("Observations can only be ingested for completed jobs.")
        capability = self._capability_lookup(job.capability_id)
        if (
            capability.capability_id != job.capability_id
            or capability.adapter_id != adapter_id
            or capability.adapter_version != adapter_version
        ):
            raise ValueError("Adapter identity/version does not match the job capability.")
        digest = hashlib.sha256(payload).hexdigest()
        evidence = self._evidence.capture(
            payload,
            engagement_id=job.engagement_id,
            source_job_id=job.job_id,
            kind=EvidenceKind.SCANNER_REPORT,
            media_type=media_type,
            created_by=actor,
            redaction_state=RedactionState.NOT_REVIEWED,
        )
        record = ObservationRecord(
            observation_id=str(uuid.uuid4()),
            engagement_id=job.engagement_id,
            job_id=job.job_id,
            source=adapter_id,
            adapter_version=adapter_version,
            observed_at=datetime.now(timezone.utc).isoformat(),
            kind=kind,
            payload_digest=digest,
            trust_level="tool_reported",
            evidence_ids=(evidence.evidence_id,),
        )
        try:
            registered = self._catalog.register(record)
            try:
                self._audit(
                    job.engagement_id, actor, "observation.ingested", digest
                )
            except Exception:
                self._catalog._rollback_uncommitted(record.observation_id)
                raise
            return registered
        except Exception:
            # The raw evidence remains in the evidence catalog as a separately
            # auditable artifact even if observation metadata registration fails.
            raise
