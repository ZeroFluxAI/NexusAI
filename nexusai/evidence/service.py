"""Evidence metadata catalog and protected blob-store boundary.

The core deliberately ships no plaintext filesystem blob backend. Deployments
must inject a storage implementation with encryption-at-rest, access controls,
retention, and backup protections.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from threading import RLock
from typing import Callable, Protocol

from nexusai.core.digests import sha256_digest
from nexusai.core.encrypted_sqlite import backup_encrypted_database, connect_database
from nexusai.core.sqlite_security import (
    backup_sqlite_connection,
    prepare_private_sqlite_path,
)


class EvidenceKind(StrEnum):
    HTTP_EXCHANGE = "http_exchange"
    SCREENSHOT = "screenshot"
    LOG = "log"
    FILE = "file"
    SCANNER_REPORT = "scanner_report"
    MANUAL_NOTE = "manual_note"
    OTHER = "other"


class RedactionState(StrEnum):
    NOT_REVIEWED = "not_reviewed"
    REDACTED = "redacted"
    NOT_REQUIRED = "not_required"


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    evidence_id: str
    engagement_id: str
    kind: EvidenceKind
    storage_ref: str
    sha256: str
    size_bytes: int
    collected_at: str
    source_job_id: str
    redaction_state: RedactionState
    media_type: str
    parent_evidence_id: str | None = None


class BlobStore(Protocol):
    """Backend must encrypt at rest and return opaque, non-path references."""

    encrypted_at_rest: bool
    access_controlled: bool

    def put(self, content: bytes, *, media_type: str) -> str:
        """Store bytes and return an opaque reference."""

    def get(self, storage_ref: str) -> bytes:
        """Retrieve bytes for an opaque reference."""

    def delete(self, storage_ref: str) -> None:
        """Delete an unreferenced blob during rollback or retention cleanup."""


class EvidenceNotFound(KeyError):
    """Raised when evidence metadata does not exist."""


class EvidenceAccessDenied(PermissionError):
    """Raised when evidence has not passed its required review state."""


class EvidenceIntegrityError(ValueError):
    """Raised when stored bytes do not match their immutable metadata."""


class EvidenceCatalog:
    """SQLite metadata catalog; evidence bytes live in a separate blob backend."""

    def __init__(self, database_path: str | Path, *, encryption_key: bytes | None = None) -> None:
        path = str(database_path)
        if not path:
            raise ValueError("database_path must not be empty.")
        if path != ":memory:":
            expanded = Path(path).expanduser()
            expanded.parent.mkdir(parents=True, exist_ok=True)
            path = prepare_private_sqlite_path(expanded, encrypted=encryption_key is not None)
        self._database_path = path
        self._encryption_key = encryption_key
        self._db = connect_database(
            path, timeout=5.0, encryption_key=encryption_key, check_same_thread=False
        )
        self._lock = RLock()
        with self._lock:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.execute("PRAGMA trusted_schema = OFF")
            self._db.execute("PRAGMA busy_timeout = 5000")
            self._db.execute("PRAGMA synchronous = FULL")
            if path != ":memory:":
                self._db.execute("PRAGMA journal_mode = WAL")
            version = self._db.execute("PRAGMA user_version").fetchone()[0]
            if version > 1:
                raise RuntimeError("Evidence catalog schema is newer than this application.")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS evidence (
                    evidence_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    storage_ref TEXT NOT NULL UNIQUE,
                    sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
                    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
                    collected_at TEXT NOT NULL,
                    source_job_id TEXT NOT NULL,
                    redaction_state TEXT NOT NULL CHECK(
                        redaction_state IN ('not_reviewed','redacted','not_required')
                    ),
                    media_type TEXT NOT NULL,
                    parent_evidence_id TEXT,
                    FOREIGN KEY(parent_evidence_id) REFERENCES evidence(evidence_id)
                );
                CREATE INDEX IF NOT EXISTS ix_evidence_engagement
                ON evidence(engagement_id, collected_at);
            """)
            self._db.execute("PRAGMA user_version = 1")

    @staticmethod
    def _to_ref(row: sqlite3.Row) -> EvidenceRef:
        return EvidenceRef(
            evidence_id=row["evidence_id"],
            engagement_id=row["engagement_id"],
            kind=EvidenceKind(row["kind"]),
            storage_ref=row["storage_ref"],
            sha256=row["sha256"],
            size_bytes=row["size_bytes"],
            collected_at=row["collected_at"],
            source_job_id=row["source_job_id"],
            redaction_state=RedactionState(row["redaction_state"]),
            media_type=row["media_type"],
            parent_evidence_id=row["parent_evidence_id"],
        )

    def register(self, ref: EvidenceRef) -> EvidenceRef:
        if str(uuid.UUID(ref.evidence_id)) != ref.evidence_id:
            raise ValueError("evidence_id must be a canonical UUID.")
        if str(uuid.UUID(ref.engagement_id)) != ref.engagement_id:
            raise ValueError("engagement_id must be a canonical UUID.")
        if str(uuid.UUID(ref.source_job_id)) != ref.source_job_id:
            raise ValueError("source_job_id must be a canonical UUID.")
        if not isinstance(ref.kind, EvidenceKind) or not isinstance(ref.redaction_state, RedactionState):
            raise TypeError("Evidence kind and redaction state must use their enum types.")
        if type(ref.size_bytes) is not int or ref.size_bytes < 0:
            raise ValueError("Evidence size must be a non-negative integer.")
        if (ref.redaction_state == RedactionState.REDACTED) != (ref.parent_evidence_id is not None):
            raise ValueError("Redacted evidence must have exactly one parent reference.")
        if ref.parent_evidence_id is not None and str(uuid.UUID(ref.parent_evidence_id)) != ref.parent_evidence_id:
            raise ValueError("parent_evidence_id must be a canonical UUID.")
        if not isinstance(ref.sha256, str) or len(ref.sha256) != 64:
            raise ValueError("Evidence SHA-256 digest is malformed.")
        try:
            int(ref.sha256, 16)
        except ValueError as exc:
            raise ValueError("Evidence SHA-256 digest is malformed.") from exc
        if type(ref.size_bytes) is not int or ref.size_bytes < 0 or not isinstance(ref.storage_ref, str) or not ref.storage_ref.strip():
            raise ValueError("Evidence size and storage reference are invalid.")
        if (
            ref.storage_ref in {".", ".."}
            or "/" in ref.storage_ref
            or "\\" in ref.storage_ref
            or any(ord(char) < 33 for char in ref.storage_ref)
        ):
            raise ValueError("storage_ref must be an opaque non-path reference.")
        try:
            timestamp = datetime.fromisoformat(ref.collected_at)
        except (TypeError, ValueError) as exc:
            raise ValueError("collected_at must be an ISO timestamp.") from exc
        if timestamp.tzinfo is None:
            raise ValueError("collected_at must include a timezone.")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                if ref.parent_evidence_id is not None:
                    parent = self._db.execute(
                        "SELECT engagement_id FROM evidence WHERE evidence_id=?",
                        (ref.parent_evidence_id,),
                    ).fetchone()
                    if parent is None or parent["engagement_id"] != ref.engagement_id:
                        raise ValueError("Parent evidence must exist in the same engagement.")
                self._db.execute(
                    """INSERT INTO evidence (
                        evidence_id, engagement_id, kind, storage_ref, sha256,
                        size_bytes, collected_at, source_job_id, redaction_state,
                        media_type, parent_evidence_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        ref.evidence_id, ref.engagement_id, ref.kind.value,
                        ref.storage_ref, ref.sha256, ref.size_bytes,
                        ref.collected_at, ref.source_job_id, ref.redaction_state.value,
                        ref.media_type, ref.parent_evidence_id,
                    ),
                )
                self._db.execute("COMMIT")
                return ref
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def _rollback_uncommitted(self, evidence_id: str) -> None:
        """Remove metadata only when capture failed before it was returned."""
        with self._lock:
            self._db.execute("DELETE FROM evidence WHERE evidence_id=?", (evidence_id,))

    def get(self, evidence_id: str) -> EvidenceRef:
        evidence_id = str(uuid.UUID(evidence_id))
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM evidence WHERE evidence_id=?", (evidence_id,)
            ).fetchone()
        if row is None:
            raise EvidenceNotFound(evidence_id)
        return self._to_ref(row)

    def list_for_engagement(self, engagement_id: str) -> tuple[EvidenceRef, ...]:
        engagement_id = str(uuid.UUID(engagement_id))
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM evidence WHERE engagement_id=? ORDER BY collected_at, evidence_id",
                (engagement_id,),
            ).fetchall()
        return tuple(self._to_ref(row) for row in rows)

    def backup_to(self, destination: str | Path) -> str:
        """Write an atomic, integrity-checked snapshot of evidence metadata."""
        with self._lock:
            if self._encryption_key is not None:
                return backup_encrypted_database(
                    self._database_path, destination, source_key=self._encryption_key
                )
            return backup_sqlite_connection(
                self._db, destination, source_path=self._database_path
            )

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "EvidenceCatalog":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


class EvidenceService:
    """Capture and retrieve evidence with integrity and review-state checks."""

    def __init__(
        self,
        catalog: EvidenceCatalog,
        blob_store: BlobStore,
        *,
        audit_recorder: Callable[[str, str, str, str], object],
        job_engagement_lookup: Callable[[str], str],
        max_bytes: int = 10_485_760,
    ) -> None:
        if not all(callable(getattr(blob_store, method, None)) for method in ("put", "get", "delete")):
            raise TypeError("blob_store must implement put(), get(), and delete().")
        if getattr(blob_store, "encrypted_at_rest", False) is not True:
            raise ValueError("Blob backend must declare encrypted_at_rest=True.")
        if getattr(blob_store, "access_controlled", False) is not True:
            raise ValueError("Blob backend must declare access_controlled=True.")
        if not callable(audit_recorder):
            raise TypeError("audit_recorder must be callable.")
        if not callable(job_engagement_lookup):
            raise TypeError("job_engagement_lookup must be callable.")
        if type(max_bytes) is not int or not 1 <= max_bytes <= 1_073_741_824:
            raise ValueError("max_bytes must be between 1 and 1 GiB.")
        self._catalog = catalog
        self._blobs = blob_store
        self._audit_recorder = audit_recorder
        self._job_engagement_lookup = job_engagement_lookup
        self._max_bytes = max_bytes

    @property
    def max_bytes(self) -> int:
        """Maximum content size accepted by this evidence backend."""
        return self._max_bytes

    @staticmethod
    def _uuid(value: str, field: str) -> str:
        try:
            return str(uuid.UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError(f"{field} must be a UUID.") from exc

    def capture(
        self,
        content: bytes,
        *,
        engagement_id: str,
        source_job_id: str,
        kind: EvidenceKind,
        media_type: str,
        created_by: str,
        redaction_state: RedactionState = RedactionState.NOT_REVIEWED,
        parent_evidence_id: str | None = None,
    ) -> EvidenceRef:
        if not isinstance(content, bytes):
            raise TypeError("Evidence content must be bytes.")
        if len(content) > self._max_bytes:
            raise ValueError("Evidence exceeds the configured size limit.")
        if not isinstance(kind, EvidenceKind) or not isinstance(redaction_state, RedactionState):
            raise TypeError("kind and redaction_state must use their enum types.")
        if not isinstance(media_type, str) or not re.fullmatch(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+", media_type):
            raise ValueError("media_type must be a simple MIME type.")
        if not isinstance(created_by, str) or not created_by.strip():
            raise ValueError("created_by is required.")
        engagement_id = self._uuid(engagement_id, "engagement_id")
        source_job_id = self._uuid(source_job_id, "source_job_id")
        job_engagement_id = self._uuid(
            self._job_engagement_lookup(source_job_id), "job engagement_id"
        )
        if job_engagement_id != engagement_id:
            raise ValueError("Source job must belong to the same engagement as evidence.")
        if redaction_state == RedactionState.REDACTED and parent_evidence_id is None:
            raise ValueError("Redacted evidence must reference its original evidence.")
        if redaction_state != RedactionState.REDACTED and parent_evidence_id is not None:
            raise ValueError("Only redacted derivatives may specify parent evidence.")
        if parent_evidence_id is not None:
            parent_evidence_id = self._uuid(parent_evidence_id, "parent_evidence_id")
            parent = self._catalog.get(parent_evidence_id)
            if parent.engagement_id != engagement_id:
                raise ValueError("Parent evidence must belong to the same engagement.")

        digest = hashlib.sha256(content).hexdigest()
        evidence_id = str(uuid.uuid4())
        collected_at = datetime.now(timezone.utc).isoformat()
        storage_ref = self._blobs.put(content, media_type=media_type)
        if (
            not isinstance(storage_ref, str)
            or not storage_ref
            or len(storage_ref) > 512
            or "/" in storage_ref
            or "\\" in storage_ref
            or any(ord(char) < 33 for char in storage_ref)
        ):
            try:
                self._blobs.delete(storage_ref)
            except Exception:
                pass
            raise ValueError("Blob backend must return a bounded opaque reference.")

        ref = EvidenceRef(
            evidence_id=evidence_id,
            engagement_id=engagement_id,
            kind=kind,
            storage_ref=storage_ref,
            sha256=digest,
            size_bytes=len(content),
            collected_at=collected_at,
            source_job_id=source_job_id,
            redaction_state=redaction_state,
            media_type=media_type,
            parent_evidence_id=parent_evidence_id,
        )
        try:
            registered = self._catalog.register(ref)
            try:
                self._audit_recorder(
                    engagement_id, created_by, "evidence.captured", digest
                )
            except Exception:
                self._catalog._rollback_uncommitted(evidence_id)
                raise
            return registered
        except Exception:
            try:
                self._blobs.delete(storage_ref)
            except Exception:
                pass
            raise

    def get_ref(self, evidence_id: str, *, actor: str) -> EvidenceRef:
        """Return audited immutable evidence metadata without reading its bytes."""
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required for evidence metadata access.")
        evidence_id = self._uuid(evidence_id, "evidence_id")
        ref = self._catalog.get(evidence_id)
        digest = sha256_digest({
            "evidence_id": ref.evidence_id,
            "sha256": ref.sha256,
            "source_job_id": ref.source_job_id,
            "redaction_state": ref.redaction_state.value,
        })
        try:
            self._audit_recorder(
                ref.engagement_id, actor, "evidence.metadata_read", digest
            )
        except Exception as exc:
            raise EvidenceAccessDenied("Evidence metadata audit is unavailable.") from exc
        return ref

    def list_for_engagement(
        self,
        engagement_id: str,
        *,
        actor: str,
    ) -> tuple[EvidenceRef, ...]:
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required for evidence listing.")
        engagement_id = self._uuid(engagement_id, "engagement_id")
        refs = self._catalog.list_for_engagement(engagement_id)
        digest = sha256_digest([
            {
                "evidence_id": ref.evidence_id,
                "sha256": ref.sha256,
                "redaction_state": ref.redaction_state.value,
            }
            for ref in refs
        ])
        try:
            self._audit_recorder(
                engagement_id, actor, "evidence.listed", digest
            )
        except Exception as exc:
            raise EvidenceAccessDenied("Evidence listing audit is unavailable.") from exc
        return refs

    def read(
        self,
        evidence_id: str,
        *,
        actor: str,
        allow_unreviewed: bool = False,
    ) -> bytes:
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required for evidence access.")
        if type(allow_unreviewed) is not bool:
            raise TypeError("allow_unreviewed must be a boolean.")
        ref = self._catalog.get(evidence_id)
        if ref.redaction_state == RedactionState.NOT_REVIEWED and not allow_unreviewed:
            raise EvidenceAccessDenied("Evidence must be reviewed before normal retrieval.")
        content = self._blobs.get(ref.storage_ref)
        if not isinstance(content, bytes):
            raise EvidenceIntegrityError("Blob backend returned a non-bytes value.")
        if len(content) != ref.size_bytes or hashlib.sha256(content).hexdigest() != ref.sha256:
            raise EvidenceIntegrityError("Evidence content does not match its immutable digest and size.")
        try:
            self._audit_recorder(
                ref.engagement_id, actor, "evidence.read", ref.sha256
            )
        except Exception as exc:
            raise EvidenceAccessDenied("Evidence access audit is unavailable.") from exc
        return content
