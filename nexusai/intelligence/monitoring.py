"""Deterministic repository snapshot change detection.

This module compares trusted, caller-collected snapshots. It does not schedule
polling, access GitHub, or claim that a missing observation proves remediation.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from threading import RLock


MAX_FINDINGS = 100_000
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class SnapshotFinding:
    fingerprint: str
    content_digest: str
    severity: str

    def __post_init__(self) -> None:
        for name, value, limit in (
            ("fingerprint", self.fingerprint, 256),
            ("content_digest", self.content_digest, 64),
            ("severity", self.severity, 32),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{name} must be a non-empty bounded string.")
        if len(self.content_digest) != 64:
            raise ValueError("content_digest must be a SHA-256 hex digest.")
        try:
            int(self.content_digest, 16)
        except ValueError as exc:
            raise ValueError("content_digest must be a SHA-256 hex digest.") from exc


@dataclass(frozen=True, slots=True)
class RepositorySnapshot:
    repository_id: str
    revision: str
    observed_at: str
    findings: tuple[SnapshotFinding, ...]

    def __post_init__(self) -> None:
        for name, value, limit in (
            ("repository_id", self.repository_id, 512),
            ("revision", self.revision, 256),
            ("observed_at", self.observed_at, 64),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{name} must be a non-empty bounded string.")
        try:
            parsed = datetime.fromisoformat(self.observed_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("observed_at must be an ISO-8601 timestamp.") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("observed_at must include a timezone.")
        if not isinstance(self.findings, tuple) or len(self.findings) > MAX_FINDINGS:
            raise ValueError("findings must be an immutable bounded tuple.")
        if any(not isinstance(item, SnapshotFinding) for item in self.findings):
            raise TypeError("All findings must be SnapshotFinding instances.")
        ids = [item.fingerprint for item in self.findings]
        if len(ids) != len(set(ids)):
            raise ValueError("Snapshot finding fingerprints must be unique.")


@dataclass(frozen=True, slots=True)
class RepositoryChange:
    fingerprint: str
    change: str
    previous_digest: str | None
    current_digest: str | None
    previous_severity: str | None
    current_severity: str | None


@dataclass(frozen=True, slots=True)
class SnapshotComparison:
    repository_id: str
    previous_revision: str
    current_revision: str
    added: tuple[RepositoryChange, ...]
    removed: tuple[RepositoryChange, ...]
    changed: tuple[RepositoryChange, ...]
    comparison_digest: str


def compare_repository_snapshots(
    previous: RepositorySnapshot, current: RepositorySnapshot
) -> SnapshotComparison:
    """Compare two snapshots of the same repository by exact finding fingerprint."""
    if not isinstance(previous, RepositorySnapshot) or not isinstance(current, RepositorySnapshot):
        raise TypeError("Both inputs must be RepositorySnapshot instances.")
    if previous.repository_id != current.repository_id:
        raise ValueError("Snapshots must refer to the same repository.")
    old = {item.fingerprint: item for item in previous.findings}
    new = {item.fingerprint: item for item in current.findings}
    added = tuple(
        RepositoryChange(key, "added", None, new[key].content_digest, None, new[key].severity)
        for key in sorted(new.keys() - old.keys())
    )
    removed = tuple(
        RepositoryChange(key, "removed", old[key].content_digest, None, old[key].severity, None)
        for key in sorted(old.keys() - new.keys())
    )
    changed = tuple(
        RepositoryChange(
            key, "changed", old[key].content_digest, new[key].content_digest,
            old[key].severity, new[key].severity,
        )
        for key in sorted(old.keys() & new.keys())
        if old[key].content_digest != new[key].content_digest
        or old[key].severity != new[key].severity
    )
    def canonical_change(item: RepositoryChange) -> dict[str, str | None]:
        return {
            "fingerprint": item.fingerprint,
            "change": item.change,
            "previous_digest": item.previous_digest,
            "current_digest": item.current_digest,
            "previous_severity": item.previous_severity,
            "current_severity": item.current_severity,
        }

    canonical = json.dumps(
        {
            "repository_id": previous.repository_id,
            "previous_revision": previous.revision,
            "current_revision": current.revision,
            "added": [canonical_change(item) for item in added],
            "removed": [canonical_change(item) for item in removed],
            "changed": [canonical_change(item) for item in changed],
        },
        sort_keys=True, separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return SnapshotComparison(
        previous.repository_id, previous.revision, current.revision,
        added, removed, changed, digest,
    )

class SQLiteRepositorySnapshotStore:
    """Persist immutable repository snapshots using a caller-owned SQLite connection.

    Production callers must supply a dedicated SQLCipher connection opened
    with their deployment-managed metadata key. Save operations commit or roll
    back that connection's transaction. This store does not manage keys or poll
    repositories; it provides durable snapshots for a separately authorized
    collector/scheduler.
    """

    def __init__(self, connection: sqlite3.Connection) -> None:
        if not callable(getattr(connection, "execute", None)):
            raise TypeError("connection must be a SQLite-compatible connection.")
        self._connection = connection
        self._lock = RLock()
        self._connection.execute("""
            CREATE TABLE IF NOT EXISTS nexus_repository_snapshots (
                snapshot_digest TEXT PRIMARY KEY,
                repository_id TEXT NOT NULL,
                revision TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                observed_epoch REAL NOT NULL,
                payload_json TEXT NOT NULL
            )
        """)
        self._connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_nexus_snapshots_latest
            ON nexus_repository_snapshots(repository_id, observed_epoch DESC)
        """)

    @staticmethod
    def _payload(snapshot: RepositorySnapshot) -> dict[str, object]:
        return {
            "repository_id": snapshot.repository_id,
            "revision": snapshot.revision,
            "observed_at": snapshot.observed_at,
            "findings": [
                {
                    "fingerprint": item.fingerprint,
                    "content_digest": item.content_digest,
                    "severity": item.severity,
                }
                for item in sorted(snapshot.findings, key=lambda item: item.fingerprint)
            ],
        }

    @classmethod
    def _canonical(cls, snapshot: RepositorySnapshot) -> str:
        return json.dumps(
            cls._payload(snapshot), ensure_ascii=False,
            sort_keys=True, separators=(",", ":"),
        )

    def save(self, snapshot: RepositorySnapshot) -> str:
        """Store a validated snapshot once and return its deterministic digest."""
        if not isinstance(snapshot, RepositorySnapshot):
            raise TypeError("snapshot must be a RepositorySnapshot.")
        payload = self._canonical(snapshot)
        encoded = payload.encode("utf-8")
        if len(encoded) > MAX_SNAPSHOT_BYTES:
            raise ValueError("Serialized repository snapshot exceeds the 64 MiB limit.")
        digest = hashlib.sha256(encoded).hexdigest()
        try:
            observed_epoch = datetime.fromisoformat(
                snapshot.observed_at.replace("Z", "+00:00")
            ).timestamp()
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError("observed_at is outside the supported timestamp range.") from exc
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.execute(
                    """INSERT OR IGNORE INTO nexus_repository_snapshots
                    (snapshot_digest,repository_id,revision,observed_at,observed_epoch,payload_json)
                    VALUES (?,?,?,?,?,?)""",
                    (
                        digest, snapshot.repository_id, snapshot.revision,
                        snapshot.observed_at, observed_epoch, payload,
                    ),
                )
                self._connection.commit()
            except Exception:
                self._connection.rollback()
                raise
        stored = self.get(digest)
        if stored is None or self._canonical(stored) != payload:
            raise RuntimeError("Stored repository snapshot failed post-write verification.")
        return digest

    def get(self, snapshot_digest: str) -> RepositorySnapshot | None:
        if not isinstance(snapshot_digest, str) or len(snapshot_digest) != 64:
            raise ValueError("snapshot_digest must be a SHA-256 hex digest.")
        try:
            int(snapshot_digest, 16)
        except ValueError as exc:
            raise ValueError("snapshot_digest must be a SHA-256 hex digest.") from exc
        with self._lock:
            row = self._connection.execute(
                "SELECT payload_json FROM nexus_repository_snapshots WHERE snapshot_digest=?",
                (snapshot_digest.lower(),),
            ).fetchone()
        if row is None:
            return None
        if not isinstance(row[0], str) or len(row[0].encode("utf-8")) > MAX_SNAPSHOT_BYTES:
            raise RuntimeError("Stored repository snapshot exceeds the supported size limit.")
        try:
            payload = json.loads(row[0])
            if not isinstance(payload, dict) or set(payload) != {
                "repository_id", "revision", "observed_at", "findings",
            } or not isinstance(payload["findings"], list):
                raise ValueError
            snapshot = RepositorySnapshot(
                repository_id=payload["repository_id"],
                revision=payload["revision"],
                observed_at=payload["observed_at"],
                findings=tuple(SnapshotFinding(**item) for item in payload["findings"]),
            )
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise RuntimeError("Stored repository snapshot is corrupt.") from exc
        actual = hashlib.sha256(self._canonical(snapshot).encode("utf-8")).hexdigest()
        if actual != snapshot_digest.lower():
            raise RuntimeError("Stored repository snapshot integrity check failed.")
        return snapshot

    def latest(self, repository_id: str) -> RepositorySnapshot | None:
        if not isinstance(repository_id, str) or not repository_id.strip() or len(repository_id) > 512:
            raise ValueError("repository_id must be a non-empty bounded string.")
        with self._lock:
            row = self._connection.execute(
                """SELECT snapshot_digest FROM nexus_repository_snapshots
                WHERE repository_id=? ORDER BY observed_epoch DESC,snapshot_digest DESC LIMIT 1""",
                (repository_id,),
            ).fetchone()
        return None if row is None else self.get(row[0])

    def compare_latest(self, current: RepositorySnapshot) -> SnapshotComparison | None:
        """Compare against the latest stored snapshot; None means first observation."""
        if not isinstance(current, RepositorySnapshot):
            raise TypeError("current must be a RepositorySnapshot.")
        previous = self.latest(current.repository_id)
        return None if previous is None else compare_repository_snapshots(previous, current)

