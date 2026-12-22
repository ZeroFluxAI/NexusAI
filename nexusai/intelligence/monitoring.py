"""Deterministic repository snapshot change detection.

This module compares trusted, caller-collected snapshots. It does not schedule
polling, access GitHub, or claim that a missing observation proves remediation.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime


MAX_FINDINGS = 100_000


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
