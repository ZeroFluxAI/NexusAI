import sqlite3

import pytest

import nexusai.intelligence.monitoring as monitoring

from nexusai.intelligence.monitoring import (
    RepositorySnapshot,
    SnapshotFinding,
    SQLiteRepositorySnapshotStore,
    compare_repository_snapshots,
)


def finding(key, digest, severity="high"):
    return SnapshotFinding(key, digest * 64, severity)


def test_snapshot_comparison_detects_added_removed_and_changed_findings():
    previous = RepositorySnapshot(
        "repo:one", "rev-a", "2026-12-21T10:00:00Z",
        (finding("stable", "a"), finding("removed", "b"), finding("changed", "c")),
    )
    current = RepositorySnapshot(
        "repo:one", "rev-b", "2026-12-21T11:00:00Z",
        (finding("stable", "a"), finding("added", "d"), finding("changed", "e", "critical")),
    )

    result = compare_repository_snapshots(previous, current)

    assert [item.fingerprint for item in result.added] == ["added"]
    assert [item.fingerprint for item in result.removed] == ["removed"]
    assert [item.fingerprint for item in result.changed] == ["changed"]
    assert result.changed[0].previous_severity == "high"
    assert result.changed[0].current_severity == "critical"
    assert len(result.comparison_digest) == 64


def test_snapshot_comparison_rejects_different_repositories():
    one = RepositorySnapshot("repo:one", "a", "2026-12-21T10:00:00Z", ())
    two = RepositorySnapshot("repo:two", "b", "2026-12-21T11:00:00Z", ())
    with pytest.raises(ValueError, match="same repository"):
        compare_repository_snapshots(one, two)


def test_snapshot_rejects_duplicate_fingerprints_and_invalid_digest():
    with pytest.raises(ValueError, match="unique"):
        RepositorySnapshot(
            "repo:one", "a", "2026-12-21T10:00:00Z",
            (finding("duplicate", "a"), finding("duplicate", "b")),
        )
    with pytest.raises(ValueError, match="SHA-256"):
        SnapshotFinding("bad", "not-a-digest", "high")


def test_snapshot_requires_timezone_aware_timestamp_and_immutable_findings():
    with pytest.raises(ValueError, match="timezone"):
        RepositorySnapshot("repo:one", "a", "2026-12-21T10:00:00", ())
    with pytest.raises(ValueError, match="immutable"):
        RepositorySnapshot("repo:one", "a", "2026-12-21T10:00:00Z", [])



def test_comparison_digest_binds_finding_content_and_severity():
    previous = RepositorySnapshot(
        "repo:one", "rev-a", "2026-12-21T10:00:00Z",
        (finding("changed", "a", "high"),),
    )
    content_changed = RepositorySnapshot(
        "repo:one", "rev-b", "2026-12-21T11:00:00Z",
        (finding("changed", "b", "high"),),
    )
    severity_changed = RepositorySnapshot(
        "repo:one", "rev-b", "2026-12-21T11:00:00Z",
        (finding("changed", "a", "critical"),),
    )

    content_result = compare_repository_snapshots(previous, content_changed)
    severity_result = compare_repository_snapshots(previous, severity_changed)

    assert content_result.comparison_digest != severity_result.comparison_digest
    assert content_result.changed[0].current_digest == "b" * 64
    assert severity_result.changed[0].current_severity == "critical"

def test_sqlite_snapshot_store_round_trips_and_compares_latest():
    connection = sqlite3.connect(":memory:")
    store = SQLiteRepositorySnapshotStore(connection)
    baseline = RepositorySnapshot(
        "repo:one", "rev-a", "2026-12-21T10:00:00+02:00",
        (finding("existing", "a"),),
    )
    current = RepositorySnapshot(
        "repo:one", "rev-b", "2026-12-21T08:30:00Z",
        (finding("existing", "b"), finding("new", "c")),
    )

    first_digest = store.save(baseline)
    assert len(first_digest) == 64
    assert store.save(baseline) == first_digest
    assert store.get(first_digest) == baseline
    assert store.latest("repo:one") == baseline

    comparison = store.compare_latest(current)
    assert comparison is not None
    assert comparison.previous_revision == "rev-a"
    assert [item.fingerprint for item in comparison.added] == ["new"]
    assert [item.fingerprint for item in comparison.changed] == ["existing"]
    store.save(current)
    assert store.latest("repo:one") == current
    connection.close()


def test_sqlite_snapshot_store_detects_tampered_payload():
    connection = sqlite3.connect(":memory:")
    store = SQLiteRepositorySnapshotStore(connection)
    snapshot = RepositorySnapshot(
        "repo:one", "rev-a", "2026-12-21T10:00:00Z", (finding("one", "a"),),
    )
    digest = store.save(snapshot)
    connection.execute(
        "UPDATE nexus_repository_snapshots SET payload_json='{}' WHERE snapshot_digest=?",
        (digest,),
    )
    with pytest.raises(RuntimeError, match="corrupt|integrity"):
        store.get(digest)
    connection.close()

def test_sqlite_snapshot_store_rejects_oversized_serialized_snapshot(monkeypatch):
    connection = sqlite3.connect(":memory:")
    store = SQLiteRepositorySnapshotStore(connection)
    snapshot = RepositorySnapshot(
        "repo:one", "rev-a", "2026-12-21T10:00:00Z", (finding("one", "a"),),
    )
    monkeypatch.setattr(monitoring, "MAX_SNAPSHOT_BYTES", 1)
    with pytest.raises(ValueError, match="64 MiB limit"):
        store.save(snapshot)
    connection.close()

