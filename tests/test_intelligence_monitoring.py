import pytest

from nexusai.intelligence.monitoring import (
    RepositorySnapshot,
    SnapshotFinding,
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
