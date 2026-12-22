from pathlib import Path

import pytest

from nexusai.intelligence.lifecycle import FindingLifecycleEvent, FindingStatus
from nexusai.intelligence.store import SQLiteFindingStore


def create(store, finding_id="finding-1"):
    return store.create_finding(
        finding_id=finding_id,
        asset_key="asset:server-1",
        weakness_key="CWE-79",
        title="Stored XSS",
        occurred_at="2026-01-01T00:00:00Z",
        evidence_ids=("report:abc",),
    )


def event(event_id, from_status, to_status, timestamp, evidence=("evidence:1",)):
    return FindingLifecycleEvent(
        event_id=event_id,
        finding_id="finding-1",
        from_status=from_status,
        to_status=to_status,
        actor="analyst",
        reason="Reviewed evidence",
        occurred_at=timestamp,
        evidence_ids=evidence,
    )


def test_create_get_list_and_persist_across_reopen(tmp_path: Path):
    db = tmp_path / "findings.sqlite"
    with SQLiteFindingStore(db) as store:
        record = create(store)
        assert record.status is FindingStatus.OBSERVED
        assert store.get_finding("finding-1") == record
        assert store.list_findings(status=FindingStatus.OBSERVED) == (record,)
    with SQLiteFindingStore(db) as reopened:
        assert reopened.get_finding("finding-1") == record


def test_append_events_is_atomic_and_replayable(tmp_path: Path):
    db = tmp_path / "events.sqlite"
    with SQLiteFindingStore(db) as store:
        create(store)
        first = event("event-1", FindingStatus.OBSERVED, FindingStatus.TRIAGED,
                      "2026-01-01T01:00:00Z")
        second = event("event-2", FindingStatus.TRIAGED, FindingStatus.VALIDATED,
                       "2026-01-01T02:00:00Z", ("evidence:2",))
        store.append_lifecycle_event(first)
        snapshot = store.append_lifecycle_event(second)
        assert snapshot.status is FindingStatus.VALIDATED
        assert snapshot.event_ids == ("event-1", "event-2")
        assert snapshot.evidence_ids == ("evidence:1", "evidence:2")
        assert store.get_finding("finding-1").status is FindingStatus.VALIDATED
        assert store.lifecycle_snapshot("finding-1") == snapshot


def test_invalid_transition_duplicate_and_wrong_finding_do_not_mutate(tmp_path: Path):
    with SQLiteFindingStore(tmp_path / "safe.sqlite") as store:
        create(store)
        bad = event("bad", FindingStatus.OBSERVED, FindingStatus.REMEDIATED,
                    "2026-01-01T01:00:00Z")
        with pytest.raises(ValueError, match="Invalid finding lifecycle"):
            store.append_lifecycle_event(bad)
        assert store.get_finding("finding-1").status is FindingStatus.OBSERVED
        good = event("same", FindingStatus.OBSERVED, FindingStatus.TRIAGED,
                     "2026-01-01T01:00:00Z")
        store.append_lifecycle_event(good)
        duplicate_id = event(
            "same", FindingStatus.TRIAGED, FindingStatus.VALIDATED,
            "2026-01-01T02:00:00Z",
        )
        with pytest.raises(ValueError, match="Duplicate lifecycle event_id"):
            store.append_lifecycle_event(duplicate_id)
        assert store.get_finding("finding-1").status is FindingStatus.TRIAGED


def test_duplicate_fingerprint_and_validation(tmp_path: Path):
    with SQLiteFindingStore(tmp_path / "duplicates.sqlite") as store:
        create(store)
        with pytest.raises(ValueError, match="fingerprint"):
            store.create_finding(
                finding_id="finding-2", asset_key="asset:server-1",
                weakness_key="CWE-79", title="Duplicate", occurred_at="2026-01-02T00:00:00Z",
                evidence_ids=("report:def",),
            )
        with pytest.raises(ValueError, match="evidence_ids"):
            store.create_finding(
                finding_id="finding-3", asset_key="asset:server-3",
                weakness_key="CWE-89", title="Invalid", occurred_at="2026-01-02T00:00:00Z",
                evidence_ids=("x", "x"),
            )
        with pytest.raises(ValueError, match="non-empty tuple"):
            store.create_finding(
                finding_id="finding-4", asset_key="asset:server-4",
                weakness_key="CWE-22", title="No evidence", occurred_at="2026-01-03T00:00:00Z",
                evidence_ids=(),
            )



def test_missing_finding_and_limit_validation(tmp_path: Path):
    with SQLiteFindingStore(tmp_path / "missing.sqlite") as store:
        assert store.get_finding("missing") is None
        with pytest.raises(ValueError, match="does not exist"):
            store.lifecycle_snapshot("missing")
        with pytest.raises(ValueError, match="limit"):
            store.list_findings(limit=0)


def test_create_requires_timezone_aware_timestamp(tmp_path: Path):
    with SQLiteFindingStore(tmp_path / "timestamps.sqlite") as store:
        with pytest.raises(ValueError, match="timezone offset"):
            store.create_finding(
                finding_id="finding-naive", asset_key="asset:1", weakness_key="CWE-1",
                title="Naive timestamp", occurred_at="2026-01-01T00:00:00",
                evidence_ids=("evidence:1",),
            )


def test_append_evidence_is_idempotent_and_preserves_lifecycle_state(tmp_path: Path):
    with SQLiteFindingStore(tmp_path / "evidence.sqlite") as store:
        original = create(store)
        assert store.get_finding_by_fingerprint(original.fingerprint) == original
        updated = store.append_evidence("finding-1", ("report:second", "report:abc"))
        assert updated.evidence_ids == ("report:abc", "report:second")
        assert updated.status is FindingStatus.OBSERVED
        repeated = store.append_evidence("finding-1", ("report:second",))
        assert repeated.evidence_ids == updated.evidence_ids
        with pytest.raises(ValueError, match="does not exist"):
            store.append_evidence("missing", ("report:x",))



def test_database_file_is_private_on_posix_and_symlinks_are_rejected(tmp_path: Path):
    import os
    import stat

    from nexusai.core.sqlite_security import prepare_private_sqlite_path

    database = tmp_path / "private.sqlite"
    database.touch()
    if os.name == "posix":
        database.chmod(0o644)
    with SQLiteFindingStore(database) as store:
        create(store)
    if os.name == "posix":
        assert stat.S_IMODE(database.stat().st_mode) == 0o600

    target = tmp_path / "target.sqlite"
    target.write_text("not a database", encoding="utf-8")
    link = tmp_path / "linked.sqlite"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable on this platform.")
    with pytest.raises(ValueError, match="symbolic link"):
        prepare_private_sqlite_path(link)
    assert target.read_text(encoding="utf-8") == "not a database"



def test_backup_is_atomic_integrity_checked_and_reopenable(tmp_path: Path):
    import os
    import sqlite3
    import stat

    database = tmp_path / "source.sqlite"
    backup = tmp_path / "backups" / "findings.sqlite"
    with SQLiteFindingStore(database) as store:
        original = create(store)
        assert store.backup_to(backup) == str(backup)
        assert store.get_finding("finding-1") == original
        with pytest.raises(ValueError, match="differ from the source"):
            store.backup_to(database)
    connection = sqlite3.connect(backup)
    try:
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        connection.close()
    with SQLiteFindingStore(backup) as restored:
        assert restored.get_finding("finding-1") == original
    if os.name == "posix":
        assert stat.S_IMODE(backup.stat().st_mode) == 0o600


def test_backup_refuses_symlink_destination_without_touching_target(tmp_path: Path):
    with SQLiteFindingStore(tmp_path / "source.sqlite") as store:
        create(store)
        target = tmp_path / "keep.txt"
        target.write_text("preserve", encoding="utf-8")
        link = tmp_path / "backup.sqlite"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            pytest.skip("Symlink creation is unavailable on this platform.")
        with pytest.raises(ValueError, match="symbolic link"):
            store.backup_to(link)
        assert target.read_text(encoding="utf-8") == "preserve"



def test_failed_v1_migration_rolls_back_without_renaming_legacy_table(tmp_path: Path):
    import sqlite3

    database = tmp_path / "broken-legacy.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("PRAGMA foreign_keys = OFF")
    connection.executescript("""
        CREATE TABLE schema_meta (version INTEGER NOT NULL);
        INSERT INTO schema_meta(version) VALUES (1);
        CREATE TABLE findings (
            finding_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE,
            asset_key TEXT NOT NULL, weakness_key TEXT NOT NULL, title TEXT NOT NULL,
            status TEXT NOT NULL, evidence_json TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE lifecycle_events (
            event_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES findings(finding_id),
            from_status TEXT NOT NULL, to_status TEXT NOT NULL, actor TEXT NOT NULL,
            reason TEXT NOT NULL, occurred_at TEXT NOT NULL, evidence_json TEXT NOT NULL
        );
        INSERT INTO lifecycle_events VALUES (
            'orphan-event','missing-finding','observed','triaged','analyst',
            'orphan','2026-01-01T00:00:00Z','[]'
        );
    """)
    connection.close()

    with pytest.raises(sqlite3.IntegrityError):
        SQLiteFindingStore(database)

    check = sqlite3.connect(database)
    try:
        columns = {row[1] for row in check.execute("PRAGMA table_info(lifecycle_events)")}
        tables = {row[0] for row in check.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        assert "sequence" not in columns
        assert "lifecycle_events" in tables
        assert "lifecycle_events_legacy_v1" not in tables
        assert check.execute("SELECT version FROM schema_meta").fetchone()[0] == 1
    finally:
        check.close()
