import uuid

from nexusai.core.encrypted_sqlite import connect_database
from nexusai.core.models import ScopeRule
from nexusai.engagements.store import EngagementStore
from nexusai.evidence.service import EvidenceCatalog
from nexusai.intelligence.store import SQLiteFindingStore
from nexusai.orchestrator.job_store import JobStore


def assert_encrypted(path):
    assert path.read_bytes()[:16] != b"SQLite format 3"


def test_core_metadata_stores_support_encrypted_database_and_backup(tmp_path):
    key = b"M" * 32

    finding_path = tmp_path / "findings.db"
    with SQLiteFindingStore(finding_path, encryption_key=key) as findings:
        findings.backup_to(tmp_path / "findings-backup.db")
    assert_encrypted(finding_path)
    assert_encrypted(tmp_path / "findings-backup.db")

    evidence_path = tmp_path / "evidence.db"
    with EvidenceCatalog(evidence_path, encryption_key=key) as evidence:
        evidence.backup_to(tmp_path / "evidence-backup.db")
    assert_encrypted(evidence_path)
    assert_encrypted(tmp_path / "evidence-backup.db")

    jobs_path = tmp_path / "jobs.db"
    jobs = JobStore(jobs_path, encryption_key=key)
    jobs.backup_to(tmp_path / "jobs-backup.db")
    jobs.close()
    assert_encrypted(jobs_path)
    assert_encrypted(tmp_path / "jobs-backup.db")

    engagement_path = tmp_path / "engagements.db"
    store = EngagementStore(engagement_path, encryption_key=key)
    engagement_id = str(uuid.uuid4())
    store.create(
        engagement_id=engagement_id, name="Encrypted test", owner="owner",
        scope=(ScopeRule(engagement_id, "allow", "allow", "example.org", ("read",)),),
        status="active",
    )
    store.backup_to(tmp_path / "engagements-backup.db")
    store.close()
    assert_encrypted(engagement_path)
    assert_encrypted(tmp_path / "engagements-backup.db")

    for path in (
        finding_path, tmp_path / "findings-backup.db",
        evidence_path, tmp_path / "evidence-backup.db",
        jobs_path, tmp_path / "jobs-backup.db",
        engagement_path, tmp_path / "engagements-backup.db",
    ):
        db = connect_database(path, encryption_key=key)
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        db.close()


def test_wrong_key_does_not_open_any_encrypted_metadata_store(tmp_path):
    path = tmp_path / "engagements.db"
    store = EngagementStore(path, encryption_key=b"N" * 32)
    store.close()
    try:
        EngagementStore(path, encryption_key=b"O" * 32)
    except Exception as exc:
        assert "authenticated" in str(exc).lower()
    else:
        raise AssertionError("Wrong database key must fail closed.")



def test_production_mode_refuses_plaintext_store_creation(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUSAI_REQUIRE_ENCRYPTED_DB", "1")
    constructors = (
        (SQLiteFindingStore, "findings.db"),
        (EvidenceCatalog, "evidence.db"),
        (JobStore, "jobs.db"),
        (EngagementStore, "engagements.db"),
    )
    for constructor, filename in constructors:
        path = tmp_path / filename
        try:
            constructor(path)
        except ValueError as exc:
            assert "encryption is mandatory" in str(exc)
        else:
            raise AssertionError(f"{constructor.__name__} must fail closed without a database key.")
        assert not path.exists()
