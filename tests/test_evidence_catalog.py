from pathlib import Path
import os
import sqlite3
import stat
import hashlib
import uuid

import pytest

from nexusai.evidence.service import (
    EvidenceCatalog, EvidenceKind, EvidenceRef, RedactionState,
)


def test_evidence_catalog_backup_is_integrity_checked_and_reopenable(tmp_path: Path):
    source = tmp_path / "evidence.sqlite"
    destination = tmp_path / "backups" / "evidence-copy.sqlite"
    evidence_id = str(uuid.uuid4())
    engagement_id = str(uuid.uuid4())
    job_id = str(uuid.uuid4())
    record = EvidenceRef(
        evidence_id=evidence_id,
        engagement_id=engagement_id,
        kind=EvidenceKind.LOG,
        storage_ref="opaque-evidence-ref",
        sha256=hashlib.sha256(b"fixture").hexdigest(),
        size_bytes=7,
        collected_at="2026-12-21T12:00:00Z",
        source_job_id=job_id,
        redaction_state=RedactionState.NOT_REQUIRED,
        media_type="text/plain",
    )
    with EvidenceCatalog(source) as catalog:
        catalog.register(record)
        assert catalog.backup_to(destination) == str(destination)
        with pytest.raises(ValueError, match="differ from the source"):
            catalog.backup_to(source)

    connection = sqlite3.connect(destination)
    try:
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    finally:
        connection.close()

    with EvidenceCatalog(destination) as restored:
        assert restored.get(evidence_id) == record
    if os.name == "posix":
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600


def test_evidence_catalog_rejects_symlink_database_path(tmp_path: Path):
    target = tmp_path / "keep.sqlite"
    target.write_text("preserve", encoding="utf-8")
    link = tmp_path / "linked.sqlite"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable on this platform.")
    with pytest.raises(ValueError, match="symbolic link"):
        EvidenceCatalog(link)
    assert target.read_text(encoding="utf-8") == "preserve"
