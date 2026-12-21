from pathlib import Path
import os
import sqlite3
import stat

import pytest

from nexusai.evidence.service import EvidenceCatalog


def test_evidence_catalog_backup_is_integrity_checked_and_reopenable(tmp_path: Path):
    source = tmp_path / "evidence.sqlite"
    destination = tmp_path / "backups" / "evidence-copy.sqlite"
    with EvidenceCatalog(source) as catalog:
        assert catalog.backup_to(destination) == str(destination)
        with pytest.raises(ValueError, match="differ from the source"):
            catalog.backup_to(source)

    connection = sqlite3.connect(destination)
    try:
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    finally:
        connection.close()

    with EvidenceCatalog(destination):
        pass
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
