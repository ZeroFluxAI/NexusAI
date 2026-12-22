"""Local SQLite file permission hardening helpers."""
from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import stat


def prepare_private_sqlite_path(value: str | Path, *, encrypted: bool = False) -> str:
    """Create/secure a local database file before SQLite opens it.

    On POSIX systems the database is restricted to the current user (0600).
    Symlink database paths are rejected to avoid chmod/open side effects on an
    unrelated target. Production mode refuses plaintext path creation before
    a file is created; encrypted callers must explicitly pass encrypted=True.
    Windows ACLs are managed by the operating system/user;
    chmod alone is not treated as an ACL security boundary there.
    """
    path = Path(value).expanduser()
    if type(encrypted) is not bool:
        raise TypeError("encrypted must be a boolean.")
    encryption_required = (
        os.environ.get("NEXUSAI_REQUIRE_ENCRYPTED_DB") == "1"
        or os.environ.get("NEXUSAI_ENV", "").strip().lower() == "production"
    )
    if str(path) != ":memory:" and encryption_required and not encrypted:
        raise ValueError("Persistent metadata encryption is mandatory; refusing to create a plaintext database file.")
    if path.is_symlink():
        raise ValueError("SQLite database path must not be a symbolic link.")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0)
    if os.name == "posix":
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        raise ValueError("SQLite database path could not be opened safely.") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("SQLite database path must be a regular file.")
        if os.name == "posix":
            os.fchmod(descriptor, 0o600)
    finally:
        os.close(descriptor)
    return str(path)


def backup_sqlite_connection(
    connection: sqlite3.Connection,
    destination: str | Path,
    *,
    source_path: str | Path | None = None,
) -> str:
    """Create an integrity-checked, atomic, owner-only SQLite backup.

    SQLite's online backup API captures a consistent snapshot, including
    committed WAL content. The destination is replaced only after integrity
    verification succeeds. The backup remains plaintext SQLite data.
    """
    import tempfile

    target = Path(destination).expanduser()
    encryption_required = (
        os.environ.get("NEXUSAI_REQUIRE_ENCRYPTED_DB") == "1"
        or os.environ.get("NEXUSAI_ENV", "").strip().lower() == "production"
    )
    if encryption_required:
        raise ValueError("Plaintext SQLite backups are disabled when metadata encryption is required.")
    if str(destination) == ":memory:":
        raise ValueError("Backup destination must be a filesystem path.")
    if target.is_symlink():
        raise ValueError("Backup destination must not be a symbolic link.")
    target.parent.mkdir(parents=True, exist_ok=True)
    if source_path is not None and target.resolve() == Path(source_path).expanduser().resolve():
        raise ValueError("Backup destination must differ from the source database.")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".backup", dir=target.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        if os.name == "posix":
            os.chmod(temporary, 0o600)
        backup = sqlite3.connect(str(temporary))
        try:
            connection.backup(backup)
            result = backup.execute("PRAGMA integrity_check").fetchone()
            if result is None or result[0] != "ok":
                raise RuntimeError("SQLite backup failed its integrity check.")
        finally:
            backup.close()
        os.replace(temporary, target)
        if os.name == "posix":
            os.chmod(target, 0o600)
        with target.open("rb") as stream:
            os.fsync(stream.fileno())
        return str(target)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
