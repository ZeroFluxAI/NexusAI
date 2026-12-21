"""Local SQLite file permission hardening helpers."""
from __future__ import annotations

import os
from pathlib import Path


def prepare_private_sqlite_path(value: str | Path) -> str:
    """Create/secure a local database file before SQLite opens it.

    On POSIX systems the database is restricted to the current user (0600).
    Symlink database paths are rejected to avoid chmod/open side effects on an
    unrelated target. Windows ACLs are managed by the operating system/user;
    chmod alone is not treated as an ACL security boundary there.
    """
    path = Path(value).expanduser()
    if path.is_symlink():
        raise ValueError("SQLite database path must not be a symbolic link.")
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(descriptor)
    if os.name == "posix":
        os.chmod(path, 0o600)
    return str(path)
