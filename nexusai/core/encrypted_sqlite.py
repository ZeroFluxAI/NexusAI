"""SQLCipher-backed metadata connections, encrypted backup and key rotation.

Keys are caller-managed 32-byte random values. They are passed only to
SQLCipher's in-process keying/export statements; they are never persisted in
database files, environment variables, logs or process arguments. Callers must
not enable SQL tracing that records keying/export statements.
"""
from __future__ import annotations

import os
import sqlite3
import stat
import tempfile
from pathlib import Path
from typing import Callable, Protocol


class EncryptedDatabaseError(RuntimeError):
    """Raised when encrypted metadata cannot be opened or verified."""


class DatabaseKeyProvider(Protocol):
    def get_key(self, key_id: str) -> bytes:
        """Retrieve a 32-byte key from an OS vault or external secret manager."""


class CallbackKeyProvider:
    """Thin adapter for a deployment-owned key-vault callback."""

    def __init__(self, callback: Callable[[str], bytes]) -> None:
        if not callable(callback):
            raise TypeError("Key provider callback must be callable.")
        self._callback = callback

    def get_key(self, key_id: str) -> bytes:
        if (
            not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128
            or any(ord(char) < 33 or ord(char) == 127 for char in key_id)
        ):
            raise ValueError("key_id must be a bounded non-empty string without control characters.")
        key = self._callback(key_id)
        if not isinstance(key, bytes) or len(key) != 32:
            raise EncryptedDatabaseError("Key provider did not return exactly 32 bytes.")
        return key


def connect_database_with_provider(
    database_path: str | Path,
    *,
    key_provider: DatabaseKeyProvider,
    key_id: str,
    timeout: float = 5.0,
    check_same_thread: bool = False,
):
    """Resolve a runtime key from a deployment vault and open SQLCipher."""
    getter = getattr(key_provider, "get_key", None)
    if not callable(getter):
        raise TypeError("key_provider must implement get_key(key_id).")
    if (
        not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128
        or any(ord(char) < 33 or ord(char) == 127 for char in key_id)
    ):
        raise ValueError("key_id must be a bounded non-empty string without control characters.")
    try:
        key = _validate_key(getter(key_id))
    except Exception:
        # Vault SDK errors can contain credentials, endpoint details or tokens.
        raise EncryptedDatabaseError(
            "Configured metadata key provider could not supply a valid key."
        ) from None
    return connect_database(
        database_path, encryption_key=key,
        timeout=timeout, check_same_thread=check_same_thread,
    )


def _sqlcipher():
    try:
        import sqlcipher3
    except ImportError as exc:
        raise EncryptedDatabaseError(
            "Encrypted metadata requires the 'encrypted-db' optional dependency."
        ) from exc
    return sqlcipher3


def _validate_key(key: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("SQLCipher key must contain exactly 32 bytes.")
    return key


def connect_database(
    database_path: str | Path,
    *,
    encryption_key: bytes | None = None,
    timeout: float = 5.0,
    check_same_thread: bool = False,
):
    """Open SQLite or SQLCipher. Production can require encryption by env gate."""
    if encryption_key is None:
        production_mode = os.environ.get("NEXUSAI_ENV", "").strip().lower() == "production"
        encryption_required = os.environ.get("NEXUSAI_REQUIRE_ENCRYPTED_DB") == "1" or production_mode
        if encryption_required and str(database_path) != ":memory:":
            raise EncryptedDatabaseError("Persistent metadata encryption is mandatory in this deployment.")
        connection = sqlite3.connect(
            str(database_path), timeout=timeout, isolation_level=None,
            check_same_thread=check_same_thread,
        )
        connection.row_factory = sqlite3.Row
        return connection
    key = _validate_key(encryption_key)
    driver = _sqlcipher()
    path = str(database_path)
    if path != ":memory:":
        expanded = Path(path).expanduser()
        expanded.parent.mkdir(parents=True, exist_ok=True)
        if expanded.is_symlink():
            raise ValueError("Encrypted database path must not be a symbolic link.")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0)
        if os.name == "posix":
            flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(expanded, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise ValueError("Encrypted database path must be a regular file.")
            if os.name == "posix":
                os.fchmod(descriptor, 0o600)
        finally:
            os.close(descriptor)
        path = str(expanded)
    connection = driver.connect(
        path, timeout=timeout, isolation_level=None,
        check_same_thread=check_same_thread,
    )
    try:
        connection.execute(f"PRAGMA key = \"x'{key.hex()}'\"")
        connection.execute("PRAGMA cipher_memory_security = ON")
        version = connection.execute("PRAGMA cipher_version").fetchone()
        if version is None or not version[0]:
            raise EncryptedDatabaseError("SQLCipher encryption support is unavailable.")
        # Force page authentication now; a wrong key or plaintext database
        # must fail before the application creates or mutates any schema.
        connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
        connection.row_factory = driver.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA synchronous = FULL")
        if path != ":memory:":
            connection.execute("PRAGMA journal_mode = WAL")
        return connection
    except Exception as exc:
        connection.close()
        if isinstance(exc, EncryptedDatabaseError):
            raise
        raise EncryptedDatabaseError(
            "Encrypted metadata could not be authenticated; key mismatch or plaintext database detected."
        ) from exc


def connect_database_with_provider(
    database_path: str | Path,
    *,
    key_provider: DatabaseKeyProvider,
    key_id: str,
    timeout: float = 5.0,
    check_same_thread: bool = False,
):
    """Resolve a key from a deployment-owned vault without persisting it."""
    getter = getattr(key_provider, "get_key", None)
    if not callable(getter):
        raise TypeError("key_provider must implement get_key(key_id).")
    if (
        not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128
        or any(ord(char) < 33 or ord(char) == 127 for char in key_id)
    ):
        raise ValueError("key_id must be a bounded non-empty string without control characters.")
    try:
        key = getter(key_id)
        key = _validate_key(key)
    except Exception:
        # Vault SDK errors can contain credentials, endpoint details or tokens.
        raise EncryptedDatabaseError(
            "Configured metadata key provider could not supply a valid key."
        ) from None
    return connect_database(
        database_path, encryption_key=key,
        timeout=timeout, check_same_thread=check_same_thread,
    )


def _integrity_check(connection) -> None:
    result = connection.execute("PRAGMA integrity_check").fetchone()
    if result is None or result[0] != "ok":
        raise EncryptedDatabaseError("Encrypted database failed SQLite integrity_check.")
    cipher = connection.execute("PRAGMA cipher_integrity_check").fetchall()
    if cipher and any(str(row[0]).lower() != "ok" for row in cipher):
        raise EncryptedDatabaseError("Encrypted database failed SQLCipher page authentication checks.")


def _fsync_path(path: Path) -> None:
    if os.name != "posix":
        return
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _checkpoint(connection) -> None:
    row = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    if row is not None and int(row[0]) != 0:
        raise EncryptedDatabaseError("Database WAL checkpoint is busy; refusing an incomplete backup.")


def _export_database(
    source_connection,
    destination: Path,
    *,
    destination_key: bytes,
    alias: str = "encrypted_copy",
) -> None:
    """Use SQLCipher's own export extension; never cross SQLite C-library handles."""
    if alias not in {"encrypted_copy", "backup_copy"}:
        raise ValueError("Internal SQLCipher export alias is invalid.")
    escaped_path = str(destination.resolve()).replace("'", "''")
    source_connection.execute(
        f'ATTACH DATABASE \'{escaped_path}\' AS {alias} KEY "x\'{destination_key.hex()}\'"'
    )
    try:
        source_connection.execute(f"SELECT sqlcipher_export('{alias}')")
    finally:
        source_connection.execute(f"DETACH DATABASE {alias}")


def _publish_new_file(temporary: Path, target: Path) -> None:
    """Atomically publish a new file without overwriting a raced destination."""
    if target.is_symlink() or target.exists():
        raise ValueError("Destination must remain new and must not be a symlink.")
    try:
        os.link(temporary, target, follow_symlinks=False)
    except FileExistsError as exc:
        raise ValueError("Destination appeared during atomic publication.") from exc
    except OSError as exc:
        raise EncryptedDatabaseError("Filesystem cannot safely publish a new encrypted file.") from exc
    temporary.unlink()


def backup_encrypted_database(
    source_path: str | Path,
    destination_path: str | Path,
    *,
    source_key: bytes,
    destination_key: bytes | None = None,
) -> str:
    """Create an atomic SQLCipher-encrypted backup without a plaintext copy."""
    source_key = _validate_key(source_key)
    destination_key = _validate_key(destination_key if destination_key is not None else source_key)
    source = Path(source_path).expanduser()
    target = Path(destination_path).expanduser()
    if source.resolve() == target.resolve():
        raise ValueError("Encrypted backup destination must differ from source.")
    if target.is_symlink() or target.exists():
        raise ValueError("Encrypted backup destination must be new and must not be a symlink.")
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".nexusai-encrypted-", suffix=".db", dir=target.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    source_connection = connect_database(source, encryption_key=source_key)
    try:
        _checkpoint(source_connection)
        _export_database(source_connection, temporary, destination_key=destination_key, alias="backup_copy")
        verified = connect_database(temporary, encryption_key=destination_key)
        _integrity_check(verified)
        verified.close()
        if temporary.read_bytes().startswith(b"SQLite format 3"):
            raise EncryptedDatabaseError("Encrypted backup unexpectedly has a plaintext SQLite header.")
        _publish_new_file(temporary, target)
        if os.name == "posix":
            os.chmod(target, 0o600)
        _fsync_path(target)
        return str(target)
    finally:
        source_connection.close()
        temporary.unlink(missing_ok=True)


def rotate_encrypted_database_key(
    database_path: str | Path,
    *,
    old_key: bytes,
    new_key: bytes,
    encrypted_backup_path: str | Path,
) -> str:
    """Rotate a database key after creating a separately encrypted old-key backup."""
    old_key, new_key = _validate_key(old_key), _validate_key(new_key)
    if old_key == new_key:
        raise ValueError("New SQLCipher key must differ from the current key.")
    source_path = Path(database_path).expanduser()
    backup_path = Path(encrypted_backup_path).expanduser()
    if source_path.resolve() == backup_path.resolve():
        raise ValueError("Backup path must differ from the live database.")
    backup_encrypted_database(source_path, backup_path, source_key=old_key)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{source_path.name}.rotation-", suffix=".db", dir=source_path.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    temporary.unlink(missing_ok=True)
    try:
        backup_encrypted_database(
            source_path, temporary, source_key=old_key, destination_key=new_key
        )
        verified = connect_database(temporary, encryption_key=new_key)
        _integrity_check(verified)
        verified.close()
        # WAL sidecars remain while another process/connection still has the
        # database open. Replacing the main file in that state can split
        # readers and writers across different database inodes.
        if Path(str(source_path) + "-wal").exists() or Path(str(source_path) + "-shm").exists():
            raise EncryptedDatabaseError(
                "Key rotation requires an offline database with no open connections or WAL sidecars."
            )
        os.replace(temporary, source_path)
        if os.name == "posix":
            os.chmod(source_path, 0o600)
        _fsync_path(source_path)
        return str(source_path)
    finally:
        temporary.unlink(missing_ok=True)


def encrypt_plaintext_sqlite_database(
    source_path: str | Path,
    destination_path: str | Path,
    *,
    encryption_key: bytes,
) -> str:
    """Migrate a plaintext SQLite file into a new encrypted copy.

    The original file is never changed or deleted. Migration uses SQLCipher's
    native export extension and does not create a plaintext intermediate file.
    """
    key = _validate_key(encryption_key)
    source = Path(source_path).expanduser()
    target = Path(destination_path).expanduser()
    if source.resolve() == target.resolve():
        raise ValueError("Encrypted migration destination must differ from source.")
    if source.is_symlink() or not source.is_file():
        raise ValueError("Plaintext source must be an existing regular file.")
    if target.is_symlink() or target.exists():
        raise ValueError("Encrypted migration destination must be new and not a symlink.")
    target.parent.mkdir(parents=True, exist_ok=True)
    driver = _sqlcipher()
    plain = driver.connect(
        f"file:{source.resolve()}?mode=ro", uri=True, timeout=5.0,
        isolation_level=None, check_same_thread=False,
    )
    plain.row_factory = driver.Row
    plain.execute("PRAGMA trusted_schema = OFF")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".nexusai-migrate-", suffix=".db", dir=target.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        integrity = plain.execute("PRAGMA integrity_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise EncryptedDatabaseError("Plaintext source failed integrity_check.")
        _export_database(plain, temporary, destination_key=key)
        verified = connect_database(temporary, encryption_key=key)
        _integrity_check(verified)
        verified.close()
        if temporary.read_bytes().startswith(b"SQLite format 3"):
            raise EncryptedDatabaseError("Migration produced a plaintext SQLite header.")
        _publish_new_file(temporary, target)
        if os.name == "posix":
            os.chmod(target, 0o600)
        _fsync_path(target)
        return str(target)
    finally:
        plain.close()
        temporary.unlink(missing_ok=True)


def restore_encrypted_database(
    backup_path: str | Path,
    destination_path: str | Path,
    *,
    backup_key: bytes,
    destination_key: bytes | None = None,
) -> str:
    """Restore from an encrypted backup into a new encrypted destination."""
    return backup_encrypted_database(
        backup_path, destination_path, source_key=backup_key,
        destination_key=destination_key,
    )
