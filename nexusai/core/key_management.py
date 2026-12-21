"""Deployment key-vault lifecycle for encrypted NexusAI metadata databases."""
from __future__ import annotations

from pathlib import Path

from nexusai.core.encrypted_sqlite import (
    DatabaseKeyProvider, EncryptedDatabaseError,
    backup_encrypted_database, restore_encrypted_database,
    rotate_encrypted_database_key,
)


class DatabaseKeyLifecycle:
    """Vault-backed encrypted backup, offline rotation and restore operations.

    The deployment must quiesce all processes using the database before
    rotation. Old keys must remain available until backup restore has been
    tested and the retention window has elapsed. This helper never exports
    keys or writes them to disk.
    """

    def __init__(self, provider: DatabaseKeyProvider) -> None:
        if not callable(getattr(provider, "get_key", None)):
            raise TypeError("provider must implement get_key(key_id).")
        self._provider = provider

    @staticmethod
    def _key_id(value: str) -> str:
        if (
            not isinstance(value, str) or not value.strip() or len(value) > 128
            or any(ord(char) < 33 or ord(char) == 127 for char in value)
        ):
            raise ValueError("key ID must be a bounded non-empty identifier.")
        return value

    def _key(self, key_id: str) -> bytes:
        key_id = self._key_id(key_id)
        try:
            key = self._provider.get_key(key_id)
        except Exception:
            raise EncryptedDatabaseError("Deployment key provider could not resolve the requested key.") from None
        if not isinstance(key, bytes) or len(key) != 32:
            raise EncryptedDatabaseError("Deployment key provider returned an invalid database key.")
        return key

    def backup(self, database_path: str | Path, backup_path: str | Path, *, key_id: str) -> str:
        return backup_encrypted_database(
            database_path, backup_path, source_key=self._key(key_id),
        )

    def rotate(
        self,
        database_path: str | Path,
        *,
        old_key_id: str,
        new_key_id: str,
        encrypted_backup_path: str | Path,
    ) -> str:
        old_id, new_id = self._key_id(old_key_id), self._key_id(new_key_id)
        if old_id == new_id:
            raise ValueError("Rotation requires distinct old and new key IDs.")
        old_key, new_key = self._key(old_id), self._key(new_id)
        if old_key == new_key:
            raise ValueError("Rotation requires a cryptographically different key value.")
        return rotate_encrypted_database_key(
            database_path, old_key=old_key, new_key=new_key,
            encrypted_backup_path=encrypted_backup_path,
        )

    def restore(
        self,
        backup_path: str | Path,
        destination_path: str | Path,
        *,
        backup_key_id: str,
        destination_key_id: str,
    ) -> str:
        return restore_encrypted_database(
            backup_path, destination_path,
            backup_key=self._key(backup_key_id),
            destination_key=self._key(destination_key_id),
        )
