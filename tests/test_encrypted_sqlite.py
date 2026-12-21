import sqlite3
from pathlib import Path

import pytest

from nexusai.core.sqlite_security import backup_sqlite_connection, prepare_private_sqlite_path
from nexusai.core.encrypted_sqlite import (
    CallbackKeyProvider,
    EncryptedDatabaseError,
    backup_encrypted_database,
    connect_database,
    connect_database_with_provider,
    encrypt_plaintext_sqlite_database,
    restore_encrypted_database,
    rotate_encrypted_database_key,
)


def test_sqlcipher_database_is_encrypted_and_rejects_wrong_key(tmp_path):
    path = tmp_path / "private.sqlite"
    key = b"A" * 32
    connection = connect_database(path, encryption_key=key)
    connection.execute("CREATE TABLE secrets(value TEXT NOT NULL)")
    connection.execute("INSERT INTO secrets VALUES(?)", ("sensitive-content-should-not-leak",))
    connection.close()

    raw = path.read_bytes()
    assert not raw.startswith(b"SQLite format 3")
    assert b"sensitive-content-should-not-leak" not in raw
    reopened = connect_database(path, encryption_key=key)
    assert reopened.execute("SELECT value FROM secrets").fetchone()[0] == "sensitive-content-should-not-leak"
    reopened.close()
    with pytest.raises(EncryptedDatabaseError):
        connect_database(path, encryption_key=b"B" * 32)


def test_encrypted_backup_restore_and_key_rotation(tmp_path):
    source = tmp_path / "source.db"
    backup = tmp_path / "backup.db"
    restored = tmp_path / "restored.db"
    old_key, new_key = b"C" * 32, b"D" * 32
    db = connect_database(source, encryption_key=old_key)
    db.execute("CREATE TABLE records(id INTEGER PRIMARY KEY, value TEXT)")
    db.execute("INSERT INTO records(value) VALUES('private')")
    db.close()

    backup_encrypted_database(source, backup, source_key=old_key)
    assert not backup.read_bytes().startswith(b"SQLite format 3")
    restore_encrypted_database(backup, restored, backup_key=old_key, destination_key=new_key)
    restored_db = connect_database(restored, encryption_key=new_key)
    assert restored_db.execute("SELECT value FROM records").fetchone()[0] == "private"
    restored_db.close()

    rotate_encrypted_database_key(
        source, old_key=old_key, new_key=new_key,
        encrypted_backup_path=tmp_path / "pre-rotation.db",
    )
    rotated = connect_database(source, encryption_key=new_key)
    assert rotated.execute("SELECT value FROM records").fetchone()[0] == "private"
    rotated.close()
    with pytest.raises(EncryptedDatabaseError):
        connect_database(source, encryption_key=old_key)


def test_plaintext_migration_keeps_source_and_creates_encrypted_copy(tmp_path):
    source = tmp_path / "legacy.sqlite"
    target = tmp_path / "encrypted.sqlite"
    plain = sqlite3.connect(source)
    plain.execute("CREATE TABLE legacy(value TEXT)")
    plain.execute("INSERT INTO legacy VALUES('legacy-sensitive-value')")
    plain.commit()
    plain.close()

    encrypt_plaintext_sqlite_database(source, target, encryption_key=b"E" * 32)
    assert source.read_bytes().startswith(b"SQLite format 3")
    assert not target.read_bytes().startswith(b"SQLite format 3")
    assert b"legacy-sensitive-value" not in target.read_bytes()
    encrypted = connect_database(target, encryption_key=b"E" * 32)
    assert encrypted.execute("SELECT value FROM legacy").fetchone()[0] == "legacy-sensitive-value"
    encrypted.close()


def test_callback_key_provider_validates_key_and_key_id():
    provider = CallbackKeyProvider(lambda key_id: b"F" * 32 if key_id == "metadata-v1" else b"short")
    assert provider.get_key("metadata-v1") == b"F" * 32
    with pytest.raises(EncryptedDatabaseError):
        provider.get_key("metadata-v2")
    with pytest.raises(ValueError):
        provider.get_key("")


def test_persistent_metadata_encryption_can_be_required(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUSAI_REQUIRE_ENCRYPTED_DB", "1")
    with pytest.raises(EncryptedDatabaseError, match="mandatory"):
        connect_database(tmp_path / "unencrypted.db")
    # In-memory databases are intentionally permitted for ephemeral tests.
    memory = connect_database(":memory:")
    memory.execute("SELECT 1")
    memory.close()



def test_production_environment_requires_encrypted_metadata_and_vault_provider(tmp_path, monkeypatch):
    from nexusai.core.encrypted_sqlite import CallbackKeyProvider

    monkeypatch.setenv("NEXUSAI_ENV", "production")
    with pytest.raises(EncryptedDatabaseError, match="mandatory"):
        connect_database(tmp_path / "production.db")
    provider = CallbackKeyProvider(lambda key_id: b"R" * 32 if key_id == "nexusai-prod" else b"")
    db = connect_database_with_provider(
        tmp_path / "vault.db", key_provider=provider, key_id="nexusai-prod"
    )
    db.execute("CREATE TABLE marker(value TEXT)")
    db.execute("INSERT INTO marker VALUES('encrypted')")
    db.close()
    assert not (tmp_path / "vault.db").read_bytes().startswith(b"SQLite format 3")



def test_vault_callback_provider_opens_encrypted_database_without_persisting_key(tmp_path):
    key = b"V" * 32
    provider = CallbackKeyProvider(lambda key_id: key if key_id == "metadata-prod-v1" else b"")
    path = tmp_path / "vault.db"
    db = connect_database_with_provider(
        path, key_provider=provider, key_id="metadata-prod-v1"
    )
    db.execute("CREATE TABLE private_data(value TEXT)")
    db.execute("INSERT INTO private_data VALUES('vault-backed')")
    db.close()
    assert not path.read_bytes().startswith(b"SQLite format 3")
    assert b"vault-backed" not in path.read_bytes()
    with pytest.raises(EncryptedDatabaseError):
        connect_database_with_provider(
            path, key_provider=provider, key_id="unknown"
        )


def test_vault_provider_errors_are_sanitized(tmp_path):
    def broken_provider(_key_id):
        raise RuntimeError("access_token=secret-value")

    with pytest.raises(EncryptedDatabaseError) as error:
        connect_database_with_provider(
            tmp_path / "vault-failure.db",
            key_provider=CallbackKeyProvider(broken_provider),
            key_id="metadata-prod",
        )
    assert "secret-value" not in str(error.value)
    assert "access_token" not in str(error.value)


def test_vault_key_identifier_rejects_control_characters():
    provider = CallbackKeyProvider(lambda _key_id: b"K" * 32)
    with pytest.raises(ValueError, match="control characters"):
        provider.get_key("metadata\nprod")



def test_production_path_preparation_refuses_to_create_plaintext_file(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUSAI_ENV", "production")
    path = tmp_path / "must-not-exist.sqlite"
    with pytest.raises(ValueError, match="encryption is mandatory"):
        prepare_private_sqlite_path(path)
    assert not path.exists()

    # Explicit encrypted setup is permitted; connect_database authenticates
    # the key before schema access and applies SQLCipher encryption.
    prepared = prepare_private_sqlite_path(path, encrypted=True)
    assert Path(prepared).exists()
    database = connect_database(prepared, encryption_key=b"R" * 32)
    database.execute("CREATE TABLE protected(value TEXT)")
    database.close()
    assert not path.read_bytes().startswith(b"SQLite format 3")



def test_production_mode_disables_plaintext_sqlite_backup(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUSAI_ENV", "production")
    connection = sqlite3.connect(":memory:")
    destination = tmp_path / "plaintext-backup.sqlite"
    with pytest.raises(ValueError, match="Plaintext SQLite backups are disabled"):
        backup_sqlite_connection(connection, destination)
    assert not destination.exists()
    connection.close()


def test_key_rotation_refuses_database_with_other_open_connections(tmp_path):
    source = tmp_path / "active.db"
    old_key, new_key = b"1" * 32, b"2" * 32
    active = connect_database(source, encryption_key=old_key)
    active.execute("CREATE TABLE active_data(value TEXT)")
    active.execute("INSERT INTO active_data VALUES('still-open')")
    with pytest.raises(EncryptedDatabaseError, match="offline database"):
        rotate_encrypted_database_key(
            source, old_key=old_key, new_key=new_key,
            encrypted_backup_path=tmp_path / "active-before-rotation.db",
        )
    assert active.execute("SELECT value FROM active_data").fetchone()[0] == "still-open"
    active.close()
    reopened = connect_database(source, encryption_key=old_key)
    assert reopened.execute("SELECT value FROM active_data").fetchone()[0] == "still-open"
    reopened.close()


def test_vault_backed_key_lifecycle_backup_restore_and_rotation(tmp_path):
    from nexusai.core.key_management import DatabaseKeyLifecycle

    keys = {"v1": b"1" * 32, "v2": b"2" * 32}
    lifecycle = DatabaseKeyLifecycle(CallbackKeyProvider(lambda key_id: keys[key_id]))
    source = tmp_path / "vault-source.db"
    backup = tmp_path / "vault-backup.db"
    restored = tmp_path / "vault-restored.db"
    db = connect_database(source, encryption_key=keys["v1"])
    db.execute("CREATE TABLE secrets(value TEXT)")
    db.execute("INSERT INTO secrets VALUES('vault-private')")
    db.close()

    lifecycle.backup(source, backup, key_id="v1")
    lifecycle.restore(
        backup, restored, backup_key_id="v1", destination_key_id="v2",
    )
    restored_db = connect_database(restored, encryption_key=keys["v2"])
    assert restored_db.execute("SELECT value FROM secrets").fetchone()[0] == "vault-private"
    restored_db.close()

    lifecycle.rotate(
        source, old_key_id="v1", new_key_id="v2",
        encrypted_backup_path=tmp_path / "pre-rotation.db",
    )
    rotated = connect_database(source, encryption_key=keys["v2"])
    assert rotated.execute("SELECT value FROM secrets").fetchone()[0] == "vault-private"
    rotated.close()
    with pytest.raises(EncryptedDatabaseError):
        connect_database(source, encryption_key=keys["v1"])
