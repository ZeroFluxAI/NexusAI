# Encrypted metadata, backups and key management

Status: SQLCipher-backed metadata connections, encrypted backups, plaintext
migration and key rotation are implemented. Deployment key-vault integration
and operational recovery drills remain deployment responsibilities.

## Encrypted database support

Install the optional dependency:

    pip install -e ".[encrypted-db,secure-storage]"

The sqlcipher3 driver encrypts SQLite metadata pages. The following stores
accept an encryption_key argument:

- SQLiteFindingStore
- EvidenceCatalog
- JobStore
- EngagementStore
- PodmanWorkerSupervisor (as the separate database_key)

Keys must be 32 random bytes. They are passed at runtime and are not persisted
in configuration, database rows, logs, argv or backups. The encrypted backend
uses SQLCipher's native export extension for backup/migration, avoiding a
plaintext intermediate copy.

## Production fail-closed switch

Set either:

- NEXUSAI_ENV=production, or
- NEXUSAI_REQUIRE_ENCRYPTED_DB=1

When a persistent metadata store is opened without an encryption key, the path-preparation helper refuses to create a plaintext file and the connection helper refuses to open it. In-memory databases remain available for ephemeral tests.

Without these environment settings, omitting encryption_key retains ordinary
SQLite behavior for development and backward-compatible tests. Production
deployments must pass keys to every persistent store and enable the fail-closed
switch.

## Key providers

DatabaseKeyProvider defines a deployment-owned get_key(key_id) interface.
CallbackKeyProvider adapts an OS credential vault or external secret manager
callback. connect_database_with_provider resolves a key without persisting
it. There is no built-in OS keyring or cloud-vault client; deployment owners
must implement and test that callback.

Use separate keys for metadata encryption, evidence-blob encryption, and
attestation signing. Do not reuse a human password as a database key.

## Backup, restore and migration

- backup_encrypted_database creates an encrypted backup and can re-encrypt
  it under a destination key.
- restore_encrypted_database restores to a new encrypted destination.
- encrypt_plaintext_sqlite_database copies a legacy plaintext database to a
  new encrypted file; the original is not modified or deleted.
- rotate_encrypted_database_key first creates a separately encrypted
  old-key backup, exports the live database under the new key, verifies
  integrity, then atomically replaces the live file.

Key rotation also refuses to replace a database while WAL sidecars indicate another connection is still open. Stop the application and close every store before migrating or rotating. Verify
the new database and restore path before retiring the old key. Keep the old
encrypted backup and old key until recovery has been tested. Loss of the only
valid key makes the database unrecoverable.

## Evidence bytes

EncryptedFileBlobStore separately uses AES-256-GCM with caller-managed
32-byte key material, authenticated headers, random nonces, atomic writes and
owner-only POSIX permissions. The key must be held outside the blob directory.
Worker stdout and report artifacts are stored through this encrypted backend.

## Residual risks

- SQLCipher encrypts metadata files, but application-level access control,
  host hardening, backup retention, key-vault availability, key rotation and
  restore drills still require deployment validation.
- Keys are present in process memory while stores are open.
- A compromised process with access to the key and database can read data.
- Existing plaintext files are not auto-migrated. Explicit migration is
  required before enabling production mode.
- The metadata key is not automatically fetched by each store constructor;
  callers must retrieve it from the configured provider and pass it in.
