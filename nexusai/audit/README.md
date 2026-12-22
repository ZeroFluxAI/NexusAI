# Audit ledger

NexusAI provides two hash-chained audit ledger implementations:

- `AuditLedger` is an in-memory development primitive.
- `SQLiteAuditLedger` provides transactional append and verification over a caller-owned SQLite-compatible connection.

For production, the caller must supply a SQLCipher connection opened with a deployment-managed encryption key, protect the database and backups with restrictive access controls, and retain key recovery/rotation procedures. The ledger does not store key material or raw request payloads; it stores event metadata and payload digests.

The hash chain detects modification relative to the stored chain but is not, by itself, tamper-proof against an administrator who can rewrite the database and recompute the chain. Production deployments should export signed checkpoints to an independently controlled append-only destination and use a trusted time source. The policy engine remains fail-closed when an audit recorder is not configured or rejects a decision.
