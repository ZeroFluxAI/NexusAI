# Security Model

## Security requirements

- Explicit authorization for every assessment.
- Scope allowlists and deny-by-default behavior.
- No unrestricted autonomous exploitation.
- Human approval for intrusive or potentially destructive actions.
- Configurable timeouts, rate limits, and execution budgets.
- Safe handling and redaction of credentials and tokens.
- No secrets committed to source control.
- Evidence provenance and audit logs.
- Clear separation between tool output and AI interpretation.
- Safe failure when policy or authorization cannot be established.

## Finding confidence

A finding must distinguish:
- Observed: directly returned by a tool.
- Validated: independently confirmed.
- Inferred: derived from correlated evidence.
- Unverified: requires further investigation.

AI explanations must not silently upgrade an unverified result to a confirmed finding.

## Scope

NexusAI is intended for systems the operator owns or is explicitly authorized to assess. It must not provide a mechanism to evade authorization controls.


## Local data at rest

The SQLite finding and evidence metadata catalogs are not application-encrypted. On POSIX, database files are restricted to owner-only permissions and symlink paths are rejected. File permissions are not encryption and do not protect against privileged access, compromised accounts, snapshots, or exposed backups. Production deployments must use encrypted volumes/backups and verify host ACLs. `EncryptedFileBlobStore` is available as an optional AES-256-GCM backend. It uses caller-supplied 32-byte keys, authenticated encryption, atomic writes, and owner-only POSIX file modes; the key is not persisted by the backend. Deployments must keep the key outside the evidence directory and establish key rotation/recovery. The SQLite finding/evidence metadata catalogs remain unencrypted. The BlobStore protocol declarations alone are not proof of deployment configuration.
