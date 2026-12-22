# Evidence service

NexusAI separates evidence metadata from evidence bytes.

- SQLite stores immutable metadata and opaque storage references.
- `EncryptedFileBlobStore` provides an optional local AES-256-GCM backend; its key is supplied by the caller and is never written beside the blobs.
- Install with `pip install -e ".[secure-storage]"` (or include the extra in the application environment).
- The encrypted backend authenticates each blob, uses random nonces, writes atomically, and applies owner-only directory/file modes on POSIX. The key must be kept in an OS credential store or external secret manager, separately from the evidence directory.
- SQLite metadata remains unencrypted. Encrypted blob files and their backups still require protected host storage and key backup/rotation procedures. Backend capability declarations are not a substitute for deployment verification.
- The service requires a job-to-engagement lookup and rejects evidence linked to a job from another engagement.
- Capture computes SHA-256 and byte size before registering metadata.
- Reads verify both digest and size and require a successful audit record before bytes are returned.
- Capture and metadata listing also require successful audit records; failed metadata/audit registration attempts trigger best-effort rollback.
- Unreviewed evidence is not returned by default.
- Redacted evidence must be a separate derivative linked to its original evidence.
- Evidence blobs are never embedded in ordinary logs or job metadata.

The service does not automatically detect or redact secrets, credentials, or personal data. Callers must review/redact before marking evidence `redacted` or `not_required`. The service requires an audit-recorder callback for capture and read. Metadata listing and any export path added later must also be audited. This metadata catalog is not a complete production evidence-management system.
