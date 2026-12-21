# Evidence service

NexusAI separates evidence metadata from evidence bytes.

- SQLite stores immutable metadata and opaque storage references.
- A pluggable blob backend stores bytes; no plaintext filesystem backend is included.
- A backend must provide encryption at rest, access controls, retention, and secure backup handling.
- Capture computes SHA-256 and byte size before registering metadata.
- Reads verify both digest and size.
- Unreviewed evidence is not returned by default.
- Redacted evidence must be a separate derivative linked to its original evidence.
- Evidence blobs are never embedded in ordinary logs or job metadata.

The service does not automatically detect or redact secrets, credentials, or personal data. Callers must review/redact before marking evidence `redacted` or `not_required`. The caller must also audit evidence capture, read, and export actions. This metadata catalog is not a complete production evidence-management system.
