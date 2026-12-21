# Evidence service

NexusAI separates evidence metadata from evidence bytes.

- SQLite stores immutable metadata and opaque storage references.
- A pluggable blob backend stores bytes; no plaintext filesystem backend is included.
- A backend must declare encryption-at-rest and access-control support; these declarations are configuration gates, not cryptographic proof. Deployments must independently verify encryption, ACLs, retention, and backup handling.
- The service requires a job-to-engagement lookup and rejects evidence linked to a job from another engagement.
- Capture computes SHA-256 and byte size before registering metadata.
- Reads verify both digest and size and require a successful audit record before bytes are returned.
- Capture and metadata listing also require successful audit records; failed metadata/audit registration attempts trigger best-effort rollback.
- Unreviewed evidence is not returned by default.
- Redacted evidence must be a separate derivative linked to its original evidence.
- Evidence blobs are never embedded in ordinary logs or job metadata.

The service does not automatically detect or redact secrets, credentials, or personal data. Callers must review/redact before marking evidence `redacted` or `not_required`. The service requires an audit-recorder callback for capture and read. Metadata listing and any export path added later must also be audited. This metadata catalog is not a complete production evidence-management system.
