# Audit ledger

The current hash-chained ledger is an in-memory development primitive. It records event metadata and digests, not raw request payloads or secrets. Its `verify()` method checks the local chain for accidental or detectable mutation.

This is not durable storage, tamper-proof logging, a distributed transaction log, or an authenticated time source. Production dispatch must use a durable, access-controlled, append-only audit backend with atomic writes. The policy engine is fail-closed: it does not issue an allow decision unless an audit recorder is configured and accepts the decision.
