# Orchestrator

The current orchestration layer contains an explicit job state-transition table and a SQLite-backed job metadata store.

The job store:
- Persists job identity, status, request digest, resource budgets, cancellation flag, and timestamps.
- Does not persist raw request bodies, credentials, or scanner output.
- Supports engagement-scoped idempotency keys.
- Applies state transitions transactionally and rejects invalid transitions.
- Records state changes in a hash-chained event table within the same SQLite transaction.
- Supports cooperative cancellation requests for running jobs.
- Exposes audit-chain verification for the stored event sequence.

The store is a single-process SQLite primitive, not a distributed scheduler. It does not claim jobs across workers, launch adapters, enforce execution timeouts, or guarantee that a running external process has stopped after cancellation is requested. The adapter runtime must poll cancellation and report confirmed termination. Database directory permissions and backups remain deployment responsibilities.
