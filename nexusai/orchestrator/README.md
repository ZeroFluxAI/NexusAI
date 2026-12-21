# Orchestrator

The current orchestration layer contains an explicit job state-transition table, a SQLite-backed job metadata store, and a policy-to-job coordinator.

The job store:
- Persists job identity, status, request digest, resource budgets, cancellation flag, policy decision ID/version/expiry, approval reference, and timestamps.
- Does not persist raw request bodies, credentials, or scanner output.
- Supports engagement-scoped idempotency keys.
- Applies state transitions transactionally and rejects invalid transitions.
- Prevents generic status updates from setting jobs to authorized or running.
- Requires a successful, unexpired policy decision with an exact matching request digest before authorization.
- Requires the same policy version and an unexpired policy lease before starting a job.
- Supports cooperative cancellation and periodic execution-guard checks for running jobs.
- Records state changes in a hash-chained event table in the same SQLite transaction.
- Exposes audit-chain verification for the stored event sequence.

The coordinator connects policy evaluation to job state. It creates jobs, evaluates scope and approvals, binds successful policy decisions to job records, and exposes start/guard/finish transitions. It never launches an adapter or security tool.

This remains a single-process SQLite primitive, not a distributed scheduler. It does not claim jobs across workers, store protected request payloads, launch adapters, enforce process-level timeouts, or guarantee that a running external process has stopped after cancellation is requested. The future adapter runtime must poll the execution guard/cancellation state and report confirmed termination. Database directory permissions and backups remain deployment responsibilities.
