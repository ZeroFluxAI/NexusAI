# Orchestrator

The current orchestration layer contains an explicit job state-transition table, a SQLite-backed job metadata store, and a policy-to-job coordinator.

The job store uses SQLite schema version 4 and creates a separate immutable resolved-address table when an allow decision is bound to a job. Existing jobs migrated from older schemas receive a legacy-unbound adapter identity and CRITICAL risk classification; they cannot be dispatched as current adapter jobs.

The job store:
- Persists job identity, authorized capability risk and adapter versions, request digest, resource budgets, policy decision ID/version/expiry, approval reference, resolved policy-approved IP addresses, and timestamps.
- Does not persist raw request bodies, credentials, or scanner output.
- Supports engagement-scoped idempotency keys.
- Applies state transitions transactionally and rejects invalid transitions.
- Prevents generic status updates from setting jobs to authorized or running.
- Requires a successful, unexpired policy decision with an exact matching request digest before authorization.
- Requires the same policy version and an unexpired policy lease before starting a job.
- Supports cooperative cancellation and periodic execution-guard checks for running jobs.
- Exposes a read-only running-job inventory so a supervisor can reconcile jobs
  left RUNNING after process, host or supervisor failure; this inventory does
  not itself authorize marking a job complete.
- Records state changes in a hash-chained event table in the same SQLite transaction.
- Exposes audit-chain verification for the stored event sequence. The single event-append boundary re-verifies the complete chain before every append, so cancellation, lease-expiry, state-transition and worker-lifecycle paths all fail closed instead of extending a corrupt ledger. The authorization event digest also binds the sorted resolved-IP allowlist; dispatch rechecks this digest and the full audit chain before accepting a live authorization snapshot.
- Appends allowlisted worker lifecycle events (attestation, start, completion,
  output capture, successful/failed observation linkage, observation-audit failures and termination outcome) to the same
  durable hash chain without storing raw output or secrets.
- Creates a dispatch-authorization snapshot only from a persisted, non-cancelled running job with a matching policy version and live lease. Callers cannot substitute a model-generated decision or approval reference.

The coordinator connects policy evaluation to job state. It creates jobs, evaluates scope and approvals, binds successful policy decisions to job records, and exposes durable job lookup, start/dispatch-authorization/guard/finish operations. It never launches an adapter or security tool. The separate runtime dispatcher coordinates an injected supervisor using these operations.

A dispatch-authorization snapshot is short-lived by construction: it carries the persisted request digest, engagement ID, capability ID, adapter identity/version, capability version/risk, resource budget, policy-approved resolved IP addresses, decision ID, approval reference, policy version and expiry. The worker gate compares the launch specification against all of those persisted job attributes before it will provision or start a worker. The worker launch gate must recheck the durable execution guard before provisioning, after attestation and immediately before start; the supervisor must continue polling that guard while the worker runs.

This remains a single-process SQLite primitive, not a distributed scheduler. It does not claim jobs across workers, store protected request payloads, launch adapters, enforce process-level timeouts, or guarantee that a running external process has stopped after cancellation is requested. The runtime dispatcher passes the execution guard to the supervisor, validates the returned worker identity and output bound, and records the terminal job outcome. The future concrete supervisor must enforce process-tree limits and report confirmed termination; the protocol alone does not prove that it does so. Database directory permissions and backups remain deployment responsibilities.
