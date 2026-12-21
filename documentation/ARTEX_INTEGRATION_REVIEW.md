# ARTEX Integration Review

Status: Preliminary source-level review of the exact pinned submodule revision. No ARTEX code, container, or service was executed.

## Reviewed source revision

- Repository: `ZeroFluxAI/ARTEX`
- Pinned submodule commit: `521e0121694664128d6d6bde0832a51fe9b12a84`
- Reviewed paths: `README.md`, `SECURITY.md`, `agent/bbot_ingest.go`, `agent/bbot_ingest_tool.go`, `agent/scan_ingest.go`, `agent/worker.go`, `intercept/target_gate.go`, `db/task_scope.go`, `db/task_scope_egress.go`, `server/auth.go`, `sandbox/docker.go`, `Dockerfile.worker`, `Dockerfile.runner`, `docker-compose.yml`, `docker-compose.sandbox.yml`, and `egress-guard/README.md`.

This is not a full review of every API route, agent tool, sandbox backend, migration, or dependency.

## Security architecture observed

ARTEX is designed as a separate self-hosted service, not an in-process library. The reviewed sandbox architecture separates:
- The authenticated panel/API and PostgreSQL state.
- A runner service that alone mounts the Docker socket and requires a bearer token.
- Per-task worker containers with an internal task network.
- A per-task egress proxy that checks destinations against approved task scope.
- A recording proxy for HTTP traffic evidence.

The worker image documents a non-root UID, read-only root filesystem, dropped Linux capabilities, no-new-privileges, and a narrowly mounted task workspace. The base Compose configuration defaults `ARTEX_SANDBOX` to `required`; the panel's published ports bind to loopback by default. These are meaningful defense-in-depth controls, but they must be verified in the actual deployment configuration.

ARTEX also has a target gate that reads block rules, scope pins, and operator-approved egress grants. The gate resolves names and records resolved addresses; in sandbox-required mode the egress proxy can supply pre-resolved addresses so the gate and connection use the same validated answer. The code documents limitations in exact/fuzzy URL-rule matching and recommends domain/IP/CIDR rules for host restrictions.

## Critical ingestion trust boundary

ARTEX's own `SECURITY.md` explicitly states that `ingest_bbot` trusts the scanner output file's `scope_distance` field as-is. In `agent/bbot_ingest.go`, an event with `scope_distance == 0` is classified as in-scope; other or missing values are classified as third-party intelligence.

The ingestion tool sends those in-scope asset candidates to `insert_assets`, which applies ARTEX's `EvaluateAssetGate`. However, ARTEX documents an accepted gap: when a task has no allow-list, block rules still apply, but an unblocked host from an event marked in-scope can enter the asset graph without being re-checked against ARTEX's own scope rules.

NexusAI MUST NOT treat `scope_distance == 0`, an ARTEX asset record, or an ARTEX finding as proof that a target is authorized. Every imported host, IP, URL, and CIDR must be independently canonicalized and checked against the NexusAI engagement's own scope policy. Imported assets must not silently widen NexusAI scope.

## Integration implications

1. Keep ARTEX as an optional external service. Do not embed its Go packages or worker runtime into the NexusAI Python process.
2. Use the authenticated panel API only; never call the Docker runner directly from an adapter.
3. Require `ARTEX_SANDBOX=required`, a healthy authenticated runner, and the per-task egress proxy before creating active work.
4. Require ARTEX target gate enabled for the task. Do not accept task-level target-gate opt-out or Turbo mode for NexusAI-controlled jobs.
5. Require operator-approved scope/egress grants. Agent-created scope rows and discovered assets must not be treated as authorization.
6. Revalidate every imported BBOT/scanner asset against NexusAI policy, ignoring scanner-provided scope-distance verdicts.
7. Import ARTEX findings and traffic as tool-reported observations/evidence. NexusAI's independent validation process remains authoritative.
8. Bind ARTEX task IDs to NexusAI job IDs and retain task, worker, policy, and approval provenance.
9. Stop work through ARTEX's task/worker cancellation path and verify the worker has exited before marking the NexusAI job cancelled.
10. Run ARTEX only on a host with sufficient Docker/PostgreSQL capacity; its service stack is not appropriate as a default lightweight component on the user's 16 GB laptop.

## Licensing and distribution

The pinned repository root license is AGPL-3.0. ARTEX's separately licensed web assets and knowledge/data resources need their own inventory and review. The NexusAI distribution model, service interaction, modifications, and any redistribution must be reviewed for applicable license obligations before an adapter or bundled deployment is released. This document is not legal advice or a completed licence audit.

## Decision

ARTEX is the strongest candidate for a separate-service integration because it has a defined authenticated API, task scope gate, per-task sandbox, egress proxy, and evidence capture. It is also the heaviest integration and has a documented scanner-ingestion trust gap. Keep it optional and disabled until deployment conformance, scope revalidation, cancellation, and AGPL review are complete.

No upstream source, fork, or submodule was modified during this review.
