# Adapter Contract

Status: Proposed contract, version 1.

Adapters isolate third-party tools. They are translation and execution boundaries, never authorities.

## Required lifecycle

Every adapter exposes:
- describe(): identity, version, capabilities, schema IDs, runtime requirements, and side effects.
- health(): readiness and bounded diagnostics without secrets.
- plan(request): a non-executing plan; planning must not contact targets or mutate state.
- execute(request, context): execute only an exactly authorized request.
- cancel(job_id): best-effort cancellation and explicit final state.
- close(): release owned resources.

Implementations may be synchronous or asynchronous, but semantics are mandatory.

## Request envelope

Include request_id, job_id, engagement_id, capability_id and version, canonical targets, operation parameters, immutable request_digest, policy decision reference and timestamp, approval reference when required, deadline, timeout, concurrency limit, output-byte limit, operation budget, and cancellation reference.

Reject missing, expired, mismatched, or malformed authorization context. Never accept targets or operations supplied only as free-form model text.

## Response envelope

Include job_id, adapter_id and version, capability_id, status (succeeded, failed, cancelled, timed_out, partial), start/finish timestamps, structured observations, evidence references, bounded diagnostics, operation/byte/time counters, and stable error codes. Partial output must be labeled partial. An adapter cannot mark its own observation independently validated.

## Responsibilities

The core owns authorization, scope, approval, budgets, job state, and audit. Adapters own safe process invocation, input validation, output parsing, cancellation propagation, and adapter-local limits. Neither assumes the other enforced a control without an explicit verifiable contract.

The orchestrator re-checks policy immediately before dispatch. The adapter verifies the authorization context matches the received request. Failure to verify means fail closed.

## Isolation

- Run each integration in its own environment or isolated service.
- No unrestricted shell, host filesystem, Docker socket, or inherited environment secrets by default.
- Invoke executables with argument arrays, never shell-concatenated strings.
- Use dedicated access-controlled working directories.
- Bound CPU, memory, process count, file size, runtime, and output.
- Restrict network egress to authorized destinations and required control-plane endpoints.
- Pass secrets through a secret broker or short-lived scoped handles, never command-line arguments or logs.
- Clean temporary files under a defined retention policy.

Unknown adapter, unsupported version, failed health check, invalid schema, missing decision, approval mismatch, budget exhaustion, timeout, or cancellation prevents further dispatch. No silent fallback to broader capabilities is permitted.

Retries require idempotency or proof of safety, remain within the engagement budget, and are separately audited. An integration stays disabled until contract and isolation conformance checks pass.