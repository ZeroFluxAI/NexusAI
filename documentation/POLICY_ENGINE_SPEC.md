# Policy Engine Specification

Status: Proposed contract, version 1. Default posture: deny unless every required check succeeds.

The policy engine is the sole authority for dispatch. Models, adapters, UI clients, imported results, and engagement labels cannot grant permission.

## Decision inputs

Authenticate actor and role; active engagement; exact capability and version; canonical target set and parameters; allow and deny rules; risk and side effects; approval state and request digest; budgets; adapter health and isolation; evaluation time and policy version.

Return allow or deny, stable reason code, policy version, request digest, rule references, and short expiry. An allow is valid only for the exact request digest.

## Evaluation sequence

1. Authenticate actor and role.
2. Confirm engagement exists and is active.
3. Validate request and capability schemas; reject unknown operations.
4. Canonicalize targets and reject ambiguity.
5. Resolve network destinations under configured resolver policy.
6. Apply explicit deny rules before allow rules.
7. Ensure every target and operation is covered by an allow rule.
8. Enforce risk tier and required human approval.
9. Enforce per-job and engagement-wide budgets.
10. Verify adapter health, version, isolation, and capability.
11. Emit an auditable decision.

Any error, timeout, ambiguity, missing data, unconfigured role, missing resolver, or unavailable dependency denies execution. Role-to-capability allowlists start empty. The caller must provide authenticated principal context from the trusted authentication layer; a string supplied by an untrusted client is not authentication.

## Target handling

Normalize hostnames with a consistent IDNA profile and lowercase DNS form. Parse IPs and CIDRs with a standards-compliant parser. Parse URLs into scheme, host, port, path, and user-info; reject embedded credentials and unsupported schemes. Reject control characters, malformed encodings, ambiguous numeric host forms, and invalid ports.

Resolve hostnames through an explicitly injected, bounded resolver immediately before dispatch and record the answer set and resolver time. The policy engine does not perform implicit DNS lookups. Host rules are exact or a single leading subdomain wildcard; arbitrary glob patterns are rejected. URL matching is host-based in this v1 contract; path-level URL authorization is not yet implemented. Re-check redirects and newly discovered destinations; redirects cannot expand scope. Compare resolved addresses with explicit scope and network policy, not only the original hostname.

Block loopback, private, link-local, multicast, unspecified, reserved, and cloud metadata destinations by default. A dedicated isolated-lab profile may permit narrowly enumerated ranges, never globally disable these protections. DNS rebinding and time-of-check/time-of-use risks require pinning or revalidating the actual connection destination. If that cannot be enforced, deny or require a safer adapter.

Repository authorization applies to canonical repository identity and immutable commit/ref context where needed. A repository URL does not authorize scanning its deployment infrastructure.

## Risk and approval

- read_only: static metadata and local parsing; scope and budget.
- low: low-rate non-invasive checks; scope, budget, audit.
- moderate: bounded active probing; explicit engagement permission and rate limits.
- high: fuzzing, authenticated testing, exploit validation, credential testing; per-operation human approval.
- critical: destructive, state-changing, persistence, or availability-impacting operations; deny by default, dedicated lab policy and explicit approval.

Uncertain effects use the higher plausible tier. Approval binds exact request digest, targets, capability version, and budget; it expires, is single-use, and can be revoked. Any material change invalidates it.

## Budgets and enforcement

Every job has bounded duration, operation count, concurrency, and output/artifact size at the policy layer. Runtime enforcement of memory, CPU, child processes, retries, and redirect depth remains an orchestrator/adapter responsibility. The policy engine also applies configurable hard ceilings, not just caller-provided budgets. Engagement-wide budgets prevent splitting work across jobs to evade limits. Update counters atomically before dispatch.

Evaluate at plan time and immediately before execution. Long jobs require periodic lease checks. Revocation, pause, or policy change triggers cancellation where supported, with cancellation certainty recorded.

Audit authentication failures, decisions, approvals, dispatch, retries, cancellation, budget exhaustion, adapter failures, and ingestion. Never log secrets.

A policy decision does not prove target ownership. Operators must establish authorization and preserve supporting records. DNS/IP checks reduce risk but cannot prove ownership or eliminate routing/proxy behavior.