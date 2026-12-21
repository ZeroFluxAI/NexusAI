# Worker Supervisor Implementation Contract

Status: implementation checklist only. No concrete supervisor is shipped or enabled.

This checklist is the acceptance boundary for a future OCI/VM supervisor. A
supervisor is trusted infrastructure: it must enforce controls independently
of the Python caller and must fail closed when any required control cannot be
applied or verified.

## 1. Trust and lifecycle

- Accept only immutable WorkerLaunchSpec values that have passed the
  administrator-controlled AdapterManifestRegistry.
- Provision a dormant worker atomically. If provisioning fails or cannot
  return a valid opaque handle, clean up every partial resource before raising.
  Container creation must not run the adapter entrypoint, lifecycle hooks or
  user-supplied command.
- Bind each worker handle to exactly one job ID, engagement ID, spec digest,
  image digest, supervisor identity and one-time challenge.
- Maintain a durable supervisor-side inventory keyed by job ID so a new
  control-plane process can inspect workers without relying on an in-memory
  handle cache. Return a signed, freshness-bounded recovery snapshot with
  `running`, `stopped` or `unknown` state and the worker/spec identity when
  known. A missing runtime record must never be interpreted as proof of stop.
- Sign short-lived isolation attestations with a deployment-controlled key.
  Keep private signing keys outside workers and rotate keys with a documented
  trust-store update procedure.
- Verify the complete attestation before start; never trust its boolean fields
  without signature and worker-handle binding.
- Start exactly the pinned image, executable and argument vector after a
  second durable authorization/guard check.
- Return from wait only after the complete process tree has exited or its
  termination has been confirmed.
- Cancellation, timeout, policy-lease expiry, guard failure or supervisor
  shutdown must terminate the complete process tree and confirm the outcome.
- If graceful termination cannot be confirmed, force-kill and verify again.
  If both paths fail, surface a critical orphan-worker incident and retain the
  job as non-terminal until reconciled.
- Recovery must verify the snapshot signature, trusted supervisor identity,
  freshness, job binding and spec digest against durable job authorization.
  `unknown` state remains unresolved and non-terminal. `running` state must be
  terminated and confirmed before any terminal job transition. `stopped` state
  alone is not proof of successful execution: require an authenticated,
  durable completion record before importing a result or selecting a terminal
  outcome. Never automatically relaunch a RUNNING job after restart.

## 2. Isolation

- Use a separate rootless container, microVM or equivalent isolated boundary.
- Never mount the host container-engine socket, host PID namespace, host
  network namespace, host root filesystem or unrestricted host paths.
- Apply read-only root filesystem, no-new-privileges, dropped capabilities,
  seccomp/AppArmor/SELinux or equivalent mandatory access controls.
- Use a dedicated unprivileged identity and isolated temporary filesystem.
- Permit only manifest-approved opaque source references and exact
  destination/access mount tuples.
- Keep control-plane credentials and evidence-store credentials out of the
  worker. If a short-lived handle is unavoidable, scope it to one job and one
  operation and never expose it in argv or logs.

## 3. Network egress

- Deny egress by default at the host/network boundary, not inside the worker.
- Enforce the exact policy-approved resolved IP set and manifest-approved
  ports; do not let the worker perform DNS resolution.
- Pin connections to the validated IP and revalidate every redirect before
  following it.
- Block loopback, link-local, multicast, unspecified, reserved, metadata and
  control-plane destinations.
- Prevent IPv4/IPv6 and proxy-environment bypasses.
- Record the effective egress policy in the attestation and independently
  verify it before start.
- Treat inability to enforce an IP/port rule as a hard dispatch failure.

## 4. Resource and output controls

- Enforce CPU, memory, process count, file size, wall-clock timeout and output
  bytes using kernel/VM controls; do not rely on cooperative tool behavior.
- Enforce aggregate active-worker limits and host-wide budgets in the
  supervisor/scheduler, in addition to per-job HostResourceCeiling checks.
- Keep the default local profile conservative: one operation of concurrency,
  short bounded runtime, limited memory and bounded output.
- Retrieve output only through an opaque worker-scoped reference and enforce
  the byte cap while streaming, before allocating the full output in memory.
- Reject output whose byte count, worker identity or job identity differs
  from the supervisor's recorded result.
- Never return raw output to the control plane except through the Evidence
  Service's encrypted, access-controlled capture path.

## 5. Attestation fields

The signed attestation must bind:
- supervisor ID and worker ID;
- job ID, engagement ID and exact WorkerLaunchSpec digest;
- immutable image digest and adapter/capability versions;
- one-time challenge, issued-at and expiry;
- network isolation and exact egress policy digest;
- filesystem/mount policy digest and read-only root state;
- privilege/capability restrictions;
- CPU, memory, process, file, timeout and output ceilings;
- process-tree containment and secret isolation controls.

If any binding is absent, stale, malformed or unverifiable, do not start.

## 6. Required verification before enabling an adapter

1. Unit tests for every contract and policy mismatch.
2. Integration tests using a disposable worker image with no production secrets.
3. Negative tests for scope escapes, redirects, DNS rebinding, metadata
   addresses, IPv4-mapped IPv6, environment injection, mount substitution,
   argv-policy bypass, output overflow and process-tree escape.
4. Cancellation and timeout tests that prove the entire process tree is gone.
5. Attestation signature, expiry, nonce replay, image mismatch and key-rotation
   tests.
6. Resource-limit tests against actual kernel/VM enforcement.
7. Evidence integrity, encryption, access-control, redaction and audit-failure
   tests.
8. Migration and recovery tests for jobs left RUNNING after supervisor crash.
9. Independent security review before any upstream tool is enabled.

## Explicit non-goals

- No generic shell runner.
- No automatic execution based solely on an AI plan.
- No automatic acceptance of upstream AUPs or third-party terms.
- No claim that the current Python protocols prove isolation.
- No adapter activation until a concrete supervisor passes the complete
  verification checklist.
