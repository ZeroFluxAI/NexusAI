# Isolated Worker Boundary

Status: Proposed contract; no concrete worker launcher is included.

## Purpose

Third-party security tools must never execute inside the NexusAI API, CLI,
or orchestration process. Each dispatched job belongs to one isolated worker
created by a trusted deployment supervisor. This document defines the
minimum boundary; it is not evidence that a deployment has implemented it.

## Dispatch sequence

1. The coordinator creates a job and obtains a fresh policy decision bound to
   the exact request digest, engagement, capability, adapter version and budget.
2. A trusted launch-spec validator checks the immutable adapter manifest and
   confirms the exact executable, semantic argv policy, image digest, exact
   opaque mount source/destination/access tuples and network policy. Separate
   trusted argument and egress validators are mandatory; an argv-prefix match
   alone cannot authorize dynamic tool arguments. The runtime constructs an
   immutable WorkerLaunchSpec bound to the durable
   job's capability risk level, adapter ID/version, capability version and
   approved budget. These values are compared against the job record;
   launch-spec fields are not trusted as the source of authorization.
   High/critical risk requires an approval ID from the authoritative job record.
   The executable and arguments are explicit; shell command strings are not accepted.
3. The supervisor provisions a dormant sandbox from a digest-pinned image and
   applies filesystem, network, privilege, process and resource restrictions.
   Provisioning must not start the tool executable.
4. The supervisor returns a signed, short-lived IsolationAttestation.
5. The runtime verifies the signature against a trusted supervisor key and
   checks the attested spec and image digests plus every mandatory control.
6. The runtime rechecks the job's policy lease and cancellation guard, then
   explicitly starts the exact executable/argv. Only then may the adapter
   receive bounded request material. Any failure prevents dispatch and causes
   termination.
7. The supervisor's wait operation must poll the durable execution guard while
   the worker runs and enforce timeout/output limits. The runtime requires
   confirmed process-tree cleanup before recording a terminal result. The complete process
   tree is terminated on cancellation, lease expiry or a failed guard.
8. Output is size-limited, retrieved through the supervisor and captured by
   the encrypted/access-controlled EvidenceService as NOT_REVIEWED evidence.
   After the job becomes terminal, ObservationService links that exact evidence
   to a tool_reported observation. The observation is not a validated finding;
   independent review and finding lifecycle controls remain mandatory.

## Mandatory isolation controls

- Separate worker process/container/VM from the control plane.
- Network namespace or equivalent isolation; deny egress by default.
- Explicit IP-and-port allowlist enforced outside the worker.
- The policy decision's resolved IP addresses are persisted with the job.
  The launch gate requires every worker egress IP to be in that approved set,
  while the trusted adapter manifest restricts destination ports. The supervisor
  independently enforces canonical IP-and-port pairs. Worker DNS and control-plane
  egress are disabled; metadata, loopback, link-local, multicast and reserved IPs
  are rejected. Destination pinning and redirect revalidation are mandatory.
  CIDR-only requests do not produce resolved IPs and cannot authorize worker egress.
- Read-only root filesystem and explicit, minimal mounts. Each mount's opaque
  source reference, destination and access mode must be allowlisted by the
  administrator-controlled adapter manifest.
- No host Docker socket, host PID namespace, host network or unrestricted
  host filesystem access.
- Drop unnecessary Linux capabilities; block privilege escalation.
- CPU, memory, process count, file size, wall-clock and output-byte limits.
- Process-tree containment and confirmed termination.
- Secrets supplied only through short-lived scoped handles; never logged,
  placed in argv, or inherited from the host environment.
- Immutable image reference pinned by digest, not a mutable tag.

## Contract and trust rules

Attestation boolean fields are claims, not proof. A trusted supervisor must
cryptographically verify its signature, key identity, freshness and binding to
the exact launch-spec and image digests. The supervisor must enforce controls
at the operating-system or hypervisor boundary; a Python adapter or
user-provided configuration flag cannot establish isolation.

No attestation, expired attestation, signature failure, missing control,
digest mismatch, stale policy lease, or untrusted supervisor means no execution.
A worker is provisioned dormant; tool execution starts only through the second
runtime gate after the attestation and execution guard pass. The worker must
be terminated if launch succeeded but attestation fails.

## Explicitly out of scope

- No Docker, Podman, Kubernetes, subprocess or remote-worker implementation.
- No shell runner or generic command-execution API.
- No automatic adapter activation.
- No claim that a worker is secure merely because it returns an attestation.
- No Pentest-AI activation until its AUP is explicitly accepted by the user and
  the supervisor implementation passes security review.

## Laptop deployment profile

Support a single low-concurrency worker by default. Heavy container images and
services remain opt-in. The supervisor must reject resource requests that
exceed host policy rather than silently weakening limits.
