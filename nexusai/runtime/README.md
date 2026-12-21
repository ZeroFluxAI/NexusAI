# Runtime

The runtime package defines the isolated-worker contract and coordinates a
single job through a trusted, injected supervisor.

## Current components

- `contracts.py`: immutable worker launch specification bound to the authorized capability risk and adapter/capability versions, resource limits,
  filesystem mounts, resolved-IP egress policy, supervisor protocol,
  isolation attestation, and bounded result envelope.
- `dispatch_gate.py`: fail-closed dormant provisioning, one-time challenge
  verification, policy-lease rechecks, and explicit start gate. It also rejects
  any worker egress IP not present in the policy decision's persisted resolved-IP set.
- `manifest.py`: administrator-supplied adapter manifests that pin image,
  executable, argv prefix, capability risk/version, allowed mounts and egress
  ports; a separate trusted egress validator is mandatory.
- `dispatcher.py`: lifecycle coordination for prepare, attest, start, wait,
  result validation, confirmed process-tree cleanup and durable terminal
  job-state updates.

## Critical deployment boundary

No Docker, Podman, subprocess, remote worker, firewall or egress-proxy
implementation is included. A concrete supervisor must enforce controls at
the OS/container/hypervisor boundary and cryptographically verify attestations.
The Python protocol is not proof of isolation.

The dispatcher requires a job already moved to RUNNING through the
policy-bound coordinator and an AdapterManifestRegistry (or equivalent
trusted launch-spec validator) backed by administrator-controlled immutable
adapter manifests. It must confirm the executable,
argument vector, pinned image, mounts and network destinations are exactly
permitted for the registered adapter and approved request. Missing or failed
validation blocks provisioning. The dispatcher derives dispatch authorization
from the durable job record and re-reads that record at each provisioning/start
gate to reject stale or caller-forged snapshots; it does not accept authorization
from AI output. The supervisor
must poll the supplied execution guard during execution, enforce hard resource
and output limits, and confirm process-tree termination.

The runtime does not enable any upstream security tool. Pentest-AI remains
disabled until the user explicitly accepts its AUP and a concrete supervisor
passes security review. No production readiness or runtime-test claim is made.

The policy decision's resolved IP addresses are persisted with the job and
must contain every worker egress destination. The manifest separately limits
allowed ports, and its injected egress validator can apply deployment-specific
checks. CIDR-only requests currently produce no resolved-address allowlist,
so they cannot authorize worker network egress.
