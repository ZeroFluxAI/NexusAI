# Runtime

The runtime package defines the isolated-worker contract and coordinates a
single job through a trusted, injected supervisor.

## Current components

- `contracts.py`: immutable worker launch specification, bounded worker-result contract (see `nexusai/schemas/worker-result.schema.json`), and conservative per-worker `HostResourceCeiling` defaults (30-minute timeout, 2 GiB memory, 2 CPU cores, 32 processes, 256 MiB file size and 10 MiB output), bound to the authorized capability risk and adapter/capability versions, resource limits,
  filesystem mounts, resolved-IP egress policy, supervisor protocol,
  isolation attestation, and bounded result envelope.
- `dispatch_gate.py`: fail-closed dormant provisioning, one-time challenge
  verification, policy-lease rechecks, and explicit start gate. It also rejects
  any worker egress IP not present in the policy decision's persisted resolved-IP set.
- `manifest.py`: administrator-supplied adapter manifests (structurally
  described by `nexusai/schemas/adapter-manifest.schema.json`) that pin image,
  executable, argv prefix, capability risk/version, allowed mounts and egress
  ports; trusted semantic-argument and egress validators are mandatory.
- `dispatcher.py`: lifecycle coordination for prepare, attest, start, wait,
  result validation, bounded output retrieval, encrypted evidence capture,
  tool-reported observation linkage, confirmed process-tree cleanup and
  durable terminal job-state updates. Worker lifecycle milestones are also
  appended to the SQLite job-event hash chain; unconfirmed termination is
  recorded as a critical event and the job is deliberately not marked terminal
  while a worker may still be alive.
- `recovery.py`: canonical snapshot/result digests, `WorkerCompletionRecord`
  and pure fail-closed recovery decisions. Completion records are structurally
  described by `nexusai/schemas/worker-completion.schema.json`; signature
  verification remains a trusted deployment callback.
- `WorkerRecoverySnapshot` in `contracts.py`: signed supervisor inventory
  contract for post-restart reconciliation. It distinguishes `running`,
  `stopped` and `unknown`; unknown state is never treated as stopped, and a
  stopped snapshot alone does not authorize a terminal job result.

## Critical deployment boundary

A concrete rootless Podman supervisor is included for offline-only jobs. It
creates dormant digest-pinned containers, verifies the resulting Podman
configuration, denies all network access, applies read-only mounts/root,
private namespaces, dropped capabilities, no-new-privileges and resource
ceilings, then starts the exact adapter only after attestation. The supervisor
is not a microVM and does not yet implement host-enforced egress allowlists.
The Python protocol and mocked tests are not proof of live host isolation.
The dispatcher applies a conservative per-worker host ceiling before
provisioning; deployments may supply a stricter profile. The supervisor also
enforces aggregate active-worker concurrency locally; multi-host scheduling
and total cross-host resource accounting remain deployment responsibilities.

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
passes security review. No production readiness or live-host runtime-test claim is made.

The policy decision's resolved IP addresses are persisted with the job and
must contain every worker egress destination. The manifest separately limits
allowed ports, and its injected egress validator can apply deployment-specific
checks. CIDR-only requests currently produce no resolved-address allowlist,
so they cannot authorize worker network egress.

## Manifest-backed dispatch

`WorkerDispatcher` is in `dispatcher.py` and is intentionally imported
directly from that module to keep package initialization independent from the
orchestrator. Construction requires an administrator-controlled
`AdapterManifestRegistry`. Before provisioning, the dispatcher obtains the
live durable authorization and checks the launch specification against the
manifest: adapter and capability versions, risk level, pinned image digest,
executable/argv prefix, environment allowlist, mount policy, egress ports and
the injected egress validator.

Both worker gates receive the coordinator's live authorization verifier and
execution guard. The durable verifier re-reads the running job and compares
the complete authorization snapshot, including approved resolved addresses.
The dispatcher then waits through the supervisor, checks result identity and
output bounds, and records the terminal state. A lifecycle exception triggers
termination/kill handling and a durable failure/cancellation attempt.

The manifest registry itself must be built from administrator-controlled
configuration. Its egress validator must independently ensure the worker
specification's destination IPs and ports correspond to the policy-approved
target set; the dispatcher does not infer target authorization from tool
arguments. No concrete registry configuration or supervisor instance is enabled by default; deployment must explicitly configure and verify the rootless Podman backend.

## Executable adapter handoff

The curated command builders in nexusai/adapters/executable.py are now
connected to the worker launch contract through adapter_factory.py. JobCoordinator
must be configured with EncryptedJobRequestStore so the exact policy request is
persisted as an encrypted blob and bound to the durable job digest.
WorkerAdapterProfile is administrator-owned configuration that pins the
adapter/capability identity and versions, image digest, resource limits,
network-policy resolver, mount resolver, parameter binder, target extractor, operation extractor
and environment allowlist. The binder injects the separately authorized target
and operation values into the tool-specific input schema. build_worker_launch_spec loads the live
DispatchAuthorization and the immutable encrypted request payload from the
JobCoordinator, verifies the payload digest, verifies the adapter's actual
targets/operations are covered by the original policy request, builds only the
exact catalog command, verifies profile identity and ensures resolved egress
is a subset of persisted policy-approved addresses. dispatch_tool_job hands the
resulting immutable WorkerLaunchSpec to WorkerDispatcher; it does not invoke
subprocess itself.

Every tool still requires its own administrator-reviewed WorkerAdapterProfile,
matching AdapterManifest, preloaded digest-pinned image and trusted mount/
network resolvers before dispatch is enabled. No default profile or image is
activated. The current Podman backend rejects all network egress, so network
tools are intentionally offline-only until a separate host-enforced egress
backend is implemented and independently verified.

The Podman supervisor also accepts a deployment DatabaseKeyProvider with
three distinct key IDs for worker signing, encrypted output blobs and
encrypted supervisor metadata. It rejects key reuse and invalid key material.
Raw key injection remains available for tests and tightly controlled local
development. Production deployments should use the vault-backed configuration
and verify key-vault ACLs/rotation procedures.

## Evidence handoff

A non-empty worker result must conform to
`nexusai/schemas/worker-result.schema.json` and carry an opaque output
reference and declared byte count. The supervisor's `read_output` method receives the authorized
maximum; the dispatcher rejects launch specifications whose output ceiling
exceeds the configured EvidenceService maximum and independently checks the
returned byte length before passing bytes to the injected EvidenceService. Captured reports are registered
as `SCANNER_REPORT` evidence with `NOT_REVIEWED` redaction state, bound to the
same engagement and source job. The EvidenceService enforces its encrypted,
access-controlled blob-backend requirement and audit callback. The dispatcher
returns the EvidenceRef, not the raw output. Downstream finding ingestion must
not treat unreviewed evidence as validated evidence.

After the durable job reaches a terminal state, the dispatcher asks the
ObservationService to link the captured evidence as a `tool_reported`
observation. The observation service rechecks the completed job, capability,
adapter identity/version, engagement and evidence provenance. A linkage error
is surfaced in `DispatchOutcome.observation_error`; it does not rewrite a
completed job's execution status. Observations remain unvalidated and cannot
be promoted to findings without the separate finding-validation workflow.


## Restart recovery contract

`recovery.py` provides pure decision logic; it does not mutate job state,
terminate a worker or import evidence. The supervisor must return a signed,
fresh `WorkerRecoverySnapshot`, and the deployment must verify it against its
trusted supervisor keys. Snapshot and worker-result payloads have canonical
SHA-256 digests so completion evidence can bind exact data rather than a
caller-supplied status string.

A stopped worker is not sufficient evidence of successful completion.
`WorkerCompletionRecord` binds the job, supervisor, worker, launch-spec
digest, exact worker-result digest and completion timestamp. Its signature
must be verified by a deployment-provided trust callback. The pure
`decide_recovery()` policy returns one of four decisions:

- `unresolved`: missing, stale, untrusted, mismatched or unknown evidence;
- `terminate_required`: a trusted snapshot says the worker is still running;
- `completion_required`: the worker is stopped but authenticated completion
  evidence is absent;
- `result_importable`: the stopped worker and authenticated completion record
  match; a separate guarded workflow may then import the result.

The policy never relaunches a worker and never marks a job terminal. A caller
must still confirm process-tree termination, recheck durable authorization,
apply the normal result/output bounds, capture evidence and append audit
events before any state transition. Runtime and adversarial recovery tests
remain required before production use.
