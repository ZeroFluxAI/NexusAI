# Worker Supervisor Implementation

Status: **rootless Podman v1 is implemented for offline-only jobs; live host
and lab verification remain outstanding.** It is not a general-purpose
network-enabled scanner runner.

## Implemented controls

- [x] POSIX-only rootless Podman verification.
- [x] Digest-pinned preloaded image and --pull=never.
- [x] Dormant worker container; tool process starts only after attestation.
- [x] Network disabled completely with --network=none.
- [x] Read-only root filesystem and read-only host bind mounts only.
- [x] Bounded tmpfs /tmp and /output, both noexec/nosuid/nodev.
- [x] Drop all capabilities and no-new-privileges.
- [x] Dedicated UID/GID 65532:65532 and private PID/IPC/UTS namespaces.
- [x] Memory, swap, CPU, PID, file-size, open-file, wall-clock, output and
      concurrency ceilings.
- [x] Runtime inspect verification rejects weaker limits, unexpected mounts,
      host namespaces, privileged mode and unconfined security options.
- [x] Executable path bound to the curated 27-tool registry.
- [x] Bounded stdout drain with timeout and explicit /output report-file retrieval from a paused/frozen container via in-memory tar streams; symlink/hardlink entries are rejected.
- [x] AES-256-GCM encrypted worker output.
- [x] HMAC-signed short-lived attestations and recovery snapshots.
- [x] Durable worker inventory; missing runtime records become unknown.
- [x] Confirmed process/container cleanup on termination and supervisor close.
- [x] Mocked Podman tests for rootless checks, attestation, egress denial,
      artifact capture, resource ceilings, shutdown and recovery state.

## Explicitly not implemented

- [ ] Host-enforced IP/port egress allowlist, redirect revalidation and
      DNS-rebinding protection. The only supported policy is deny-all network.
- [ ] Live rootless Podman integration and kernel/cgroup enforcement tests.
- [ ] Administrator-built, digest-pinned worker images containing all tools,
      /usr/bin/sleep and /usr/bin/cat.
- [ ] Independent seccomp/AppArmor/SELinux profile validation on deployment host.
- [ ] Complete tool-version and CLI output conformance for every adapter.
- [ ] Production supervisor key-vault wiring and signed external trust-store
      rotation.
- [ ] Recovery fault-injection against real Podman crashes/restarts.
- [ ] A microVM boundary for workloads requiring stronger isolation.

## Operational requirements

- Never switch to host networking or privileged mode to make a tool work.
- Network-dependent adapters remain blocked while network is disabled.
- Configure three independent 32-byte keys: database encryption, worker-output/evidence encryption, and attestation signing. Production key management must use a vault.
- The worker image must be preloaded and pinned by digest. No image pull occurs
  at job time.
- Keep only one active worker by default. Do not raise host ceilings without
  resource and isolation testing.
- If cleanup cannot be confirmed, preserve non-terminal job state and surface
  an orphan-worker incident. Never report success based on an unknown state.

## Acceptance gate

Do not enable a tool in production until its pinned image and command are
reviewed, a real Podman run passes the negative isolation tests, output capture
is verified, and the engagement's explicit policy permits the operation.
