# Isolated Worker Boundary

Status: a concrete rootless Podman supervisor is implemented for strictly
network-disabled local jobs. The implementation has mocked-runtime tests but
has not yet been verified against a live Podman host or isolated lab.

## Current supervisor implementation

The implementation is in nexusai/runtime/podman_supervisor.py.

- Requires a POSIX host and verifies Podman reports rootless mode.
- Uses digest-pinned, preloaded images and --pull=never.
- Creates a dormant container with a sleep entrypoint; the tool executable is
  started only after the dispatch gate verifies the signed attestation.
- Applies --network=none. All egress, DNS and control-plane connectivity are
  denied. This is deliberate fail-closed behavior, not an IP allowlist.
- Uses a read-only root filesystem, read-only host bind mounts, a writable
  bounded /output tmpfs, and a separate bounded /tmp tmpfs.
- Drops all Linux capabilities, applies no-new-privileges, uses UID/GID
  65532:65532, and requests private PID/IPC/UTS namespaces.
- Applies CPU, memory, swap, PID, file-size, open-file, timeout, output and
  concurrency ceilings. It inspects the resulting container configuration and
  refuses to attest if actual limits are weaker than the authorized spec.
- Rejects privileged mode, host namespaces, unconfined security options,
  unexpected bind mounts, writable host mounts and output paths outside /output.
- Starts the exact executable from the curated 27-tool registry. The trusted
  adapter manifest and dispatch gate remain responsible for exact argv policy.
- Captures bounded stdout and explicitly declared report files from /output. Before file collection it pauses the container to freeze background children, then validates one regular tar entry per declared path in memory; symlinks and hardlinks are rejected.
  Output is stored through AES-256-GCM EncryptedFileBlobStore. Report collection pauses the container first, reads only a bounded tar stream in memory, and rejects non-regular or linked entries; it never extracts worker-controlled paths onto the host filesystem.
- Uses short-lived HMAC-SHA256 attestations and signed recovery snapshots.
- Persists worker inventory. Missing container state is reported as unknown,
  not as successful stop.
- On shutdown, cancellation or failure, kills the process group/container and
  refuses to close supervisor state unless container removal is confirmed.

The worker image must be administrator-built, digest-pinned, preloaded, and
contain /usr/bin/sleep and /usr/bin/cat. These paths are used for the dormant
container and bounded report retrieval. Images must not contain credentials.

## Network limitations

No egress allowlist is implemented. The supervisor rejects any request that
asks for destinations, DNS or control-plane egress. Consequently, network
scanners cannot operate under this supervisor yet. Do not change --network=none
to bridge/host networking as a workaround. A future egress implementation
requires a separately verified host firewall/proxy that pins IP-and-port
pairs, blocks metadata/loopback/link-local/reserved addresses, and revalidates
redirects and DNS answers.

## Dispatch sequence

1. The coordinator creates a job and obtains a fresh policy decision bound to
   the exact request digest, engagement, capability, adapter version and budget.
2. The trusted manifest/dispatch gate validates the executable, argv policy,
   image digest, opaque mount references and policy lease.
3. The supervisor provisions a dormant worker and applies isolation/resource
   controls.
4. The supervisor returns a signed, short-lived attestation.
5. The runtime verifies the signature, challenge, spec digest, image digest and
   all required controls.
6. The runtime rechecks the durable execution guard and starts the adapter.
7. Wait polls the execution guard and enforces timeout/output limits. The
   complete process tree/container must be terminated before a terminal result.
8. Output is captured as encrypted evidence; raw tool output is not itself a
   validated finding.

## Trust and limitations

Attestation boolean fields are claims, not proof. A deployment must trust the
supervisor signing key and independently verify actual Podman configuration.
The code verifies inspect data, but a live host is required to confirm the
runtime's behavior, cgroup enforcement, seccomp defaults, tmpfs sizing and
namespace isolation.

The current Python supervisor is not a hypervisor and does not protect against
a compromised host kernel, root user, Podman daemon or malicious image.
Do not describe it as a production-ready microVM boundary. It is a concrete
rootless container implementation awaiting live lab verification.

## Mandatory next verification

- Live rootless Podman host tests for every inspect field and resource limit.
- Negative tests for mount substitution, host namespace, privileged mode,
  seccomp/AppArmor weakening, process-tree escape, output overflow and cleanup.
- Verify the exact pinned image digest, entrypoint and presence of sleep/cat.
- Verify no environment credentials, host socket, host network or secret mount
  reaches the container.
- Implement a host-enforced IP/port egress allowlist before network adapters
  can be enabled.
- Independently review the supervisor and deployment configuration.
