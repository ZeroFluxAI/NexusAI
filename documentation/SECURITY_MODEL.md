# Security Model

## Security requirements

- Explicit authorization for every assessment.
- Persisted engagement membership, role checks and scope allowlists.
- Deny-by-default behavior and no unrestricted autonomous exploitation.
- Independent human approval for high/critical actions.
- Configurable timeouts, rate limits and execution budgets.
- Safe handling and redaction of credentials and tokens.
- No secrets committed to source control.
- Evidence provenance and append-only audit events.
- Clear separation between tool output and AI interpretation.
- Safe failure when policy or authorization cannot be established.

## Finding confidence

A finding must distinguish:
- Observed: directly returned by a tool.
- Validated: independently confirmed.
- Inferred: derived from correlated evidence.
- Unverified: requires further investigation.

AI explanations must not silently upgrade an unverified result to a confirmed finding.

## Scope

NexusAI is intended for systems the operator owns or is explicitly authorized
to assess. It must not provide a mechanism to evade authorization controls.

## Worker execution

A rootless Podman supervisor is implemented for network-disabled workers.
It uses digest-pinned preloaded images, read-only root and bind mounts,
restricted namespaces, dropped capabilities, resource ceilings, signed
attestations, bounded output and confirmed cleanup. It deliberately denies all
network access. Host-enforced IP/port egress allowlisting and live Podman
verification are still outstanding. Network scanners must remain disabled.

The supervisor is not protection against a compromised host kernel, root user,
Podman daemon or malicious worker image. Mocked tests do not prove live host
isolation.

## Local data at rest

The optional SQLCipher backend encrypts persistent metadata for the finding,
evidence, job, engagement and worker-inventory stores when a 32-byte
encryption key is supplied. Production deployments must set
NEXUSAI_ENV=production or NEXUSAI_REQUIRE_ENCRYPTED_DB=1; persistent stores
then fail closed if a key is omitted. Development/test mode retains plaintext
SQLite compatibility unless a key is passed.

Encrypted metadata backups, restore, plaintext-to-encrypted migration and key
rotation are implemented. Keys are caller-managed and never stored by the
database helper. CallbackKeyProvider can retrieve a key from a deployment-owned
OS vault or external secret manager. No built-in vault connector is shipped;
the deployment must implement and test it. Existing plaintext databases
require explicit migration.

Evidence bytes can separately use EncryptedFileBlobStore with AES-256-GCM,
authenticated headers, random nonces, atomic writes and owner-only POSIX file
modes. Keep metadata, evidence and signing keys separate. A compromised process
holding the key can read the corresponding database or evidence.

The SHA-256 engagement event chain detects modification/reordering of retained
events, but does not prevent privileged deletion/truncation of the event tail
without an external signed anchor. File permissions and encryption do not
replace host hardening, retention, access controls or recovery drills.
