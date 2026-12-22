# NexusAI installation and operations guide

This guide covers repository installation, offline use, automated checks, and the deployment boundaries that must be verified before enabling workers. It does not certify a host or authorize a scan.

## Requirements

- Python 3.11 or newer.
- A supported operating system and filesystem for the selected optional storage backend.
- Git for source checkout.
- Podman is required only for the isolated worker supervisor. The supervisor is currently configured for network-disabled jobs; installing Podman does not enable scanner profiles or network access.

## Install from a checkout

Create and activate a virtual environment using the platform's normal Python workflow, then install the package and the optional features required by the deployment:

```sh
python -m pip install --upgrade pip
python -m pip install -e .
```

Optional extras are deliberately separate:

```sh
python -m pip install -e ".[test]"
python -m pip install -e ".[secure-storage]"
python -m pip install -e ".[encrypted-db]"
python -m pip install -e ".[auth]"
```

A deployment that uses SQLCipher, AES-GCM storage, or OIDC must install the corresponding extra and provide the encryption keys through a deployment-managed key provider. Do not put keys in source control, command history, application logs, or plaintext configuration files. The exact SQLCipher native-library build and key-vault integration are platform-specific and must be verified on the target host.

## Offline catalogue and report import

The CLI reads tool metadata and imports existing reports; it does not launch scanners:

```sh
python -m nexusai tools list
python -m nexusai tools show nuclei
python -m nexusai import-output --tool nuclei --format nuclei-jsonl --input scan.jsonl --output report.json
```

For a standalone HTML report, add `--report-format html` to the import command. Treat imported observations as tool-reported until independently validated.

## Offline dashboard

Start the local catalogue/report-import dashboard on loopback:

```sh
python -m nexusai.web.dashboard --host 127.0.0.1 --port 8766
```

Set `NEXUSAI_API_TOKEN` in the current shell before starting it. Do not bind this offline dashboard to a public interface. Its documented workflow is separate from the authenticated engagement console.

## Authenticated engagement console

The authenticated API is assembled with the OIDC flow, SQLCipher-backed session store, session middleware, engagement authorization service, engagement store, and optional capability registry. The handler must be served by `serve_authenticated_api` with a valid TLS certificate and private key, or placed behind a reverse proxy whose TLS termination and forwarding behavior have been reviewed. The API does not trust forwarded headers. Protect the private key with owner-only access.

The browser console supports session status/logout, engagement listing, approval inbox, job listing and audit-event inspection, membership administration, engagement status and scope management. Mutations require the session's CSRF cookie/header pair and exact same-origin checks. Server-side RBAC and policy checks remain authoritative.

Do not expose the API directly to the public internet until issuer/JWKS rotation, proxy behavior, session-cookie attributes, key-vault ACLs, rate/concurrency limits, and audit/recovery behavior have been verified in the deployment environment.

## Worker activation policy

The 27 executable command builders are not a blanket enable switch. For each capability, an administrator must provide and review a matching adapter profile, adapter manifest, exact upstream version, immutable image digest, mount resolver, and policy-aware parameter/target extraction. Leave a profile disabled until its exact binary and image have passed conformance tests.

The current Podman supervisor denies all network egress. Do not remove `--network=none` or otherwise weaken this default to make network scanners work. A separate host-enforced IP/port allowlist with DNS, redirect and DNS-rebinding protections is required before network-dependent tools can be enabled.

## Automated checks

From the repository root:

```sh
python -m pip install -e ".[test,secure-storage,encrypted-db,auth]"
python -m pytest
```

The repository CI additionally runs Python 3.11/3.12/3.13, Ruff intelligence lint, Bandit, pip-audit and Gitleaks. A passing CI run validates the tested application code and dependency set; it does not validate a production Podman host, identity provider, proxy, vault, or upstream scanner binary.

## Backup, recovery and key rotation

- Use the encrypted database backup/restore interfaces for SQLCipher-backed stores and verify restored databases with the documented integrity checks.
- Keep database metadata keys, evidence/output keys and signing keys separate.
- Keep old encryption keys and source blob roots until staged re-encryption has verified every destination blob and the deployment has switched configuration.
- Restrict backup paths and key-provider credentials to the service account. Backups and recovery media are sensitive even when encrypted.
- Test restore, key rotation, database migration, partial failure and orphan-worker recovery before production use. These drills are not considered complete merely because mocked tests pass.

## Incident and safe shutdown

1. Disable affected adapter profiles at the administrator registry.
2. Pause or close the engagement through the authenticated API; membership/status guards must prevent further worker execution.
3. Request cancellation for active jobs and verify supervisor cleanup from the trusted host.
4. Preserve encrypted evidence, audit chains, worker attestations and relevant host logs; do not copy secrets or plaintext request blobs into tickets.
5. Rotate credentials/keys through the deployment key provider if compromise is suspected. Preserve required old keys only under incident-response custody so evidence remains decryptable.
6. Re-enable a profile only after the cause is understood and the relevant security checks pass.

## Troubleshooting

- **Encrypted database backend unavailable:** confirm the `encrypted-db` extra and compatible SQLCipher runtime are installed. Do not fall back to plaintext metadata in production; fail-closed behavior is intentional.
- **Dashboard assets return unavailable:** reinstall the package from the current checkout so the packaged `nexusai/web/static/` assets match the application code.
- **Mutation rejected with a CSRF/origin error:** use the same HTTPS origin that issued the session, retain the CSRF cookie, and send the matching CSRF header. Do not disable Origin/Host validation to work around a proxy misconfiguration.
- **Worker profile rejected:** verify that the administrator-supplied profile, adapter manifest, capability and immutable image digest agree. Do not bypass profile verification or enable an unreviewed image.
- **Network scanner cannot connect:** the network-disabled supervisor is operating as designed. Do not switch it to host networking; network execution requires a separately implemented and verified host-enforced egress backend.
- **A job remains in a non-terminal state:** inspect bounded job audit events and the trusted supervisor's recovery state. Do not delete worker metadata or encrypted output until cleanup and evidence preservation are confirmed.

## Known limitations and release gates

- Live Podman host/kernel/cgroup enforcement, orphan-worker recovery and fault injection have not been verified here.
- Network egress for network-dependent tools remains disabled.
- Exact upstream tool-version/image conformance and full transitive source/asset/license reviews remain outstanding.
- Production OIDC/JWKS rotation, reverse-proxy behavior, vault ACLs and backup/restore drills require deployment testing.
- Worker-log, asset, finding, evidence and scan-history browser views are not yet complete; job audit events are not raw worker logs.
- Independent security review, authorized lab validation, performance profiling and reproducible release review remain required.

Never use NexusAI against systems without explicit authorization and an approved engagement scope.
