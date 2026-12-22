# Phase 1 completion gates

Status: **OPEN — Phase 1 is not complete.** Code-side capabilities have
expanded, but live runtime, upstream conformance, authentication/API and
deployment verification gates remain.

## Scope

Phase 1 includes the 27-tool catalog, selected report normalizers, executable
adapters, policy-bound engagement workflow, isolated worker supervisor,
engagement API, dashboard, reporting, security/dependency reviews and
authorized lab validation.

## Gate checklist

### 1. Tool ecosystem and source review
- [x] Curated 27-tool inventory and metadata-only catalog.
- [x] Selected bounded report normalizers and offline import/export.
- [x] Root license file located and stated license family recorded for all
      27 catalog entries in audit/phase1-upstream-license-inventory.csv.
- [ ] Complete source-level execution-path and configuration review for all
      27 tools.
- [ ] Review transitive dependencies, bundled assets, templates, plugins,
      datasets, update mechanisms and supply-chain provenance.
- [ ] Resolve special licensing questions: Nmap Public Source License 0.95,
      Nikto database distribution terms and LibWhisker, Semgrep monorepo
      component licensing, TruffleHog AGPL-3.0 and exact WAFW00F SPDX terms.
- [ ] Pin and verify reviewed upstream versions and immutable image digests.

The CSV records root license observations only. It is not legal advice or a
complete SBOM or license-compliance conclusion. The new profile registry does
not enable any scanner by default; each profile still requires a matching
manifest, pinned image and reviewed upstream tool version.

### 2. Executable adapters
- [x] Dedicated shell-free argv builder for each of the 27 catalog tools.
- [x] Strict required/optional parameter validation and declared output format.
- [x] Unit tests for command construction, malformed targets, ports and paths.
- [x] Immutable capability-to-profile registry and WorkerAdapterProfile bridge from durable job authorization to WorkerLaunchSpec.
- [x] Encrypted immutable request payload storage bound to job digest; adapter target/operation extractors reject argv arguments outside the original policy request.
- [x] Curated executable path lookup; supervisor refuses mismatched executable.
- [ ] Verify every command against its exact upstream pinned version and image.
- [ ] Test real tool output, cancellation, timeout, partial results and failures.
- [ ] Keep each adapter disabled until manifest and isolation conformance pass.

### 3. Authorization and orchestration
- [x] Persistent engagement, membership roles, scope rules and status lifecycle.
- [x] Owner/admin member controls and audited scope replacement/removal.
- [x] Two-person high/critical approvals bound to exact request digests.
- [x] Self-approval rejection in both store and policy engine.
- [x] Service boundary binds authenticated principal membership to policy request.
- [x] Strict OIDC ID-token verifier with issuer/audience/nonce/signature/time/ACR/AMR checks and deployment-supplied JWKS callback.
- [x] OIDC authorization-code transaction coordinator with PKCE S256, state/nonce binding, one-time state consumption, TTL, bounded pending transactions and exact HTTPS redirect allowlisting.
- [x] SQLCipher-only OIDC session metadata store with hashed session/CSRF tokens, expiry, revocation and Secure/HttpOnly/SameSite cookie helpers.
- [x] Bounded HTTPS OIDC authorization-code token exchange with redirect refusal, timeout and response-size limits.
- [x] SQLCipher-backed shared OIDC transaction storage with atomic one-time consumption and browser-binding cookie.
- [x] SQLCipher-backed browser sessions, hashed tokens, key-provider support, CSRF cookie/header verification, exact Origin/Host checks, logout and revocation.
- [x] Authenticated TLS HTTP handler for engagement create/list/read, membership/status management, policy-bound job submit/read/list/events and role-checked cancellation.
- [x] Encrypted request blob references are retained only in durable metadata and redacted from all HTTP job responses.
- [x] Execution-time membership/role, active-engagement status and canonical scope digest are rechecked before start, dispatch authorization, request decryption and every worker execution poll; scope replacement revokes existing jobs.
- [ ] Live issuer/JWKS rotation, production reverse-proxy, key-vault ACL and browser-flow integration tests.
- [ ] SAML support if required by the deployment.
- [x] Expose authenticated engagement/job HTTP API handler and same-origin browser console with membership roster, role/status/scope administration, bounded job event views and periodic progress refresh.
- [ ] Prove end-to-end idempotency, cancellation, lease expiry and restart recovery.

AuthenticatedPrincipal instances created directly by callers are rejected; only a verifier-issued principal carries the in-process proof accepted by the service. The HTTP integration provides bounded HTTPS token exchange, SQLCipher-backed cross-process OIDC transactions, browser-binding cookie, encrypted sessions, Secure/HttpOnly session cookies, double-submit CSRF, exact Origin/Host checks, logout/revocation and authenticated engagement/job routes. Sensitive job parameters and targets are stored in a separate AES-256-GCM blob store bound to the durable job digest; the job database keeps only an opaque reference, which is never returned by the API. The executable adapter factory retrieves that exact request and checks the tool's target/operation extraction against the authorized request before building argv. A live membership/role guard is polled throughout execution. The handler is a composition factory and must be deployed behind its TLS listener or a correctly configured TLS reverse proxy. Live issuer/JWKS, reverse-proxy and production key-vault verification remain open. The service must not be exposed directly to untrusted clients.

### 4. Isolation and evidence
- [x] Concrete rootless Podman supervisor for network-disabled workers.
- [x] Read-only root/bind mounts, private namespaces, dropped capabilities,
      no-new-privileges and resource ceilings.
- [x] Signed attestation/recovery snapshots, bounded report capture and
      encrypted worker output.
- [x] Supervisor cleanup fails closed if container removal cannot be confirmed.
- [x] AES-256-GCM evidence blob backend.
- [x] Optional SQLCipher encryption for finding, evidence, job, engagement and
      supervisor metadata stores, with encrypted backup/migration/rotation.
- [ ] Live Podman host and kernel/cgroup verification.
- [ ] Host-enforced IP/port egress allowlist, redirect/DNS-rebinding controls.
      Current supervisor denies all network egress.
- [x] Deployment key-provider interfaces and vault-backed encrypted backup/restore/offline SQLCipher key-rotation helper.
- [x] Staged AES-256-GCM blob-store re-encryption preserves opaque references and verifies every destination blob before cutover.
- [x] Podman supervisor accepts distinct vault-managed signing, output-encryption and SQLCipher metadata keys; production process mode fails closed without encrypted supervisor metadata.
- [ ] Validate real key-vault ACLs, multi-database recovery and restore/rotation drills in the deployment environment.
- [ ] Fault-injection tests against real supervisor crashes and orphan workers.

Python protocols and mocked runtime tests do not prove live host isolation.

### 5. Interface and reporting
- [x] Offline JSON and standalone HTML report export.
- [x] Loopback-only catalogue and offline report-import dashboard with token gate.
- [x] Authenticated engagement/job API for membership, scope creation, status, job submission/read/cancel and bounded audit events.
- [x] Browser dashboard integration for role/scope/status/member administration, 15-second job-list refresh, and bounded (100-event) job audit-event views.
- [x] Authenticated `GET /api/jobs/{job_id}/output` route integrated with the role-gated, redacting and size-bounded worker-output service; route is disabled unless a deployment supplies the service.
- [ ] Production encrypted-output loader and reviewed redactor wiring, independent redaction review, and live output-store verification.
- [x] Same-origin authenticated browser console for OIDC sign-in, session status/logout, engagement listing, approval inbox/detail, engagement job listing/detail, membership/status administration, scope replacement, and bounded audit-event inspection; static assets are packaged and served with a restrictive same-origin CSP. Mutations use CSRF-protected same-origin requests and remain subject to server-side RBAC.
- [ ] Asset, finding, evidence and scan-history views.
- [ ] Report export and access-control validation.

### 6. Validation and release
- [x] CI runs Python 3.11/3.12/3.13, Ruff, Bandit, pip-audit and Gitleaks.
- [x] Automated tests cover synthetic imports, mocked APIs, offline pipeline,
      SQLCipher, encrypted evidence, encrypted job requests, engagement approvals,
      browser CSRF/session flows, incremental audit integrity and mocked Podman.
- [x] Incremental engagement/job audit-chain verification avoids a full history scan on every append while forcing a full recheck after external database changes.
- [x] A later full CI run passed on commit `8e12eaedb24059c6d32f1808f1dc0aeba8eb07ba` (GitHub Actions run 51028062379): Python 3.11/3.12/3.13 test jobs, Ruff intelligence lint, Bandit/security-static, pip-audit, and Gitleaks all succeeded.
- [ ] Changes after `8e12eaedb24059c6d32f1808f1dc0aeba8eb07ba` are awaiting GitHub Actions; do not treat the earlier success as verification of the current branch head.
- [ ] Adapter contract/integration tests against pinned disposable tools.
- [ ] Security tests for scope bypass, redirects, DNS rebinding, metadata access,
      argv injection, secret leakage, mount escape, output overflow, orphan
      processes and audit failure.
- [ ] Complete dependency, SBOM, secret and license compliance review.
- [ ] Review newly added HTTP integration with independent security review and production configuration tests.
- [ ] Authorized lab validation and performance profiling.
- [x] Installation, operations, backup, recovery and troubleshooting guide published in `documentation/INSTALLATION_AND_OPERATIONS.md` (deployment restore/rotation drills remain a separate verification gate).
- [ ] Reproducible release build and independent release-readiness review.

## Release rule

Phase 1 may be marked complete only when every mandatory gate above is
implemented and verified or explicitly removed from Phase 1 scope by a
documented, approved scope change. A catalog entry, parser, contract or passing
unit test is not evidence that an external scanner or production execution
boundary works.

No third-party scanner may be activated by this checklist. Explicit engagement
authorization, upstream terms review and trusted supervisor verification remain
mandatory.
