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
complete SBOM or license-compliance conclusion.

### 2. Executable adapters
- [x] Dedicated shell-free argv builder for each of the 27 catalog tools.
- [x] Strict required/optional parameter validation and declared output format.
- [x] Unit tests for command construction, malformed targets, ports and paths.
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
- [ ] Implement the deployment HTTPS token-exchange callback and shared transaction storage; wire cookie/CSRF helpers into HTTP middleware with Origin checks, logout/revocation routes, authenticated HTTP APIs and provider-failure integration tests.
- [ ] SAML support if required by the deployment.
- [ ] Expose authenticated engagement/job APIs and connect dashboard.
- [ ] Prove end-to-end idempotency, cancellation, lease expiry and restart recovery.

AuthenticatedPrincipal instances created directly by callers are rejected; only a verifier-issued principal carries the in-process proof accepted by the service. OIDC ID-token verification and a process-local PKCE/state/nonce transaction coordinator are implemented. The coordinator delegates HTTPS token exchange to deployment code and its pending transaction state is process-local. A SQLCipher-only session store now persists hashed session/CSRF tokens and revocation metadata, but browser cookie parsing, Origin/CSRF enforcement, logout routes, shared transaction storage, JWKS refresh and authenticated HTTP routes remain deployment/API work. The service must not be exposed directly to untrusted clients.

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
- [ ] Deployment key-vault wiring, ACL validation and restore/rotation drills.
- [ ] Fault-injection tests against real supervisor crashes and orphan workers.

Python protocols and mocked runtime tests do not prove live host isolation.

### 5. Interface and reporting
- [x] Offline JSON and standalone HTML report export.
- [x] Loopback-only catalogue and offline report-import dashboard with token gate.
- [ ] Authenticated engagement API and dashboard for roles, scope, approvals,
      job controls, progress and bounded logs.
- [ ] Asset, finding, evidence and scan-history views.
- [ ] Report export and access-control validation.

### 6. Validation and release
- [x] CI runs Python 3.11/3.12/3.13, Ruff, Bandit, pip-audit and Gitleaks.
- [x] Automated tests cover synthetic imports, mocked APIs, offline pipeline,
      SQLCipher, encrypted evidence, engagement approvals and mocked Podman.
- [x] Latest branch-head CI passed on commit `4a07a1875a48f7b118ae701c55130b1ae54b4219`: 376 tests passed on Python 3.11, 3.12 and 3.13; Ruff, Bandit/security-static, dependency audit, secret scan and CodeQL passed.
- [ ] Adapter contract/integration tests against pinned disposable tools.
- [ ] Security tests for scope bypass, redirects, DNS rebinding, metadata access,
      argv injection, secret leakage, mount escape, output overflow, orphan
      processes and audit failure.
- [ ] Complete dependency, SBOM, secret and license compliance review.
- [ ] Authorized lab validation and performance profiling.
- [ ] Installation, operations, backup, recovery and troubleshooting guides.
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
