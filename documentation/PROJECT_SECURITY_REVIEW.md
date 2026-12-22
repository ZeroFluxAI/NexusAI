# NexusAI project security review

Status: **code review and automated checks in progress; deployment certification is not complete.**

## Review scope

The current review covers the application-owned trust boundaries and implementation paths in:

- OIDC authorization-code/PKCE flow, token exchange, ID-token verification, JWKS refresh, transaction storage, browser sessions, CSRF, logout and revocation.
- Engagement membership, scope rules, two-person approvals, job submission, durable policy leases, execution guards and audit chains.
- Encrypted job request blobs, SQLCipher metadata, AES-GCM evidence storage, staged blob re-encryption, encrypted database backup/restore and key-provider interfaces.
- Worker launch contracts, executable argv builders, adapter-profile registry, Podman supervisor, attestation, resource limits, output capture, cancellation and recovery.
- Dashboard and authenticated HTTP request framing, strict JSON parsing, response serialization, access checks and error handling.
- Offline intelligence importers, identity pseudonymization, API clients, relationship traversal, cross-domain correlation, attack-path candidates, risk calibration, evidence quality and finding lifecycle.

This is an application-code review, not an independent penetration test, cryptographic validation, container escape assessment or deployment audit.

## Controls present in the reviewed code

- OIDC uses PKCE S256, one-time state consumption, nonce and browser binding, exact HTTPS redirect allowlisting, bounded token exchange and strict ID-token claims/signature validation.
- OIDC transactions and browser sessions use SQLCipher-backed stores; session and CSRF tokens are stored as hashes. Mutations require CSRF token, exact Origin/Host checks and authenticated session context.
- Job request targets and parameters are encrypted separately from job metadata. HTTP job serialization removes the opaque request reference.
- Approval summaries are integrity checked and intentionally exclude arbitrary parameter values; only allowlisted non-secret parameters are shown, and URL path/query/userinfo components are redacted.
- Job authorization binds the canonical scope-rule digest. Membership, role, engagement status and scope are rechecked at worker start and execution guard polls; scope or membership changes fail closed.
- Worker adapters use shell-free argv construction. Runtime profiles are administrator supplied, immutable and selected by capability. The Podman supervisor is network-disabled, digest-pinned, rootless, read-only and resource bounded; it verifies isolation attestation before process start.
- Offline parsers enforce input/count/size bounds and reject duplicate JSON keys and non-standard constants. Relationship traversal, correlation and calibration have independent work budgets.
- Read-only DefectDojo/Faraday clients validate TLS, same-origin pagination, response media types, redirects and response bounds.
- Dashboard report-import errors return stable error codes rather than reflecting untrusted report content.

## Findings fixed during this review increment

1. Dashboard HTTP request framing now requires exactly one Content-Length and Content-Type, rejects transfer encoding, and requires complete bounded JSON bodies.
2. Dashboard parser errors no longer echo potentially attacker-controlled report fragments.
3. Approval reviewer summaries redact URL paths, query strings and userinfo and reject unsafe parameter structures.
4. Job authorization now includes a canonical engagement scope digest; replacing scope invalidates active jobs at the next execution guard.
5. HTTP engagement/member/status routes reject unexpected fields, and job-list query limits are bounded before integer conversion.
6. Adapter factory regression fixtures now include the required scope-bound authorization digest.

## Automated validation

GitHub Actions runs the Python 3.11/3.12/3.13 test matrix, Ruff intelligence lint, Bandit, pip-audit and Gitleaks. The most recent successful run is recorded in the pull request checks; the branch must be rechecked after every subsequent code change.

## Open risks and release gates

- Podman currently denies all network egress. Network-dependent tools cannot be enabled until a separate host-enforced IP/port egress backend with DNS/redirect revalidation is implemented and independently tested.
- The 27 command builders are not proof of compatibility with exact upstream versions. Each tool still needs pinned image/version conformance, source/dependency/license review, and real output/cancellation/timeout tests.
- Real Podman host/kernel/cgroup/seccomp/AppArmor/SELinux enforcement and orphan-worker recovery have not been proven on a deployment host.
- Production reverse-proxy behavior, issuer/JWKS rotation, vault ACLs, multi-store recovery, encrypted backup restore and key-rotation drills require deployment tests.
- The authenticated browser console now supports engagement/member/status/scope administration, periodic job-list refresh and bounded job audit-event inspection. Raw worker logs remain intentionally unavailable until a separately authorized, redacted and size-bounded API can read the encrypted output store; asset/finding/evidence/history views and report export remain release work.
- Offline intelligence importers do not prove live connector compatibility. Representative current exports, upstream schema drift and high-volume performance need validation.
- SAML is not implemented. Automatic remediation is intentionally not enabled.
- Authorized lab testing, independent penetration testing and external security review remain outstanding.

## Release decision

Do not describe NexusAI as production certified or mark all Phase 1 gates closed until the open release gates are verified. Keep network execution disabled, keep per-tool profiles disabled until their individual conformance review passes, and do not enable automatic remediation.
