# Authenticated HTTP API and OIDC deployment

This module set provides a TLS-only HTTP handler factory, a bounded HTTPS
server, OIDC authorization-code exchange, encrypted cross-process login
transactions, encrypted browser sessions, CSRF enforcement, engagement CRUD
operations and policy-bound job submission/read/cancellation.

It does not start security tools from HTTP request handlers. Job execution
still requires the independent policy decision, signed adapter manifest,
verified worker supervisor and runtime dispatch gate.

## OIDC composition

Use an issuer-pinned HTTPS authorization endpoint and token endpoint. The
JWKS callback supplied to OIDCAuthenticator must fetch only the configured
issuer's JWKS over certificate-verified TLS, reject redirects, bound responses,
and refresh keys safely. The authorization and token endpoints are explicit
configuration; this package does not perform dynamic discovery.

~~~python
from nexusai.engagements import (
    OIDCAuthenticator, OIDCAuthorizationFlow, OIDCTokenExchange,
    OIDCTransactionStore, OIDCSessionStore,
)
from nexusai.web import OIDCBrowserSessionMiddleware

transaction_store = OIDCTransactionStore(
    "/var/lib/nexusai/oidc-transactions.db",
    key_provider=database_key_provider,
    key_id="nexusai-oidc-transactions-v1",
)
session_store = OIDCSessionStore(
    "/var/lib/nexusai/oidc-sessions.db",
    key_provider=database_key_provider,
    key_id="nexusai-oidc-sessions-v1",
)
authenticator = OIDCAuthenticator(
    issuer="https://identity.example",
    client_id="nexusai",
    jwks_provider=issuer_pinned_jwks_provider,
)
exchange = OIDCTokenExchange(
    token_endpoint="https://identity.example/oauth2/token",
    client_id="nexusai",
)
flow = OIDCAuthorizationFlow(
    authenticator,
    authorization_endpoint="https://identity.example/oauth2/authorize",
    client_id="nexusai",
    redirect_uri="https://nexus.example/auth/callback",
    allowed_redirect_uris=frozenset({"https://nexus.example/auth/callback"}),
    code_exchange=exchange,
    transaction_store=transaction_store,
)
sessions = OIDCBrowserSessionMiddleware(
    session_store,
    allowed_origins=frozenset({"https://nexus.example"}),
)
~~~

The two database keys must be independent random 32-byte values supplied by
an OS key vault or secret manager. Never put keys in source control, command
arguments, environment variables, application logs or database files. The
key provider must keep old key versions available until encrypted backups and
restore drills are verified.

OIDCTransactionStore encrypts state, nonce, PKCE verifier and redirect URI
with SQLCipher. It stores a SHA-256 hash of the browser-binding cookie and
atomically consumes a matching state exactly once across processes. A
short-lived __Host-nexusai_oidc_tx cookie (Secure, HttpOnly, SameSite=Lax)
binds the authorization response to the browser that initiated login,
preventing login-CSRF by replaying an attacker's callback in another browser.

OIDCTokenExchange sends only the authorization-code grant and PKCE verifier
to the explicitly configured HTTPS endpoint. It uses the platform TLS trust
store, does not follow redirects, applies a request timeout and response-size
limit, and returns only the ID-token string. Access and refresh tokens are not
persisted by this integration. The existing OIDCAuthenticator validates
issuer, audience, signature, nonce, time claims and configured ACR/AMR policy.

## HTTP handler and TLS listener

Compose the existing EngagementStore, JobStore, PolicyEngine, JobCoordinator,
EngagementAuthorizationService and CapabilityRegistry, then create the handler:

~~~python
from nexusai.web import authenticated_api_handler, serve_authenticated_api

handler = authenticated_api_handler(
    authorization_flow=flow,
    session_store=session_store,
    sessions=sessions,
    authorization=authorization_service,
    engagements=engagement_store,
    capabilities=capability_registry,
)
serve_authenticated_api(
    handler,
    host="127.0.0.1",
    port=8767,
    certfile="/etc/nexusai/tls/fullchain.pem",
    keyfile="/etc/nexusai/tls/private-key.pem",
)
~~~

The listener requires TLS 1.2 or newer, a regular certificate/key file and a
private key with no group/other permissions. For reverse-proxy deployments,
bind to loopback and configure the proxy to preserve the original Host and
Origin correctly. This application deliberately does not trust
X-Forwarded-* headers. Do not expose the legacy local dashboard or this API
over plaintext HTTP.

## Routes

| Method | Route | Purpose |
|---|---|---|
| GET | /auth/login | Start OIDC authorization and set browser-binding cookie |
| GET | /auth/callback | Verify browser binding, exchange code, verify ID token and issue session |
| POST | /auth/logout | CSRF-protected session revocation and cookie clearing |
| GET | /api/me | Current verified principal |
| GET | /api/engagements | Membership-scoped engagement list |
| POST | /api/engagements | Create engagement and explicit scope |
| GET | /api/engagements/{id} | Read an engagement after membership check |
| POST | /api/engagements/{id}/status | Owner/admin status transition |
| POST | /api/engagements/{id}/members | Owner/admin member management |
| GET | /api/engagements/{id}/jobs | Bounded membership-scoped job list |
| POST | /api/jobs | Policy-bound job submission using a registered capability |
| GET | /api/jobs/{id} | Job read after verified principal and membership check |
| GET | /api/jobs/{id}/events | Bounded job audit-event history |
| POST | /api/jobs/{id}/cancel | Role-checked durable cancellation request |

All state-changing API routes require a valid session, an exact allowlisted
HTTPS Origin, a matching Host, and a double-submit CSRF token in both the
readable CSRF cookie and X-CSRF-Token header. Duplicate security headers,
duplicate cookies, duplicate JSON object keys, non-standard JSON constants,
ambiguous HTTP framing and oversized bodies are rejected. Error responses do
not echo tokens, callback codes, provider responses or internal exceptions.

The job submission endpoint accepts only a capability already present in the
administrator-controlled registry. The authorization service derives the
actor and role from the verified principal and persistent membership, then
applies scope, capability allowlists, approval rules and policy audit before
creating a job. Configure JobCoordinator with an EncryptedJobRequestStore and
an independent AES-256-GCM key before enabling this route. The canonical
PolicyRequest payload (including targets, operations and parameters) is stored
only as an encrypted blob; the SQLCipher job row retains its digest and opaque
blob reference. The API never returns that reference. WorkerAdapterProfile
must provide administrator-owned target and operation extractors; the
adapter factory loads the immutable payload from the encrypted store, verifies
its digest against the durable job, and rejects argv targets/operations not
covered by the original policy request. No endpoint accepts an executable
path, raw argv, shell command, container image, network policy or worker
manifest from the client.

## Key lifecycle, backup and rotation

DatabaseKeyLifecycle performs encrypted backup, restore and offline key
rotation using key IDs resolved from the deployment key provider. Before
rotation, stop every process using the database; the SQLCipher rotation helper
rejects active WAL/SHM sidecars and creates an encrypted backup under the old
key before publishing the new-key database. Test restore from that backup
before retiring the old vault key. Rotation of a multi-database deployment is
a coordinated maintenance operation; this helper intentionally does not claim
an atomic cross-database transaction.

## Verification boundaries

Unit/integration tests exercise the HTTP handler on loopback, synthetic OIDC
claims, encrypted SQLite, cross-instance transaction consumption, CSRF,
session revocation and policy-bound job lifecycle. They do not replace a
live identity-provider test, real TLS reverse-proxy validation, host key-vault
ACL review, Podman/kernel isolation tests, upstream tool-version conformance,
or authorized lab testing.

## Approval and membership administration

- `GET /api/approvals` returns only unexpired pending approvals assigned to
  the authenticated reviewer/admin, including an integrity-checked safe request
  summary (capability, targets, operations, side effects, budget and a strict
  allowlist of non-secret parameters). It does not expose other engagements'
  approval queues.
- `POST /api/approvals` accepts the same policy request fields as job
  submission plus `designated_approver`, `reason`, and optional `ttl_seconds`.
  The approval record stores the request digest and reason digest, not raw
  targets or parameters.
- `GET /api/approvals/{approval_id}` returns the request summary and current status only to the requester or designated approver.
- `POST /api/approvals/{approval_id}/decision` accepts an explicit boolean
  `approve` and optional reason. The store enforces the designated independent
  approver, current reviewer membership, expiry and one-time decision.
- `POST /api/engagements/{engagement_id}/members/remove` accepts a subject and
  is restricted to owners/admins by the engagement store. Removing a member
  immediately causes the execution-time membership guard to fail on its next
  worker poll.

All these mutation routes require the same authenticated session, exact Origin
and Host, and double-submit CSRF checks as job submission and cancellation.

- `POST /api/engagements/{engagement_id}/members/role` accepts a subject and
  new role. Owner/admin assignment restrictions are enforced in the store, and
  role changes are audited. A changed role invalidates any active job bound to
  the member's previous role on the next execution guard poll.

- `GET /api/engagements/{engagement_id}/scope` returns the current scope rules
  to engagement members.
- `POST /api/engagements/{engagement_id}/scope` replaces the complete bounded
  scope rule set and is restricted to owners/admins. Jobs persist the canonical
  scope digest; changing scope invalidates active jobs on the next worker guard
  poll, in addition to membership and engagement-status changes.
