# Engagement authorization and orchestration

Status: persistent authorization primitives and a service boundary are
implemented. An HTTP authentication provider/API and full dashboard workflow
remain outstanding.

## Persistent model

- Engagement lifecycle: draft, active, paused, closed. Closed is terminal.
- Membership roles: owner, admin, operator, reviewer, viewer.
- Owner-only appointment of admins; admins may manage non-admin members.
- Scope rules are persisted per engagement. Only owner/admin may replace scope.
- Member removal is audited and immediately affects subsequent authorization.
- Every mutation appends an event to a SHA-256 hash-linked audit sequence.
  This detects modification/reordering of retained events; without an external
  anchor, it does not prove that a privileged attacker did not truncate the
  entire tail of the event log.

## Request binding

EngagementAuthorizationService requires an explicit HTTPS trusted-issuer allowlist and an AuthenticatedPrincipal issued by a trusted verifier. Directly constructed caller principals and principals from non-allowlisted issuers do not carry accepted authorization and are rejected. The OIDC verifier issues the principal only after signature and claim validation; a trusted non-OIDC middleware must use an equivalent verifier-only integration. The service ignores caller-supplied actor and
role fields, derives subject and role from the authenticated principal and
persistent membership, checks the role-to-capability allowlist, reads current
engagement status and scope, then constructs the trusted policy request.

The optional OIDCAuthenticator verifies ID-token signature using a deployment-supplied,
issuer-pinned JWKS callback. It enforces HTTPS issuer, RS256/ES256/EdDSA allowlist,
issuer, audience, expiry, not-before, issued-at, maximum token lifetime, required
nonce, optional ACR and required AMR. It rejects unknown/duplicate JWKS key IDs,
remote key URLs and unsupported JWT headers. It returns a principal containing
only subject, issuer and authentication context; email and group claims are not
copied. Install with the auth extra. The deployment must provide a TLS-verified
JWKS callback and handle JWKS refresh. The bundled token-exchange client supports
public PKCE clients and confidential clients using HTTP Basic client authentication;
confidential-client secrets must be retrieved from the deployment vault and are
never placed in the token request body. OIDCAuthorizationFlow adds a process-local
PKCE S256 authorization-code transaction coordinator: it creates state and nonce,
pins the exact HTTPS redirect URI, expires and consumes state once, and delegates
token exchange to a deployment-supplied callback. That callback must use TLS
verification, reject redirects and bound token responses. The transaction
coordinator is not shared across worker processes. OIDCSessionStore provides
SQLCipher-only session metadata with hashed session/CSRF tokens, expiry and
revocation; its cookie helpers use Secure, HttpOnly, SameSite=Strict session
cookies and a separate readable CSRF cookie. The store requires a 32-byte key
and never stores raw session or CSRF tokens. HTTP cookie parsing, Origin checks,
CSRF enforcement on state-changing routes, multi-worker transaction sharing,
logout/revocation routes and live OIDC provider tests remain integration work.
Do not expose the Python service directly to untrusted clients.

## Two-person approvals

- Only owner/admin/operator may request approval for a high/critical capability.
- The requester designates an independent owner/admin/reviewer.
- Self-approval is rejected by the persistent store and independently by the
  policy engine.
- Approval is bound to the exact normalized policy request digest, engagement,
  requester, designated approver and expiry.
- Approval decisions and consumption are audited.
- Before consumption, requester and approver membership/roles are rechecked.
- A consumed approval cannot be replayed. The persistent grant is burned before
  the in-memory policy engine receives it; a crash can waste an approval but
  cannot make it reusable.
- This release disallows combining a one-time approval with an idempotency key.
  Retry-safe approval/idempotency coordination remains future work.

Approval reasons are stored as SHA-256 digests rather than free text to reduce
accidental storage of credentials or personal data.

## Job submission

The service binds the principal and engagement before handing the exact request,
scope rules and one-time approval to JobCoordinator. Job reads require
engagement membership. Policy evaluation remains authoritative and is repeated
at submission time.

## Remaining integration gates

- Replace the process-local OIDC transaction store with a protected shared store for multi-worker deployments; implement the HTTPS token-exchange callback and wire the encrypted session store/cookie helpers into HTTP middleware with Origin checks, CSRF enforcement, logout/revocation routes and live issuer/JWKS rotation tests.
- Add SAML and non-OIDC session authentication only if required by the deployment.
- Expose authenticated engagement/job APIs with CSRF, rate limits, request-size
  limits and role-aware response filtering.
- Wire API and dashboard exclusively through this service boundary.
- Add end-to-end HTTP tests for authorization, scope changes, approval replay,
  membership revocation, audit failure and job cancellation.
- Add external audit-chain anchoring or signed checkpoints for truncation
  detection.
