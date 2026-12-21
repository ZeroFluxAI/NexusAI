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

EngagementAuthorizationService.bind requires an AuthenticatedPrincipal
from trusted authentication middleware. It ignores caller-supplied actor and
role fields, derives subject and role from the authenticated principal and
persistent membership, checks the role-to-capability allowlist, reads current
engagement status and scope, then constructs the trusted policy request.

The AuthenticatedPrincipal object is not itself a JWT/SAML verifier. The
deployment must validate the issuer, signature, audience, expiry, nonce/session,
and authentication context before constructing it. Do not expose the Python
service directly to untrusted clients.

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

- Implement OIDC/SAML/session verification middleware and key rotation.
- Expose authenticated engagement/job APIs with CSRF, rate limits, request-size
  limits and role-aware response filtering.
- Wire API and dashboard exclusively through this service boundary.
- Add end-to-end HTTP tests for authorization, scope changes, approval replay,
  membership revocation, audit failure and job cancellation.
- Add external audit-chain anchoring or signed checkpoints for truncation
  detection.
