# Policy package

The v1 policy engine is deliberately default-deny and does not execute tools.

- Every request must carry authenticated actor context and a configured role.
- Role-to-capability allowlists are empty by default; no role can dispatch until explicitly configured.
- Scope rules are bound to one engagement; explicit deny rules override allows.
- Host matching is exact or a single leading subdomain wildcard. General glob patterns are rejected.
- Hostname and URL requests require an injected resolver; no implicit DNS lookup is performed.
- Non-global addresses are blocked unless they fall inside an explicitly enumerated isolated-lab network.
- Every request is checked against policy-level resource ceilings.
- High and critical capabilities require a single-use approval bound to the exact request digest.
- Critical capabilities remain disabled unless a dedicated policy instance explicitly enables them.
- Decisions have a short expiry and include the request digest and matched rule IDs.
- A policy allow is impossible unless an audit recorder is configured and successfully records the decision.

The approval store is in-memory and not durable or distributed. A production approval service must provide atomic consumption, revocation, authenticated approver identity, and concurrency-safe policy leases. The resolver must have strict timeouts and the eventual network adapter must pin or revalidate the actual connection destination to mitigate DNS rebinding. This module alone cannot guarantee that property.
