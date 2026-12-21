# Policy package

The v1 policy engine is deliberately default-deny and does not execute tools.

- Scope rules must explicitly cover every target and operation.
- Explicit deny rules override allow rules.
- Hostnames and URLs are resolved before a decision; non-global addresses are blocked by default.
- High and critical capabilities require a single-use approval bound to the exact request digest.
- Critical capabilities remain disabled unless a dedicated policy instance explicitly enables them.
- Policy decisions have a short expiry and include the request digest and matched rule IDs.

The included approval store is in-memory and suitable only as a core primitive. It is not durable, distributed, or production-ready. A future persistent approval/audit service must provide atomic consumption, revocation, authenticated approver identity, and concurrency-safe policy leases. Network adapters must pin or revalidate the actual connection destination to mitigate DNS rebinding; this module alone cannot guarantee that property.
