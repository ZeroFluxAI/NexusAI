# Security Model

## Security requirements

- Explicit authorization for every assessment.
- Scope allowlists and deny-by-default behavior.
- No unrestricted autonomous exploitation.
- Human approval for intrusive or potentially destructive actions.
- Configurable timeouts, rate limits, and execution budgets.
- Safe handling and redaction of credentials and tokens.
- No secrets committed to source control.
- Evidence provenance and audit logs.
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

NexusAI is intended for systems the operator owns or is explicitly authorized to assess. It must not provide a mechanism to evade authorization controls.
