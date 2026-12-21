# Core Domain Model

Status: Proposed contract, version 1. Normative terms MUST, MUST NOT, SHOULD and MAY describe requirements.

NexusAI owns the canonical model. Integrations map native records into it but cannot redefine authorization, provenance, or validity. IDs are immutable UUIDs; timestamps are UTC RFC 3339; every record carries schema_version=1. Secrets and authorization headers are prohibited in domain records.

## Records

- Engagement: id, schema_version, name, owner, status, created_at, updated_at, scope, policy_profile, approval_policy. Status is draft, active, paused, or closed. Activation requires an authorized operator.
- Target: id, engagement_id, kind, value, canonical_value, created_at. Kind is domain, hostname, ipv4, ipv6, url, cidr, repository, or artifact. A target is descriptive, not an authorization token.
- ScopeRule: id, engagement_id, effect, target_pattern, operations, source, created_at. Effect is allow or deny; deny takes precedence; empty operations grant nothing.
- Capability: id, adapter_id, name, version, risk_level, side_effects, input_schema, output_schema. Risk is read_only, low, moderate, high, or critical.
- Job: id, engagement_id, capability_id, requested_by, status, created_at, request_digest, budget. Status is queued, awaiting_approval, authorized, running, succeeded, failed, cancelled, denied, or timed_out.
- Observation: id, job_id, source, observed_at, kind, payload_digest, trust_level. An observation is an untrusted report, not proof of exploitability.
- Finding: id, engagement_id, title, status, severity, confidence, observations, created_at, updated_at. Status is candidate, observed, validated, or rejected. Validation requires a recorded method, evidence, actor, and timestamp.
- EvidenceRef: id, engagement_id, kind, storage_ref, sha256, size_bytes, collected_at, source_job_id, redaction_state. Evidence is immutable; redaction creates a separately hashed derivative.
- Approval: id, job_id, request_digest, decision, approver, decided_at, expires_at. Decision is approved, denied, or revoked. Approval is single-use, time-limited, and bound to exact request, targets, capability, and budget.
- AuditEvent: id, engagement_id, event_type, actor, occurred_at, correlation_id, payload_digest, previous_event_digest. Audit events are append-only and contain no secrets.

## Invariants

1. Every job belongs to one engagement and one declared capability.
2. Every dispatch has a fresh policy decision for the exact immutable request.
3. Every observation identifies its job and adapter version.
4. Every validated finding references evidence and a reproducible validation method.
5. Required high-risk approvals match the request digest and remain unexpired.
6. Denials, approvals, dispatch, cancellation, timeout, and ingestion are auditable.
7. Engagement deletion cannot erase audit history or retention obligations.
8. Imported data is untrusted and must be schema-validated, size-limited, and sanitized.

JSON Schema files under nexusai/schemas define the initial interchange contract. Cross-record invariants are enforced by services and policy checks.