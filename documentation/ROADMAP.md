# NexusAI Roadmap

## Phase 1 — Foundation
- [x] Create workspace and source archive.
- [x] Verify source repositories and licences (initial repository-level inventory; full audit remains open).
- [x] Create ZeroFluxAI forks.
- [x] Publish repository foundation and integration references.

## Phase 2 — Source assessment
- [x] Review project-level architecture and primary dependency manifests.
- [x] Map overlapping capabilities and propose integration ownership.
- [x] Identify documented execution/security boundaries requiring NexusAI enforcement.
- [ ] Complete line-level execution-path and configuration review before activating adapters.
- [ ] Complete licence, bundled asset, dataset, and transitive dependency audit.
- [x] Select preliminary integration order and boundaries.
- [x] Review the pinned Pentest-AI MCP entry points, scope checks, cancellation behavior, and consent boundary; document integration restrictions.
- [x] Review the pinned Deep Eye scanner entry points, URL scope handling, redirects, injection surfaces, plugin loading, and provider configuration; document integration restrictions.
- [x] Review the pinned HexStrike HTTP/MCP boundary, authentication, command execution, and host-management endpoints; document integration restrictions.
- [x] Review the pinned ARTEX authentication, target gate, task egress, worker sandbox, BBOT ingestion trust boundary, and root licence; document integration restrictions.

Assessment: [Source Assessment and Integration Plan](SOURCE_ASSESSMENT_AND_INTEGRATION_PLAN.md). This is a preliminary documentation/source review, not a complete security audit or execution validation.

## Phase 3 — Core platform
- [x] Define initial normalized domain model and JSON Schema contracts (proposed v1; not yet runtime-enforced).
- [x] Specify policy engine decision flow, target handling, risk tiers, approval binding, and budgets.
- [x] Specify evidence provenance and finding lifecycle.
- [x] Specify adapter lifecycle, request/response envelopes, and isolation requirements.
- [x] Add initial default-deny policy evaluator with engagement-bound scope, role/capability allowlists, approvals, target checks, and hard budget ceilings (in-memory; not yet wired to dispatch).
- [x] Add hash-chained in-memory audit ledger and require an audit recorder for allow decisions.
- [ ] Integrate trusted authentication, durable policy/approval/audit storage, and concurrency-safe authorization leases.
- [x] Add evidence metadata catalog, immutable SHA-256/size verification, review gates, and protected blob-store interface (no concrete encrypted backend included).
- [x] Add evidence-backed finding transition primitives, independent validator requirements, and transition history digests (in-memory only).
- [x] Add bounded observation ingestion bound to completed job and adapter versions; imported output remains tool_reported and evidence-backed.
- [ ] Implement a concrete encrypted blob backend, retention/export controls, and end-to-end evidence provenance.
- [ ] Add observation parsing/normalization, durable finding storage, and end-to-end triage workflow.
- [x] Add dependency-free Python package foundation, capability metadata registry, adapter Protocol, and explicit job transition table.
- [ ] Implement policy-enforced capability dispatch and isolated adapter runtime.
- [x] Add SQLite-backed job metadata, transactional state transitions, idempotency, policy-decision binding, policy-version leases, cooperative cancellation, and a hash-chained job-event table.
- [x] Add a policy-to-job coordinator for submit, approval, authorization, start, execution-guard, and finish transitions (adapter dispatch remains unimplemented).
- [ ] Implement worker claiming, cross-process scheduling semantics, secure request-payload storage, and isolated adapter dispatch.
- [ ] Define and implement resource isolation and per-integration environments.

Core contracts: [Domain Model](CORE_DOMAIN_MODEL.md), [Adapter Contract](ADAPTER_CONTRACT.md), [Policy Engine](POLICY_ENGINE_SPEC.md), [Evidence and Findings](EVIDENCE_AND_FINDINGS.md).

## Phase 4 — Integrations, AI and user interfaces
- [ ] Pentest-AI adapter (first candidate; approval-gated).
- [ ] Deep Eye adapter (isolated optional scanner).
- [ ] HexStrike MCP capability broker (disabled by default).
- [ ] ARTEX isolated service adapter (subject to resource and AGPL review).
- [ ] Local model provider abstraction.
- [ ] Optional external provider support.
- [ ] CLI and API.
- [ ] Dashboard and reporting.

## Phase 5 — Validation and release
- [ ] Unit, adapter contract, integration, and security tests.
- [ ] Dependency, SBOM, secret, and licence audits.
- [ ] Authorized lab validation and performance profiling.
- [ ] Documentation and installation guides.
- [ ] Reproducible release builds.
- [ ] Release readiness review.

Testing is intentionally deferred until implementation and integration work is ready. Milestones are targets, not claims of completed functionality.
