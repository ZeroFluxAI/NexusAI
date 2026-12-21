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

Assessment: [Source Assessment and Integration Plan](SOURCE_ASSESSMENT_AND_INTEGRATION_PLAN.md). This is a preliminary documentation/source review, not a complete security audit or execution validation.

## Phase 3 — Core platform
- [ ] Define normalized data models and JSON schemas.
- [ ] Implement policy and authorization layer.
- [ ] Implement evidence and provenance model.
- [ ] Implement capability registry and adapter contracts.
- [ ] Implement orchestrator lifecycle and cancellation.
- [ ] Define resource isolation and per-integration environments.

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
