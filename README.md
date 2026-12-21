# NexusAI

**An extensible, local-first AI-assisted cybersecurity platform.**

NexusAI is being developed as a modular security platform that coordinates security tools, gathers evidence, enforces authorization policies, and produces explainable findings.

## Project principles

- Local-first AI, with optional external providers.
- Deterministic security tools as the source of technical findings.
- AI-assisted planning and explanation, not unquestioned authority.
- Explicit authorization and scope enforcement.
- Human approval for sensitive or intrusive operations.
- Evidence-backed findings and reproducible reports.
- Modular integrations with independently maintained projects.

## Architecture

See [Architecture](documentation/ARCHITECTURE.md), [Security Model](documentation/SECURITY_MODEL.md), and [Roadmap](documentation/ROADMAP.md).

Core platform contracts:
- [Core Domain Model](documentation/CORE_DOMAIN_MODEL.md)
- [Adapter Contract](documentation/ADAPTER_CONTRACT.md)
- [Isolated Worker Boundary](documentation/WORKER_ISOLATION.md)
- [Worker Supervisor Implementation Checklist](documentation/WORKER_SUPERVISOR_IMPLEMENTATION.md)
- [Policy Engine Specification](documentation/POLICY_ENGINE_SPEC.md)
- [Evidence and Finding Lifecycle](documentation/EVIDENCE_AND_FINDINGS.md)
- [JSON Schemas](nexusai/schemas/)
- [Audit Ledger](nexusai/audit/README.md)
- [Orchestrator](nexusai/orchestrator/README.md)
- [Worker Runtime](nexusai/runtime/README.md)
- [Evidence Service](nexusai/evidence/README.md)
- [Finding Lifecycle](nexusai/core/FINDINGS.md)
- [Observation Ingestion](nexusai/observations/README.md)
- [Pentest-AI Integration Review](documentation/PENTEST_AI_INTEGRATION_REVIEW.md)
- [Deep Eye Integration Review](documentation/DEEP_EYE_INTEGRATION_REVIEW.md)
- [HexStrike AI Integration Review](documentation/HEXSTRIKE_INTEGRATION_REVIEW.md)
- [ARTEX Integration Review](documentation/ARTEX_INTEGRATION_REVIEW.md)
- [Policy Package](nexusai/policy/README.md)

## Source integrations

Third-party projects are maintained as Git submodules under `integrations/`.
Their original licences and notices remain applicable.

## Development status

Foundation, proposed core contracts, and dependency-free Python scaffolding are
in place. The initial default-deny policy evaluator, in-memory audit ledger,
SQLite-backed job store, policy-to-job coordinator, evidence metadata service,
evidence-backed finding lifecycle, and untrusted observation ingestion are
implemented as core primitives.

The isolated worker milestone now defines immutable launch specifications,
pinned worker-image digests, bounded resource and output limits, explicit
filesystem/network policies, supervisor attestations, and a fail-closed
authorization/attestation launch gate and a lifecycle dispatcher that
coordinates an injected supervisor, validates bounded results, captures
worker reports through the evidence service, and records terminal job
outcomes. Durable dispatch authorization is bound to capability risk and exact
adapter/capability versions, not caller-supplied launch metadata. Captured
worker reports remain NOT_REVIEWED until a separate review process approves
their use.

The runtime dispatcher is not yet backed by a concrete production worker
supervisor, and the evidence service still requires a concrete encrypted blob
backend. Fourteen JSON
Schemas are provided; JSON syntax parsing is not a substitute for formal
schema validation or runtime testing. No integrations have been executed,
and production readiness is not established.
