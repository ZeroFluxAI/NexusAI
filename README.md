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
- [Policy Engine Specification](documentation/POLICY_ENGINE_SPEC.md)
- [Evidence and Finding Lifecycle](documentation/EVIDENCE_AND_FINDINGS.md)
- [JSON Schemas](nexusai/schemas/)
- [Audit Ledger](nexusai/audit/README.md)
- [Policy Package](nexusai/policy/README.md)

## Source integrations

Third-party projects are maintained as Git submodules under `integrations/`.
Their original licences and notices remain applicable.

## Development status

Foundation, proposed core contracts, and dependency-free Python scaffolding are in place. The initial default-deny policy evaluator and an in-memory hash-chained audit ledger are implemented but not yet wired to dispatch or durable storage. Nine JSON Schemas are provided; policy and audit schemas still require formal meta-validation. No integrations have been executed, and production readiness is not established.
