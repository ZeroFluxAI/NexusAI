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

## Source integrations

Third-party projects are maintained as Git submodules under `integrations/`.
Their original licences and notices remain applicable.

## Development status

Foundation, proposed core contracts, and dependency-free Python scaffolding are in place. Five schemas have passed JSON syntax parsing. Policy enforcement, isolated adapter execution, integration validation, and production readiness are not yet established.
