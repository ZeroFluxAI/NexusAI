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

## Architecture and planning

- [Architecture](documentation/ARCHITECTURE.md)
- [Security Model](documentation/SECURITY_MODEL.md)
- [Roadmap](documentation/ROADMAP.md)
- [Preliminary Source Assessment and Integration Plan](documentation/SOURCE_ASSESSMENT.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)

## Source integrations

Third-party projects are maintained as Git submodules under `integrations/`.
Their original licences and notices remain applicable. NexusAI will use adapter boundaries rather than treating the projects as one merged codebase.

## Development status

Foundation and preliminary source-assessment phase. The assessment is documentation/manifest-based and is not a full source-code audit. No production-readiness or security-validation claim is made at this stage.
