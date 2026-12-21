# NexusAI Python package

NexusAI is a local-first, policy-governed security orchestration platform.

The package includes dependency-free domain contracts, policy and orchestration
primitives, evidence and observation services, runtime dispatch contracts, a
metadata-only Phase 1 tool catalog, and bounded parsers for selected scanner
output formats.

The catalog does not install, activate, or execute tools. No concrete isolated
supervisor is included yet. Imported scanner output stays untrusted and must
not be treated as a validated vulnerability without independent review.

A read-only CLI is available via python -m nexusai. It lists catalog entries
and imports supported existing scanner output into JSON or standalone HTML
reports; it does not launch tools.

See adapters/README.md and documentation/PHASE1_INTEGRATION_MATRIX.md.
