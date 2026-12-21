# Adapter package

- protocol.py defines the adapter lifecycle interface.
- catalog.py contains a curated metadata-only Phase 1 tool inventory.
- normalizers.py provides bounded parsers for selected untrusted scanner output.

Catalog membership is not installation, enablement, execution permission, or
proof that a dedicated adapter exists. Unknown tools are not dynamically
loaded. No adapter executes a process in the orchestrator.

Enablement requires source/licence review, a dedicated adapter, immutable
worker image and manifest, explicit scope and policy authorization, isolated
supervisor enforcement, evidence handling, and passing tests.

See documentation/PHASE1_INTEGRATION_MATRIX.md and
documentation/ADAPTER_CONTRACT.md.
