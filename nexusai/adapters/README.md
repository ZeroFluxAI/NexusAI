# Adapter package

- protocol.py defines the adapter lifecycle interface.
- catalog.py contains a curated metadata-only Phase 1 tool inventory.
- normalizers.py and normalizers_extended.py provide bounded parsers for selected untrusted scanner output.\n- reporting.py renders safe JSON and standalone HTML reports.\n- The read-only CLI lists tools and imports existing reports; it never launches scanners.

Catalog membership is not installation, enablement, execution permission, or
proof that a dedicated adapter exists. Unknown tools are not dynamically
loaded. No adapter executes a process in the orchestrator.

Enablement requires source/licence review, a dedicated adapter, immutable
worker image and manifest, explicit scope and policy authorization, isolated
supervisor enforcement, evidence handling, and passing tests.

See documentation/PHASE1_INTEGRATION_MATRIX.md and
documentation/ADAPTER_CONTRACT.md.

## Executable adapter registry

executable.py contains shell-free argument builders for all 27 catalog tools.
Each builder has an exact required/optional input contract, validates target
or worker-local path values, pins one absolute executable path and emits an
immutable argv tuple. It never launches a process. Worker execution is wired
through nexusai/runtime/adapter_factory.py, which combines the builder with
durable job authorization and administrator-owned WorkerAdapterProfile
configuration before creating a WorkerLaunchSpec for WorkerDispatcher.

A catalog entry or successful argv build does not enable a tool. Each tool
still needs a reviewed digest-pinned image, matching AdapterManifest,
resource profile, approved mount resolver and trusted network-policy resolver.
The current Podman backend is network-disabled and therefore refuses network
egress rather than pretending to enforce an allowlist.
