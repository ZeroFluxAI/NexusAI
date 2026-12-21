# NexusAI

NexusAI is a free-first, local-first cybersecurity orchestration platform.
It centralizes engagement scope, policy authorization, worker orchestration,
evidence provenance, normalized observations, and reporting.

## Phase 1 tool ecosystem
The metadata catalog covers 27 tools across network discovery, attack-surface
mapping, web and API testing, SAST, secrets, dependency security, SBOM, and IaC.
It does not install, enable, or execute listed projects. Selected bounded
parsers support Nuclei, ProjectDiscovery httpx, SARIF 2.1.0, Gitleaks, and Trivy.
Imported output remains tool_reported, not independently validated.

See documentation/PHASE1_INTEGRATION_MATRIX.md, documentation/ROADMAP.md,
and documentation/ADAPTER_CONTRACT.md.

## Security boundary
Active testing requires explicit authorized scope, policy approval, resource
limits, and a trusted isolated worker supervisor. The repository currently
defines supervisor contracts but does not ship a concrete production
supervisor. Do not assess systems without explicit authorization.

The four source repositories under integrations/ are pinned references, not
activated adapters. See their individual integration reviews.
