# NexusAI

NexusAI is a free-first, local-first cybersecurity orchestration platform.
It centralizes engagement scope, policy authorization, worker orchestration,
evidence provenance, normalized observations, and reporting.

## Phase 1 tool ecosystem
The metadata catalog covers 27 tools across network discovery, attack-surface
mapping, web and API testing, SAST, secrets, dependency security, SBOM, and IaC.
It does not install, enable, or execute listed projects. Bounded importers cover selected native formats plus conservative generic JSON, JSONL, text-line, SBOM JSON, and hardened XML ingestion for additional tools. Imported records remain tool_reported.
Imported output remains tool_reported, not independently validated.

A read-only metadata CLI and offline report importer/exporter are available:

- python -m nexusai tools list
- python -m nexusai tools show nuclei
- python -m nexusai import-output --tool nuclei --format nuclei-jsonl --input scan.jsonl --output report.json\n- python -m nexusai import-output --tool subfinder --format projectdiscovery-jsonl --input subs.jsonl --output subs-report.json\n- python -m nexusai import-output --tool syft --format sbom-json --input sbom.json --output inventory.json\n- python -m nexusai import-output --tool owasp-zap --format generic-xml --input zap.xml --output zap-report.json
- Add --report-format html to create a standalone HTML report.

These commands inspect metadata or parse existing output; they do not run scanners.

A loopback-only catalogue and offline report-import dashboard is available with\n\`python -m nexusai.web.dashboard --host 127.0.0.1 --port 8766\` (requires\n\`NEXUSAI_API_TOKEN\` for report imports). See documentation/LOCAL_DASHBOARD.md.\n\nSee documentation/PHASE1_INTEGRATION_MATRIX.md, documentation/PHASE1_COMPLETION_GATES.md,
documentation/ROADMAP.md,
and documentation/ADAPTER_CONTRACT.md.

## Security boundary
Active testing requires explicit authorized scope, policy approval, resource
limits, and a trusted isolated worker supervisor. The repository currently
defines supervisor contracts but does not ship a concrete production
supervisor. Do not assess systems without explicit authorization.

The four source repositories under integrations/ are pinned references, not
activated adapters. See their individual integration reviews.
