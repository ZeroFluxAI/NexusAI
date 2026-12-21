# NexusAI

NexusAI is a free-first, local-first cybersecurity orchestration platform.
It centralizes engagement scope, policy authorization, worker orchestration,
evidence provenance, normalized observations, and reporting.

## Phase 1 tool ecosystem

The 27-tool catalogue covers network discovery, attack-surface mapping,
web and API testing, SAST, secrets, dependency security, SBOM, and IaC.
Dedicated shell-free command builders validate each tool's arguments and
output contract, but they do not install or automatically activate third-party
projects. Exact upstream-version conformance and real-tool execution tests
remain release gates. Bounded importers cover selected native formats plus
conservative generic JSON, JSONL, text-line, SBOM JSON, and hardened XML.

All imported observations remain `tool_reported`, not independently
validated findings.

A read-only metadata CLI and offline report importer/exporter are available:

```sh
python -m nexusai tools list
python -m nexusai tools show nuclei
python -m nexusai import-output --tool nuclei --format nuclei-jsonl --input scan.jsonl --output report.json
python -m nexusai import-output --tool subfinder --format projectdiscovery-jsonl --input subs.jsonl --output subs-report.json
python -m nexusai import-output --tool syft --format sbom-json --input sbom.json --output inventory.json
python -m nexusai import-output --tool owasp-zap --format generic-xml --input zap.xml --output zap-report.json
```

Add `--report-format html` to create a standalone HTML report. These
commands inspect metadata or parse existing output; they do not run scanners.

A loopback-only catalogue and offline report-import dashboard is available:

```sh
python -m nexusai.web.dashboard --host 127.0.0.1 --port 8766
```

Set `NEXUSAI_API_TOKEN` in the current shell before starting the dashboard.
See [Local Dashboard](documentation/LOCAL_DASHBOARD.md).

See [Phase 1 Integration Matrix](documentation/PHASE1_INTEGRATION_MATRIX.md),
[Phase 1 Completion Gates](documentation/PHASE1_COMPLETION_GATES.md),
[Roadmap](documentation/ROADMAP.md), and
[Adapter Contract](documentation/ADAPTER_CONTRACT.md).

## Security boundary

Active testing requires explicit authorized scope, policy approval, resource
limits, and a trusted isolated worker supervisor. NexusAI includes a concrete
rootless Podman supervisor for **offline-only workers**: it enforces
`--network=none`, uses digest-pinned preloaded images, and applies restricted
mounts, namespaces, capabilities, and resource ceilings. It does not provide
network-enabled scanning. Live host/kernel/cgroup verification, deployment key
vault integration, and real tool/image conformance remain release gates. Do
not assess systems without explicit authorization.

The four source repositories under `integrations/` are pinned references,
not activated adapters. See their individual integration reviews.
