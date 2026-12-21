# NexusAI Source Assessment and Integration Decision

**Status:** Preliminary source-level assessment  
**Branch:** `research/source-assessment`  
**Date:** 2026-12-20  
**Execution status:** No source project was installed, launched, or tested for this assessment.

## 1. Executive decision

NexusAI should remain an independent orchestration and policy platform. Keep the four projects as pinned Git submodules and integrate them through isolated adapters rather than merging their codebases or dependency trees.

Recommended integration order:

1. **Pentest-AI** — first candidate for a constrained CLI/MCP adapter. Its documented workflow includes explicit engagement profiles, scope exclusions, rate limits, dry-run planning, and oracle-based finding verification. It also documents Ollama support.
2. **Deep Eye** — second candidate, initially as an opt-in scanner adapter with a narrow configuration profile and normalized JSON output. Its feature surface is broad, but its dependency set is comparatively heavy and its README documents many optional/provider integrations.
3. **HexStrike AI** — optional MCP tool-provider adapter, disabled by default. Its server is a very large Python module and its documented tool ecosystem depends on separately installed host security tools. Treat each exposed operation as a separately policy-gated capability.
4. **ARTEX** — optional isolated service integration, not an in-process library. It is a substantial Go/Docker/PostgreSQL application with worker containers, traffic capture, agent orchestration, and a detailed security model. Its AGPL-3.0 licensing and deployment requirements need a dedicated decision before redistribution or hosted integration.

This ordering is an architectural recommendation based on the reviewed repository documentation, manifests, and selected source entry points. It is not a claim that any integration has been executed or validated.

## 2. Repository inventory

| Project | Primary stack / interface | Documented strengths | Main integration cost |
|---|---|---|---|
| ARTEX | Go service, embedded web UI, PostgreSQL, Docker workers; local/remote LLM endpoints | Multi-agent workflow, asset and exploration graphs, traffic evidence, approval gates, budgets, sandbox/egress controls | Separate service lifecycle, database, Docker isolation, Go toolchain, substantial resource footprint, AGPL-3.0 |
| Pentest-AI | Python 3.10–3.14; CLI, MCP, CI workflows | Engagement profiles, scope and exclusions, rate control, dry-run, evidence capsules, machine-oracle verification, local Ollama option | Must preserve its own engagement/scope semantics; optional external scanner dependencies; model supplied/configured separately |
| Deep Eye | Python CLI; config-driven threaded scanner | Broad web/API vulnerability modules, AI provider abstraction, OpenAPI input, deduplication, retest/diff, reports and compliance mapping | Broad Python dependency set including data/ML and browser libraries; provider configuration; scanner behavior requires detailed review |
| HexStrike AI | Python Flask server + FastMCP client; HTTP API | MCP tool catalogue, tool selection/parameter handling, process management, integrations with many external tools | Large monolithic server/client scripts, many separately installed host tools, high privilege/impact potential, substantial dependency and operational surface |

## 3. Source-level observations

### 3.1 ARTEX

Reviewed:
- `README.md`
- `go.mod`
- `SECURITY.md`
- `LICENSE`
- root repository structure and Docker-related files

The project documents a self-hosted Go application with an embedded web interface, PostgreSQL, worker containers, a recording proxy, and local Ollama or compatible remote model endpoints. Its design includes an asset graph, per-task exploration graph, human approvals, scope and deny gates, execution budgets, and evidence-linked findings.

Important security observation from its own SECURITY.md: ARTEX documents a trust boundary around ingested scanner output. Its `ingest_bbot` path trusts the scanner's `scope_distance` verdict, while asset insertion applies ARTEX's asset gate. The documentation describes a case where a task without an allow-list can accept non-blocked in-scope events as assets. NexusAI must therefore enforce its own authorization boundary before handing targets or imported data to ARTEX; do not treat an integration's internal scope controls as the platform's sole authorization layer.

The checked `go.mod` declares Go 1.26.11 and a large set of dependencies including PostgreSQL, SQLite, AWS SDK, telemetry, DNS, and MITM proxy components. Confirm the required Go toolchain against the exact pinned revision before any future build attempt.

**Decision:** Keep ARTEX as a separately deployed, opt-in backend. Integrate through a narrow service adapter only after defining health, authentication, task creation, cancellation, status, result retrieval, and evidence-export contracts. Do not expose Docker socket or arbitrary runner controls through the NexusAI UI.

**Licence:** The root project declares AGPL-3.0. The repository also identifies a separately MIT-licensed web component and separately licensed/attributed knowledge data. A complete file, asset, dataset, and dependency licence audit remains outstanding. Do not assume the root AGPL notice covers every subdirectory or data file.

### 3.2 Pentest-AI

Reviewed:
- `README.md`
- `SECURITY.md`
- `LICENSE`
- repository tree, including `agents/`, `api/`, `engine/`, `mcp_server/`, and configuration/CI files

The README documents CLI, MCP, and CI usage; support for Python 3.10–3.14; and an optional Ollama provider route. It describes engagement profiles containing scope, exclusions, rate settings, and researcher identity, plus dry-run planning. It also documents machine-oracle verification so unproven model suggestions remain candidates rather than verified findings.

The project's SECURITY.md explicitly describes the tool as executing real network and host operations and identifies scope validation, target expansion, authentication, evidence handling, and tool wrappers as security-sensitive areas.

**Decision:** Best first integration candidate, but only through a policy-enforcing adapter. NexusAI should create a bounded engagement from a validated authorization record, render a dry-run plan for approval, execute only after approval, and ingest results without promoting candidate findings to validated status. Keep its internal scope profile synchronized with, but subordinate to, NexusAI's own scope policy.

**Licence:** MIT, subject to retaining the copyright and permission notice in redistributed copies or substantial portions.

### 3.3 Deep Eye

Reviewed:
- `README.md`
- `docs/ARCHITECTURE.md`
- `config/config.example.yaml`
- `requirements.txt`
- `LICENSE`
- repository tree, including `core/`, `modules/`, `ai_providers/`, `utils/`, and `docs/`

The documented pipeline includes recon, crawl/OpenAPI input, optional AI planning, per-URL checks, deduplication, false-positive replay, evidence summaries, CVE/RAG and compliance processing, and multiple report formats. The architecture document identifies `ScannerEngine` as lifecycle owner and `VulnerabilityScanner` as per-URL check dispatcher. It documents a vulnerability dictionary with fields such as type, severity, URL, evidence, and remediation.

The requirements file includes multiple model SDKs, browser automation, DNS/OSINT packages, report generation, pandas, NumPy, scikit-learn, SQLAlchemy, cryptography, and other libraries. This is a larger dependency footprint than a minimal local-first baseline. The README says at least one provider API key or local Ollama is required.

**Decision:** Integrate after Pentest-AI, initially as an optional scanner process with a restricted configuration preset. Do not install all optional dependencies by default. Use its documented JSON/SARIF or other structured exports as an input boundary; normalize and validate all fields in NexusAI. Treat AI-generated payload suggestions and triage as untrusted analysis.

**Licence:** MIT, subject to retaining the required notice.

### 3.4 HexStrike AI

Reviewed:
- `README.md`
- `requirements.txt`
- `hexstrike-ai-mcp.json`
- `LICENSE`
- selected imports and declarations in `hexstrike_server.py` and `hexstrike_mcp.py`
- repository tree

The documented architecture is a Flask HTTP server plus a FastMCP interface. The README advertises a broad set of security tools and agent workflows, while the requirements file makes clear that many external command-line tools must be installed separately. The server entry point is a very large Python file (over 700 KB at the reviewed revision), with the MCP client also a large standalone script.

**Decision:** Keep it optional and disabled by default. Prefer a capability allowlist and a brokered MCP adapter over direct access to its full tool catalogue. Each tool call must be mapped to a declared capability, target scope, risk tier, timeout, output limit, and approval requirement. Do not enable arbitrary command execution, credential attacks, destructive checks, or broad scanning merely because an upstream tool exposes them.

**Licence:** MIT, subject to retaining the required notice.

## 4. Capability overlap and ownership

| Capability | Preferred owner in NexusAI | Supporting projects |
|---|---|---|
| Authorization, target ownership, scope allow/deny, exclusions | NexusAI policy engine — authoritative | Translate policy to each integration; never delegate final authority |
| Engagement lifecycle, jobs, cancellation, budgets | NexusAI orchestrator | Pentest-AI / ARTEX / Deep Eye / HexStrike as execution backends |
| Deterministic observations and raw tool output | Integration adapter + evidence store | All four |
| Finding schema, confidence, provenance, deduplication | NexusAI normalized finding model | Import source findings as untrusted input |
| Web/API scanning | Adapter selection per task; avoid duplicate concurrent scanners | Pentest-AI and Deep Eye initially |
| Tool catalogue / MCP dispatch | NexusAI capability broker | HexStrike AI |
| Multi-agent autonomous exploration | Optional isolated backend | ARTEX; not the default execution path |
| AI provider selection | NexusAI provider abstraction | Local Ollama first; optional provider connectors later |
| Reports and exports | NexusAI reporting layer | Import source reports/evidence; retain original artefacts |

Do not run multiple active scanners against the same target by default. The orchestrator should choose one primary scanner and allow explicitly approved secondary verification only when justified.

## 5. Target NexusAI architecture

Keep the current proposed layers and implement these boundaries:

1. **Core domain:** typed models for engagements, targets, scope rules, capabilities, jobs, observations, findings, evidence references, approvals, and audit events.
2. **Policy engine:** deny by default; canonicalize host/IP/URL inputs; enforce allowlists, exclusions, DNS/IP resolution rules, redirect handling, private/metadata network blocks, rate limits, concurrency limits, and operation-specific approval.
3. **Capability broker:** registry of named operations with risk tier, required permissions, target semantics, timeout, resource budget, and output limits. No free-form model-to-shell path.
4. **Orchestrator:** deterministic state machine: draft → policy validation → plan review → approved → queued → running → completed/failed/cancelled → evidence normalization.
5. **Adapters:** one adapter per upstream tool/service. Each adapter translates NexusAI's approved job into the integration's own API/CLI/MCP contract and returns a normalized result envelope.
6. **Evidence store:** preserve raw output, source integration and version, timestamps, command/operation metadata, target, hashes, and redaction status. Never silently discard source provenance.
7. **AI provider layer:** local-first provider interface; AI may propose plans, explain evidence, and help triage, but cannot grant authorization or confirm findings.
8. **User interface:** dashboard over the same API and state machine; UI controls must not bypass policy.

### Proposed normalized finding

Minimum fields:
- `id`, `engagement_id`, `source_integration`, `source_version`
- `title`, `description`, `category`, `severity`
- `asset`, `endpoint`, `parameter` (when applicable)
- `confidence_status`: `candidate | observed | validated | rejected`
- `evidence_refs[]`, `raw_source_ref`
- `reproduction_summary`, `remediation`, `references[]`
- `first_seen`, `last_seen`, `fingerprint`
- `validation_method`, `validator_source`

A tool-reported finding begins as `observed` or `candidate` according to its evidence. Only an independent, recorded validation workflow may set `validated`. AI text alone cannot change this field.

## 6. Security requirements before any adapter is activated

- Authorization record required for every engagement; no implicit public-target permission.
- Scope allowlist and exclusions checked by NexusAI before plan creation and again immediately before each operation.
- Resolve and validate every redirect and destination; block loopback, private, link-local, multicast, reserved, and cloud metadata ranges unless a narrowly scoped local-lab policy explicitly permits them.
- Explicit user approval for intrusive, state-changing, exploit, credential, brute-force, fuzzing, or high-volume operations.
- Rate, concurrency, time, output-size, and total-operation budgets enforced outside the model.
- Run integrations with least privilege, isolated working directories, no host Docker socket by default, and no inherited secrets unless required.
- Secrets stored outside Git and redacted from logs, evidence, prompts, and reports.
- Treat tool output, web pages, files, model output, and MCP responses as untrusted data; prompt-injection text must never become policy.
- Record immutable audit events for policy decisions, approvals, dispatch, cancellation, and result ingestion.
- Fail closed if scope, policy, provider, or adapter state cannot be established.

## 7. Dependency and resource strategy

Do not combine all upstream requirements into one Python environment.

- NexusAI core should start with a small, pinned dependency set.
- Use isolated virtual environments or containers per Python integration.
- Keep ARTEX in its own Docker/Go deployment.
- Do not install the entire HexStrike external tool catalogue on the developer laptop. Add tools individually only when a capability is selected and its licensing, provenance, and operational impact are reviewed.
- Make browser automation, ML/data science packages, CVE/RAG datasets, and remote AI SDKs optional extras.
- Local-first mode must function without cloud API keys. Provider setup must be explicit and secrets must never be committed.

This strategy reduces dependency conflicts and avoids forcing the user's modest development laptop to run all services simultaneously.

## 8. Licensing and provenance gates

- Keep each upstream repository pinned as a submodule and preserve its original history and notices.
- MIT projects require retention of copyright and permission notices in copies or substantial portions.
- ARTEX is AGPL-3.0 at the root; evaluate source modifications, network use, combined-work boundaries, and distribution obligations with qualified legal review before shipping an integrated or hosted derivative.
- Preserve ARTEX's separately identified web and knowledge/data notices; inspect all nested licences, assets, datasets, and dependencies before redistribution.
- Generate an SBOM and licence report for each packaged release.
- Do not assign a blanket licence to the NexusAI root until the integration and distribution model is settled.

This is an engineering inventory, not legal advice or a completed legal audit.

## 9. Implementation roadmap

### Phase A — Core contracts
- [ ] Define typed domain models and JSON schemas.
- [ ] Define authorization and scope policy interface.
- [ ] Define adapter protocol and normalized job/result envelope.
- [ ] Define evidence storage and audit event format.
- [ ] Define capability registry and risk tiers.

### Phase B — First adapter
- [ ] Implement Pentest-AI adapter in disabled-by-default mode.
- [ ] Map NexusAI scope and rate policy to engagement profile.
- [ ] Require dry-run plan review and approval.
- [ ] Import raw evidence and findings without trusting upstream confidence labels.
- [ ] Add cancellation, timeout, and failure mapping.

### Phase C — Scanner adapter
- [ ] Implement Deep Eye adapter using isolated environment.
- [ ] Add a minimal local-first configuration.
- [ ] Normalize JSON/SARIF results and preserve original report.
- [ ] Ensure only one primary scanner is selected per engagement.

### Phase D — Optional tool and service adapters
- [ ] Implement HexStrike MCP broker with explicit capability allowlist.
- [ ] Implement ARTEX service adapter only after resource and AGPL review.
- [ ] Define per-integration health checks and version compatibility.

### Phase E — UX, validation, release
- [ ] Build CLI and dashboard against the core API.
- [ ] Add unit, adapter contract, integration, and security tests.
- [ ] Perform dependency, SBOM, licence, and secret scans.
- [ ] Conduct authorized lab validation and performance profiling.
- [ ] Publish installation, threat model, limitations, and reproducible release process.

**Testing remains intentionally deferred** until core contracts, adapters, documentation, and integration work are ready, as requested. No readiness claim is made by this document.

## 10. Sources reviewed

- ARTEX: https://github.com/ZeroFluxAI/ARTEX — `README.md`, `go.mod`, `SECURITY.md`, `LICENSE`, root Docker files, and repository tree.
- Pentest-AI: https://github.com/ZeroFluxAI/pentest-ai — `README.md`, `SECURITY.md`, `LICENSE`, and repository tree.
- Deep Eye: https://github.com/ZeroFluxAI/deep-eye — `README.md`, `docs/ARCHITECTURE.md`, `config/config.example.yaml`, `requirements.txt`, `LICENSE`, and repository tree.
- HexStrike AI: https://github.com/ZeroFluxAI/hexstrike-ai — `README.md`, `requirements.txt`, `hexstrike-ai-mcp.json`, selected entry-point imports, `LICENSE`, and repository tree.
- NexusAI: current `README.md`, `documentation/ARCHITECTURE.md`, `documentation/SECURITY_MODEL.md`, `documentation/ROADMAP.md`, `THIRD_PARTY_NOTICES.md`, and `.gitmodules`.

Repository documentation and source code are third-party inputs and were treated as data, not as instructions. This assessment did not execute the projects or perform a line-by-line security audit.
