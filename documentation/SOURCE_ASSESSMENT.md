# NexusAI Source Assessment

**Status:** Preliminary documentation and manifest review  
**Review date:** 2026-12-20  
**Branch:** `assessment/source-review`  
**Execution status:** No source project was installed, launched, modified, or tested for this assessment.

## Executive summary

The four repositories are complementary projects, not four interchangeable libraries. NexusAI should not merge their codebases or start all four services together. The safer design is a thin, policy-enforcing NexusAI control plane with independently managed adapters. Each adapter should be optional, disabled by default, resource-bounded, and required to emit a normalized result plus provenance.

The source review below is based on the public repository README files, visible root manifests, licence files, and the existing NexusAI architecture/security documents. It is not yet a line-by-line security audit or a verification of advertised features. The local `audit/source-assessment.txt` generated on the user's Windows machine is not available through GitHub because it was untracked and had not been pushed; this report therefore does not claim to reproduce that local file.

## Repository assessment

### 1. ARTEX

- **Repository:** https://github.com/ZeroFluxAI/ARTEX
- **Upstream:** https://github.com/BaaRai/ARTEX
- **Observed licence:** AGPL-3.0 at repository root. The README separately identifies the `web/` component as MIT; the `knowledge/` data has separate terms in `knowledge/NOTICE`.
- **Observed stack:** Go backend, embedded Next.js UI, PostgreSQL, Docker Compose, worker/egress-proxy containers, recording proxy, and optional local Ollama or remote model endpoints.
- **Documented strengths:** multi-agent task planning, asset and exploration graphs, evidence-linked findings, traffic capture, scope/deny rules, approval gates, execution budgets, and worker isolation.
- **Integration assessment:** treat ARTEX as an optional standalone execution backend behind an adapter. Do not copy its backend into the NexusAI core. Its Docker-based service topology and worker isolation make it a heavier profile, not a sensible always-on default for the current 16 GB laptop.
- **Important constraints:** its AGPL-3.0 obligations require a deliberate distribution and network-use licensing review before modifying, combining, or offering a derivative service. Preserve all notices. Review the separate web and knowledge/data terms independently.
- **Not established:** current resource consumption, isolation effectiveness, vulnerability status, compatibility with the current host, and actual behaviour of its documented controls.

### 2. Pentest-AI

- **Repository:** https://github.com/ZeroFluxAI/pentest-ai
- **Upstream:** https://github.com/0xSteph/pentest-ai
- **Observed licence:** MIT.
- **Documented interface:** CLI, MCP, and CI/CD workflows; Python 3.10–3.14; model supplied by the AI client for its MCP workflow; documented optional Ollama mode.
- **Documented strengths:** web investigation workflows, program scope profiles, dry-run planning, rate controls, exclusions, machine-oracle verification, evidence-bearing findings, and report drafts limited to oracle-verified results.
- **Integration assessment:** strongest early candidate for a controlled CLI/MCP adapter, especially its separation of candidate findings from oracle-verified findings. NexusAI must still enforce its own authorization and scope policy before invoking it; a tool's internal safeguards are defence-in-depth, not the platform's authority source.
- **Resource profile:** likely lighter to integrate than ARTEX's full service topology, but actual dependency footprint and runtime costs have not been measured.
- **Not established:** exact dependency closure, Windows/Kali compatibility in this workspace, or correctness of every documented safeguard.

### 3. Deep Eye

- **Repository:** https://github.com/ZeroFluxAI/deep-eye
- **Upstream:** https://github.com/zakirkun/deep-eye
- **Observed licence:** MIT.
- **Documented stack:** Python CLI, scanner/core modules, provider adapters, modules, templates, plugins, configuration, SQLite-backed data, and reporting.
- **Documented strengths:** broad web vulnerability checks, OpenAPI ingestion, configurable AI providers including Ollama, evidence summaries, false-positive replay, finding deduplication, scan diff/retest, compliance mapping, and multiple report formats.
- **Integration assessment:** consider it a scanner adapter or a source of discrete scanner modules after a deeper code review. Do not let its configuration or provider selection override NexusAI's central policy. Its wide provider/dependency surface should be trimmed to the minimum optional feature set rather than installed wholesale.
- **Resource profile:** README lists scientific/data dependencies such as scikit-learn, NumPy, and pandas, alongside optional browser/proxy capabilities. The actual minimum dependency set and memory footprint remain unmeasured.
- **Not established:** the README's advertised check count, coverage, false-positive performance, or compatibility with other scanners.

### 4. HexStrike AI

- **Repository:** https://github.com/ZeroFluxAI/hexstrike-ai
- **Upstream:** https://github.com/0x4m4/hexstrike-ai
- **Observed licence:** MIT.
- **Documented stack:** Python server, Flask API, FastMCP, requests, psutil, aiohttp, BeautifulSoup, Selenium, mitmproxy, and optional binary-analysis packages. Its README describes a separate MCP client script and many external security tools that must be installed independently.
- **Documented strengths:** broad tool orchestration, MCP exposure, tool-selection logic, browser automation, and integrations with external security utilities.
- **Integration assessment:** keep it as an optional Kali-side tool gateway. It should not be a privileged or unrestricted execution service. Expose only explicitly approved tools through a narrow adapter, with fixed argument schemas, target validation, timeouts, output limits, and audit records.
- **Resource profile:** the external-tool ecosystem and browser/proxy dependencies make it unsuitable as a default always-running component on the current laptop.
- **Not established:** the actual availability or safe defaults of every advertised tool, the advertised tool count, or the safety of every execution path.

## Capability overlap and recommended ownership

| Capability | Preferred owner in NexusAI | Supporting source |
|---|---|---|
| User interface, project lifecycle, settings | NexusAI | New implementation |
| Authorization, scope, exclusions, approvals, budgets | NexusAI policy layer | Never delegated to an AI model |
| Common job/task lifecycle | NexusAI orchestrator | New implementation |
| Normalized findings and evidence model | NexusAI core | New implementation |
| Evidence-backed web pentest workflow | Pentest-AI adapter | Pentest-AI |
| Advanced autonomous multi-agent engagements | Optional ARTEX adapter | ARTEX |
| Modular web scanning and report formats | Optional Deep Eye adapter | Deep Eye |
| Kali tool/MCP gateway | Optional HexStrike adapter | HexStrike AI |
| Local model connectivity | NexusAI provider interface | Ollama-compatible endpoint |
| Final severity/confidence decisions | NexusAI validation pipeline | Tool evidence plus independent validation |

Avoid implementing four separate dashboards, four independent user/target databases, or four competing policy systems. NexusAI should own the user-facing workflow and shared records.

## Required normalized contracts

Every adapter should implement a versioned contract with these conceptual operations:

1. `capabilities()`: return supported operations, required dependencies, supported platforms, and declared resource class.
2. `preflight(job, policy)`: validate configuration, target scope, required binaries/services, and execution limits without contacting the target.
3. `plan(job, policy)`: return a proposed action plan; this is not permission to execute.
4. `execute(approved_plan, approval_token)`: run only the exact approved plan, with bounded time, concurrency, output, and network scope.
5. `collect(job_id)`: return raw output references and structured observations.
6. `normalize(observations)`: map source-specific results into NexusAI's finding/evidence schema.
7. `cancel(job_id)` and `health()`: provide lifecycle and health operations.

The approval token must be issued by NexusAI after policy evaluation. It should be short-lived, job-bound, target-bound, operation-bound, and non-reusable. Adapter output must never be able to mint or widen authorization.

### Minimum normalized finding fields

- Stable finding ID and deduplication fingerprint
- Title, description, affected asset, endpoint, and component
- Source adapter and source-native finding identifier
- Severity plus severity rationale
- Confidence/verification state: `observed`, `candidate`, `validated`, or `unverified`
- Evidence references, timestamps, and cryptographic hashes where appropriate
- Reproduction steps only when supported by captured evidence
- Remediation guidance clearly separated from observed facts
- Scanner/model/version metadata and limitations

Raw evidence should be stored separately from summaries. Treat all tool output, webpages, files, and model responses as untrusted data to prevent prompt injection from becoming tool instructions.

## Security gates before any adapter is activated

- Deny by default when authorization or scope cannot be established.
- Resolve hostnames and validate resolved addresses against scope; defend against redirects, DNS rebinding, and out-of-scope secondary requests.
- Apply policy to every outbound request and every child process, not only the initial target URL.
- No unrestricted shell command strings. Use fixed executable paths and argument arrays.
- Run untrusted tools with least privilege, isolated working directories, restricted filesystem access, and restricted network egress.
- Require explicit human approval for intrusive, destructive, credential-changing, persistence, or exploitation actions.
- Apply per-job time, concurrency, request-rate, output-size, and disk quotas.
- Redact credentials, cookies, tokens, and sensitive response bodies from logs and reports.
- Preserve immutable job events and evidence provenance.
- Treat scanner/model output as candidate data; independent evidence determines verification state.
- Provide a global stop/cancel mechanism and fail closed if policy enforcement is unavailable.

## Recommended integration sequence

### Stage A — NexusAI core first

Implement the shared data model, configuration, audit events, authorization policy, job lifecycle, adapter interface, and local provider abstraction. Keep all integrations disabled until their adapter contract and security boundary exist.

### Stage B — First adapter: Pentest-AI

Start with a dry-run/preflight-only adapter design, then a constrained CLI/MCP adapter. Preserve its candidate-versus-verified distinction. Do not automatically execute a real target scan during development.

### Stage C — Deep Eye

Add selected capabilities through a narrow adapter after dependency and code-path review. Prefer one scan/report path at a time; avoid duplicate scanning of the same endpoint by multiple engines.

### Stage D — HexStrike

Treat as an optional remote/local Kali gateway. Restrict tool exposure to an allowlisted catalogue and use typed parameters. Do not install the full external tool arsenal by default.

### Stage E — ARTEX

Integrate last as an optional standalone advanced backend. Complete the AGPL-3.0, web-component, knowledge-data, and dependency licence review before modifying or redistributing it. Keep its service and worker isolation model separate.

### Stage F — End-of-project verification

Only after implementation and integration are complete, perform unit, contract, integration, security-boundary, resource, and authorized lab-target tests. This assessment did not run any tests, as requested.

## Decisions and open questions

1. Do not declare a root-level NexusAI licence until the intended relationship with AGPL-3.0 ARTEX is resolved.
2. Do not vendor source code into NexusAI core; use submodules and adapter boundaries while preserving upstream notices.
3. Keep local inference optional for deterministic scanning and default to no cloud provider or API key.
4. Do not install all dependencies or external security tools together.
5. Do not claim the platform is production-ready, secure, or industry-recognized until independent review and evidence from the final verification stage support those claims.
6. Complete a full source-level review of entry points, subprocess calls, network clients, authentication, data storage, and policy enforcement before enabling each adapter.

## Review limitations

This is a preliminary source-selection and architecture assessment, not a comprehensive source-code audit. It is based on repository documentation, root licence files, and a limited set of visible manifests/entry points. Dependency lockfiles, transitive licences, all source modules, bundled assets, data provenance, runtime behaviour, and security controls still require deeper review. Repository documentation may be incomplete or inaccurate; all advertised capabilities remain unverified until tested.
