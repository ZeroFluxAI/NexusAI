# Phase 1 completion gates

Status: **OPEN — Phase 1 is not complete.** This document is the release gate,
not a claim that the gates have passed.

## Scope

Phase 1 includes the 27-tool catalog, selected report normalizers, executable
adapters, policy-bound engagement workflow, a concrete isolated worker
supervisor, engagement API, dashboard, reporting, security and dependency
reviews, and authorized lab validation.

## Gate checklist

### 1. Tool ecosystem and source review
- [x] Curated 27-tool inventory.
- [x] Metadata-only catalog; catalog entries cannot self-enable.
- [x] Selected bounded report normalizers and offline import/export.
- [x] Root license file located and its stated license family recorded for all
      27 catalog entries in `audit/phase1-upstream-license-inventory.csv`.
- [ ] Complete source-level execution-path and configuration review for all
      27 tools.
- [ ] Review all transitive dependencies, bundled assets, templates, plugins,
      datasets, update mechanisms, and supply-chain provenance.
- [ ] Resolve special licensing questions: Nmap Public Source License 0.95,
      Nikto database distribution terms and LibWhisker, Semgrep monorepo
      component licensing, TruffleHog AGPL-3.0, and exact WAFW00F SPDX terms.
- [ ] Pin and verify reviewed upstream versions and immutable artifact digests.

The CSV records root license observations only. It is not legal advice or a
complete software bill of materials or license-compliance conclusion.

### 2. Executable adapters
- [x] Define the adapter protocol and trusted manifest/worker boundary.
- [ ] Implement a dedicated adapter and versioned input/output contract for
      each enabled tool.
- [ ] Add command-argument construction tests and fixtures for each supported
      upstream version.
- [ ] Ensure argument vectors are used without shell interpretation.
- [ ] Verify cancellation, timeout, partial-result, output-limit, and error
      semantics for every adapter.
- [ ] Keep each adapter disabled until its manifest and isolation conformance
      checks pass.

### 3. Authorization and orchestration
- [x] Core policy, durable job, approval, audit, evidence and observation
      contracts exist on the dependent PR chain.
- [ ] Deliver a usable engagement create/read/update/close API with
      authenticated principals, role checks, scope-rule persistence, and
      audit coverage.
- [ ] Deliver end-to-end scan orchestration that binds every task to an
      engagement, exact request digest, approved capability, and budget.
- [ ] Prove cancellation, lease expiry, restart recovery, and idempotency
      against the integrated runtime.

### 4. Isolation and evidence
- [x] Define fail-closed worker launch, dispatch and recovery contracts.
- [ ] Ship a concrete rootless container or microVM supervisor.
- [ ] Enforce filesystem, privilege, process, CPU, memory, file-size, time,
      output and aggregate concurrency limits at the operating-system layer.
- [ ] Enforce exact egress IP/port policy outside the worker, including
      redirect revalidation and DNS-rebinding protections.
- [ ] Verify signed worker attestations and completion records against a
      deployment trust store.
- [x] Provide an AES-256-GCM encrypted local evidence blob backend with caller-managed key material and authenticated reads.
- [ ] Validate deployment key storage/rotation, encrypted backup handling, OS ACLs, retention, and recovery; SQLite finding/evidence metadata remains unencrypted.
- [ ] Verify process-tree cleanup and restart recovery with fault-injection
      tests.

Python protocols and booleans do not prove host isolation or network controls.
No production supervisor is currently shipped.

### 5. Interface and reporting
- [x] Offline JSON and standalone HTML report export.
- [x] Loopback-only catalogue and offline report-import dashboard with token-gated import API.
- [ ] Authenticated engagement API and full engagement dashboard with roles, scope rules, approvals and job controls.
- [ ] Live job state, progress, bounded logs, cancellation, and failure display.
- [ ] Asset, finding, evidence, and scan-history views.
- [ ] Report export validation and access-control tests.

### 6. Validation and release
- [x] Baseline unit tests and Python 3.11/3.12/3.13 CI passed for the earlier
      catalog, normalizers, CLI and reporting code.
- [ ] Run the complete updated suite, including new import/dashboard tests, on
      the current Phase 1 branch.
- [ ] Run the complete test suite across supported Python versions after each
      adapter/runtime change.
- [ ] Adapter contract and integration tests against pinned disposable tools.
- [ ] Security tests for scope bypass, redirects, DNS rebinding, metadata
      access, shell/argument injection, secret leakage, path/mount escape,
      output overflow, orphan processes and audit failure.
- [ ] Dependency vulnerability, SBOM, secret and license compliance reports.
- [ ] Authorized lab end-to-end validation and performance profiling.
- [ ] Installation, operations, backup, recovery and troubleshooting guides.
- [ ] Reproducible release build and release-readiness review.

## Release rule

Phase 1 may be marked complete only when every mandatory gate above is either
implemented and verified or explicitly removed from Phase 1 scope by a
documented, approved scope change. A catalog entry, parser, contract, or
passing unit test is not evidence that an external scanner or production
execution boundary works.

No third-party scanner may be activated by this checklist. Explicit engagement
authorization, deployment configuration, upstream terms review, and trusted
supervisor verification remain mandatory.
