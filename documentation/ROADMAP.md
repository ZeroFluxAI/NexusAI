# NexusAI Roadmap

This roadmap distinguishes catalogue/report-import functionality from
operational integrations. A checked item means code or documentation exists;
it does not mean an external scanner, production supervisor, or deployment
control has been installed or verified.

## Phase 1 — Core security-tool ecosystem

### Delivered foundation
- [x] Curate a 27-tool catalogue across network discovery, attack surface,
      DNS, HTTP, crawling, TLS, web DAST, API testing, SAST, secrets,
      dependencies, SBOM, and IaC.
- [x] Add immutable metadata-only tool definitions and deterministic
      lookup/filtering; catalogue entries cannot self-enable.
- [x] Define adapter lifecycle protocol and trusted-manifest/worker boundary.
- [x] Add bounded parsers for selected native formats including Nuclei,
      ProjectDiscovery httpx, SARIF 2.1.0, Gitleaks, Trivy, Bandit,
      OSV-Scanner, Checkov, Grype, TruffleHog, and Nmap XML.
- [x] Add conservative best-effort JSON, JSONL, text-line, SBOM JSON, and
      hardened XML import paths for additional catalogue tools.
- [x] Preserve all imported observations as tool_reported and unvalidated.
- [x] Add parser, redaction, bounds, report-escaping, and dashboard tests.
- [x] Add read-only CLI catalogue inspection and offline JSON/HTML reporting.
- [x] Add a loopback-only catalogue/report-import dashboard with a
      token-gated report-import API.
- [x] Record preliminary root license-file observations and immutable blob
      hashes for all 27 catalogue entries.
- [x] Document explicit Phase 1 completion and release gates.

### Remaining mandatory work
- [x] Implement 27 dedicated shell-free executable command builders with strict input contracts; exact upstream binary/version conformance remains open.
- [ ] Complete line-level source, configuration, transitive dependency,
      bundled asset, plugin, template, dataset, and supply-chain audits.
- [ ] Resolve licensing questions and complete compliance review before
      redistributing or bundling upstream software or content.
- [ ] Pin reviewed tool versions and immutable artifact/image digests.
- [x] Implement a concrete rootless Podman supervisor for offline-only workers; deployment-host verification remains open.
- [x] Enforce filesystem, privilege, CPU, memory, process, file-size, time, output and per-supervisor concurrency limits in the rootless Podman backend.\n- [ ] Implement host-enforced IP/port egress allowlisting; the current supervisor intentionally denies all network access.
- [x] Implement signed worker attestation, cancellation, orphan cleanup and conservative restart-recovery contracts with mocked supervisor tests.\n- [ ] Complete live Podman crash/restart and host-level isolation tests.
- [x] Implement persistent engagement membership/RBAC, scope rules, independent approvals, request binding, OIDC ID-token verification and durable job orchestration services.\n- [x] Implement authenticated OIDC authorization-code/session middleware, engagement membership/scope/status APIs, policy-bound job submission/read/cancel, approvals, and bounded audit-event views.
- [x] Implement the authenticated engagement console for sign-in, membership/role administration, scope/status management, approval inbox, job progress refresh, and bounded job event inspection.
- [x] Integrate an optional role-gated, redacted, size-bounded worker-output API and dashboard viewer; production encrypted-store/redactor wiring remains deployment-specific.
- [ ] Complete scan orchestration UI, evidence/finding/history views, and production output-store/redactor configuration.
- [ ] Complete adapter contract, integration, security, migration, and
      end-to-end tests.
- [ ] Complete explicitly authorized lab validation and performance profiling.
- [ ] Complete installation/operations documentation and release-readiness
      review.

### Catalogue coverage (not installed or executed)
- [x] Network discovery: Nmap, Naabu.
- [x] Attack-surface discovery: Amass, Subfinder.
- [x] HTTP/DNS/TLS discovery: httpx, dnsx, tlsx.
- [x] Web crawling and URL discovery: Katana, gau.
- [x] Web fingerprinting: WhatWeb, WAFW00F.
- [x] Vulnerability detection: Nuclei.
- [x] Web DAST: OWASP ZAP, Nikto.
- [x] TLS testing: testssl.sh.
- [x] Web content discovery: ffuf, feroxbuster.
- [x] API testing: Schemathesis.
- [x] SAST: Semgrep, Bandit.
- [x] Secret detection: Gitleaks, TruffleHog.
- [x] Dependency / supply-chain security: OSV-Scanner, Trivy, Grype.
- [x] SBOM: Syft.
- [x] Infrastructure-as-code security: Checkov.

## Phase 2 — Advanced security domains and intelligence

### Delivered foundation on `feature/phase2-security-intelligence`
- [x] Exact-key cross-domain observation correlation with source/domain/evidence provenance.
- [x] Independent-source indicator requiring more than one distinct source.
- [x] Deterministic, explainable 0-100 triage heuristic with explicit confidence reduction and versioned factors.
- [x] Bounded graph traversal over explicitly supplied evidence-backed asset relationships; paths retain edge provenance.
- [x] Typed network/cloud/Kubernetes/identity domain signal contracts with bounded attributes and evidence provenance.
- [x] Explicit identity/network edge signal conversion into graph edges without inferred relationships.
- [x] Offline Zeek conn.log and Suricata EVE flow/alert telemetry importers.
- [x] Offline Prowler OCSF and ScoutSuite cloud posture report importers.
- [x] Offline kube-bench CIS Kubernetes benchmark report importer.
- [x] Explicit signal-to-weakness mapping bridge into cross-domain correlation.
- [x] Conservative asset identity resolution with collision/confidence handling.
- [x] Append-only finding lifecycle transition validation and replay.
- [x] Unit tests for parsers, correlation, identity, lifecycle, duplicate rejection, scoring, and input bounds.

### Remaining Phase 2 work
- [x] Offline network telemetry report ingestion: Zeek conn.log and Suricata EVE flow/alert.
- [x] Cloud posture report ingestion: Prowler OCSF and ScoutSuite exported reports.
- [ ] Live cloud posture collection, additional provider/version compatibility fixtures, and richer normalized resource details.
- [x] Offline Kubernetes posture report ingestion: kube-bench JSON exports.
- [x] Offline Falco JSON alert ingestion (bounded JSONL import; no live collection).
- [x] Offline Tetragon process-event JSONL ingestion (bounded import; no live collection).
- [x] Offline Kubescape posture JSON report importer (failed controls only).
- [ ] Additional Kubescape versions/formats and live Kubernetes/runtime collection.
- [x] Offline BloodHound OpenGraph identity-node and explicit relationship importer.
- [x] Offline SharpHound v3-v6 JSON/ZIP identity, group/primary-group membership, containment, sessions, local groups, domain trusts, and ACE relationships (bounded subset).
- [ ] Remaining native BloodHound/SharpHound relationship types and live API integration.
- [x] Evidence-backed attack-path candidates from explicit relationships with per-edge source/evidence provenance.
- [x] Offline OWASP Threat Dragon v1/v2 threat-model JSON importer.
- [x] Offline DefectDojo API v2 findings-export importer.
- [x] Offline Faraday Server API v3 vulnerability-export importer.
- [x] Bounded read-only DefectDojo API v2 and Faraday API v3 clients (caller-supplied credentials; no write-back).
- [ ] Optional write-back/workflow integration.
- [x] Conservative explicit-claim asset identity resolution with conflict and confidence handling.
- [ ] Live domain-specific adapters and relationship extraction with uncertainty; explicit-edge attack-path candidates are implemented offline.
- [x] Deterministic evidence-quality scoring with explicit provenance factors and independent-source safeguards.
- [x] Ordinal risk benchmark evaluator, bounded JSON dataset importer, and reviewed-data threshold proposal utility (accuracy, band error, bias, confusion matrix).
- [x] Separate evidence-quality-aware triage routing.
- [ ] Evaluate and approve proposed thresholds using a representative, independently reviewed labeled dataset before production adoption.
- [x] Append-only finding lifecycle transition validation and event replay.
- [x] Transactional local SQLite finding persistence, append-only evidence accumulation, and lifecycle event workflows.
- [x] POSIX owner-only SQLite file permissions, symlink/race-resistant path opening, atomic integrity-checked online backups, and rollback-safe schema-v1 event migration (SQLite and its backups remain plaintext).
- [x] Optional AES-256-GCM encrypted local evidence blob backend with caller-managed keys, authenticated reads, atomic writes, and POSIX owner-only file modes.
- [x] Optional SQLCipher encryption for finding, evidence, job, engagement and worker-inventory metadata; encrypted backup/restore, plaintext migration and key rotation.
- [ ] Wire deployment-owned key vaults, test recovery/rotation drills, enforce production environment settings, and independently verify OS ACLs.
- [x] Auditable four-eyes approval requests, decisions, cancellations, and schema-v1-to-v2 migration.
- [x] Persistent engagement RBAC, scope updates, two-person approvals, verifier-issued principal proof and service-layer request binding.
- [x] Authenticated HTTP/OIDC APIs and dashboard integration for engagement, approval, membership, scope, job, and audit-event workflows.
- [ ] SAML support if required, remediation preview workflow integration, and deployment-grade operations.
- [x] Offline Wireshark/TShark packet field-export ingestion (bounded TSV, IPv4/IPv6, explicit packet edges).
- [x] Native Okta System Log JSONL, Microsoft Entra sign-in CSV and directory-audit JSON, Windows Security-Auditing XML and AWS CloudTrail IAM/STS JSON importers with PII minimization.
- [ ] Add further provider formats, broader upstream compatibility fixtures, and authorized lab validation.

See [Phase 2 Security Intelligence](PHASE2_SECURITY_INTELLIGENCE.md).



## Latest Phase 1/2 code-side implementation
- [x] 27 dedicated shell-free executable command builders with strict input and output-format validation; upstream binary-version conformance is still open.
- [x] Concrete rootless Podman supervisor for network-disabled jobs, with read-only mounts/root, namespace and privilege restrictions, resource ceilings, signed attestations, recovery inventory, bounded output capture and cleanup confirmation.
- [ ] Live Podman host verification and host-enforced IP/port egress allowlisting. Network scanners remain blocked by the supervisor's deny-all network policy.
- [x] Persistent engagement membership, roles, scope, independent approvals and audited job-service boundary.
- [x] Strict OIDC ID-token verification module with pinned issuer, audience, nonce, signature, time and authentication-context checks.
- [ ] Live OIDC authorization-code/session middleware, JWKS rotation tests, SAML if required, and authenticated HTTP API/dashboard integration.
- [x] SQLCipher support for persistent metadata stores, encrypted backup/restore, plaintext migration and key rotation; deployment vault and recovery drills remain open.
- [x] Okta, Microsoft Entra, Windows Security-Auditing and AWS CloudTrail native export importers; no live tenant/domain/cloud connection or directory collection has been performed.
## Phase 3 — AI-assisted security operations
- [ ] Local Ollama and optional compatible remote providers.
- [ ] Model capability detection, routing, and safe fallback.
- [ ] Evidence-grounded plans, explanations, triage assistance, and reports.
- [ ] Human/independent validation gates for false-positive triage.
- [ ] Workflow graph, scheduling, resumable jobs, authenticated worker recovery.
- [ ] SIEM, threat-intelligence, incident, and case-management integrations.
- [ ] AI application and model security assessment.
- [ ] Full dashboard, roles, notifications, API, and reporting.
- [ ] Reproducible builds, SBOM, signed artifacts, and release review.

## Existing source repositories
ARTEX, Pentest-AI, Deep Eye, and HexStrike AI remain pinned references under
integrations/. They are not activated by this catalogue. Each requires its
documented source/security/licence gates. Pentest-AI's AUP has not been accepted.

## Validation status
See [Phase 2 implementation notes](PHASE2_SECURITY_INTELLIGENCE.md) and the [authorized lab validation plan](PHASE2_LAB_VALIDATION.md).
- Phase 1 PR #7 CI was previously verified passing on Python 3.11, 3.12, and
  3.13.
- Latest Phase 2 code head `80b4f6de074d60f08f6397b045f5083f7874fc1c` passed all seven CI jobs: Python 3.11, 3.12, and 3.13; Ruff; whole-application Bandit high-severity checks; pip-audit dependency checks; and Gitleaks over all reachable Git history. The test suite reported 268 passed on each Python version, pip-audit reported no known vulnerabilities in the installed environment (including cryptography 50.0.2), and Gitleaks reported no leaks:
  https://github.com/ZeroFluxAI/NexusAI/actions/runs/50807462753.
- CI uses current Node 24-compatible GitHub Actions releases and includes
  whole-application high-severity static analysis, installed-dependency
  vulnerability audit, and full-reachable-history secret scanning. Live authorized lab
  validation and representative independently reviewed labeled risk-benchmark
  evaluation remain external gates and are not claimed complete.
- Offline integration tests use synthetic fixtures and mocked HTTP. No live
  DefectDojo/Faraday credentials were supplied, no external scanner has been
  launched, and no authorized lab validation or end-to-end live scan is claimed.


### Monitoring and remediation implementation status
- [x] Deterministic repository snapshot comparison for added, removed, and changed observations.
- [x] Durable, integrity-checked SQLite snapshot persistence and comparison against the latest stored revision.
- [x] Before/after remediation retest assessment that does not treat absence as proof of a fix; caller-supplied verifier/evidence labels remain untrusted claims pending authorized review.
- [ ] Continuous collection scheduler, GitHub webhook/polling integration, durable alert delivery, and deployment SQLCipher/key-vault wiring.
- [ ] Authenticated reviewer workflow that validates per-finding evidence linkage before a human-approved resolution can be recorded.
