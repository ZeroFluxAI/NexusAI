# NexusAI Roadmap

This roadmap distinguishes implemented contracts and metadata from operational
integrations. A checked item means code or documentation exists; it does not
mean a production supervisor, external binary, or deployment control exists.

## Phase 1 — Core security-tool ecosystem

### Foundation and adapter framework
- [x] Curate a 27-tool inventory across network discovery, attack surface, DNS,
      HTTP, crawling, TLS, web DAST, API testing, SAST, secrets, dependencies,
      SBOM, and IaC.
- [x] Add immutable metadata-only tool definitions and deterministic lookup/filtering.
- [x] Preserve catalog_only state; unknown tools are not dynamically loaded.
- [x] Define adapter lifecycle protocol and trusted-manifest execution boundary.
- [x] Add strict bounded JSONL parsing.
- [x] Normalize Nuclei JSONL and ProjectDiscovery httpx JSONL.
- [x] Normalize SARIF 2.1.0, Gitleaks/Trivy/Bandit/OSV-Scanner/Checkov/Grype JSON, TruffleHog JSONL, and Nmap XML.
- [x] Keep imported observations tool_reported and unvalidated.
- [x] Add catalog and parser unit tests.
- [x] Document tool coverage, integration status, and enablement gates.\n- [x] Add read-only CLI catalog inspection and offline report import/export (JSON and HTML).
- [ ] Implement dedicated adapters for every catalog tool.
- [ ] Complete source, licence, dependency, and configuration audits.
- [ ] Deploy and validate a trusted isolated worker supervisor and egress enforcement.
- [ ] Complete end-to-end scans in an explicitly authorized lab.
- [x] Implement metadata CLI and offline JSON/HTML report import/export.\n- [ ] Implement engagement API, live dashboard, and scan orchestration UX.

### Tool coverage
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
- [ ] Network telemetry and detection (Zeek, Suricata, Wireshark).
- [ ] Cloud posture (Prowler, ScoutSuite).
- [ ] Kubernetes and runtime security (Kubescape, kube-bench, Falco, Tetragon).
- [ ] Identity relationship and attack-path analysis (BloodHound).
- [ ] Threat modeling (OWASP Threat Dragon).
- [ ] Vulnerability management and case integrations (DefectDojo, Faraday).
- [ ] Cross-domain asset, dependency, cloud, identity, and vulnerability correlation.
- [ ] Risk scoring based on exposure, asset criticality, confidence, and evidence quality.
- [ ] Remediation previews and vulnerability lifecycle tracking.

## Phase 3 — AI-assisted security operations
- [ ] Local Ollama and optional compatible remote providers.
- [ ] Model capability detection, routing, and safe fallback.
- [ ] Evidence-grounded plans, explanations, triage assistance, and reports.
- [ ] Human/independent validation gates for false-positive triage.
- [ ] Workflow graph, scheduling, resumable jobs, authenticated worker recovery.
- [ ] SIEM, threat-intelligence, incident, and case-management integrations.
- [ ] AI application and model security assessment.
- [ ] Dashboard, roles, notifications, API, and reporting.
- [ ] Reproducible builds, SBOM, signed artifacts, and release review.

## Existing source repositories
ARTEX, Pentest-AI, Deep Eye, and HexStrike AI remain pinned references under
integrations/. They are not activated by this catalog. Each requires its
documented source/security/licence gates. Pentest-AI's AUP has not been accepted.

## Validation status
Tests are committed but have not been executed in this remote-only workflow.
No operational tool integration or end-to-end scan is claimed complete.
