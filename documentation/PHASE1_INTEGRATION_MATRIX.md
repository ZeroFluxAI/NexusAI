# Phase 1 Integration Matrix

Status: curated scope. Catalog entries are metadata only, not executable integrations.

| Area | Tool | Canonical repository | Planned output |
|---|---|---|---|
| Network discovery | Nmap | https://github.com/nmap/nmap | XML, text |
| Attack surface | OWASP Amass | https://github.com/owasp-amass/amass | JSON, text |
| Attack surface | Subfinder | https://github.com/projectdiscovery/subfinder | JSONL |
| HTTP probing | httpx | https://github.com/projectdiscovery/httpx | JSONL |
| Network discovery | Naabu | https://github.com/projectdiscovery/naabu | JSON, text |
| DNS | dnsx | https://github.com/projectdiscovery/dnsx | JSONL |
| Web crawling | Katana | https://github.com/projectdiscovery/katana | JSONL |
| TLS | tlsx | https://github.com/projectdiscovery/tlsx | JSONL |
| URL discovery | gau | https://github.com/lc/gau | text |
| Web fingerprinting | WhatWeb | https://github.com/urbanadventurer/WhatWeb | JSON |
| Vulnerability detection | Nuclei | https://github.com/projectdiscovery/nuclei | JSONL |
| Web DAST | OWASP ZAP | https://github.com/zaproxy/zaproxy | JSON, XML |
| Web DAST | Nikto | https://github.com/sullo/nikto | JSON, text |
| TLS | testssl.sh | https://github.com/testssl/testssl.sh | JSON |
| Web content discovery | ffuf | https://github.com/ffuf/ffuf | JSON |
| Web content discovery | feroxbuster | https://github.com/epi052/feroxbuster | JSON |
| API testing | Schemathesis | https://github.com/schemathesis/schemathesis | JSON, JUnit |
| Web fingerprinting | WAFW00F | https://github.com/EnableSecurity/wafw00f | JSON |
| SAST | Semgrep | https://github.com/semgrep/semgrep | SARIF, JSON |
| Secret detection | Gitleaks | https://github.com/gitleaks/gitleaks | JSON, SARIF |
| Secret detection | TruffleHog | https://github.com/trufflesecurity/trufflehog | JSON |
| SAST | Bandit | https://github.com/PyCQA/bandit | JSON |
| Dependency security | OSV-Scanner | https://github.com/google/osv-scanner | JSON |
| Supply chain / IaC | Trivy | https://github.com/aquasecurity/trivy | JSON, SARIF |
| IaC security | Checkov | https://github.com/bridgecrewio/checkov | JSON, SARIF |
| SBOM | Syft | https://github.com/anchore/syft | CycloneDX, SPDX |
| Dependency security | Grype | https://github.com/anchore/grype | JSON, SARIF |

## Delivered in this change
- Immutable metadata catalog for 27 tools with unique IDs and deterministic lookup/filtering.
- Catalog entries are fixed to catalog_only; they cannot enable themselves.
- Strict bounded JSONL parser.
- Normalizers for Nuclei/httpx JSONL, SARIF 2.1.0, Gitleaks/Trivy/Bandit/OSV-Scanner/Checkov/Grype JSON, TruffleHog JSONL, bounded Nmap XML, and additional conservative JSON/JSONL/text/SBOM/XML import paths.
- Imported observations remain tool_reported and unvalidated.
- Gitleaks secret match values are excluded from displayed title and description.
- Unit tests added for catalog, parser bounds, format parsing, severity mapping, secret redaction, and HTML escaping.\n- Read-only CLI supports catalog listing/details and offline scanner-output import to JSON or standalone HTML.

## Still outstanding
- Dedicated executable adapters for all 27 tools, plus output fixtures for each supported tool version. Generic report importers are not executable adapters and do not prove compatibility with every upstream release.
- Complete source, licence, bundled asset, configuration, and transitive dependency audits.
- Concrete isolated supervisor, immutable worker images, resource enforcement, and network egress enforcement.
- Authenticated engagement API, full engagement dashboard, end-to-end tests, and authorized lab validation. A loopback-only catalogue/report-import dashboard and offline JSON/HTML reporting are implemented.
- No upstream binaries, repositories, templates, or containers are installed or executed by this metadata catalog.

## Safety
Local scanners should receive read-only source mounts by default. Network scanners
require engagement scope, exact target and operation authorization, resolved
address pinning, port allowlists, bounded resources, and human approval where
policy requires it. Imported scanner output is evidence input, not a validated
finding.


## Root license inventory

A root-license-file observation for each catalog entry is recorded in
`audit/phase1-upstream-license-inventory.csv`. These are preliminary root
license observations only, not full source, dependency, bundled-asset, template,
plugin, or legal-compliance audits. See
[Phase 1 Completion Gates](PHASE1_COMPLETION_GATES.md) for outstanding review
and release requirements.
