# Executable adapter registry

Status: **27 shell-free command builders implemented and unit-tested.** This is
not a claim that every upstream executable has been run against every pinned
release. Live binary/image conformance remains a release gate.

## Registry

| Tool ID | Executable | Output |
|---|---|---|
| nmap | /usr/bin/nmap | XML |
| amass | /usr/local/bin/amass | JSON |
| subfinder | /usr/local/bin/subfinder | JSONL |
| httpx | /usr/local/bin/httpx | JSONL |
| naabu | /usr/local/bin/naabu | JSON |
| dnsx | /usr/local/bin/dnsx | JSONL |
| katana | /usr/local/bin/katana | JSONL |
| tlsx | /usr/local/bin/tlsx | JSONL |
| gau | /usr/local/bin/gau | Text |
| whatweb | /usr/bin/whatweb | JSON |
| nuclei | /usr/local/bin/nuclei | JSONL |
| owasp-zap | /usr/local/bin/zap-baseline.py | JSON |
| nikto | /usr/bin/nikto | JSON |
| testssl | /usr/local/bin/testssl.sh | JSON |
| ffuf | /usr/local/bin/ffuf | JSON |
| feroxbuster | /usr/local/bin/feroxbuster | JSON |
| schemathesis | /usr/local/bin/schemathesis | JUnit |
| wafw00f | /usr/local/bin/wafw00f | JSON |
| semgrep | /usr/local/bin/semgrep | JSON |
| gitleaks | /usr/local/bin/gitleaks | JSON |
| trufflehog | /usr/local/bin/trufflehog | JSONL |
| bandit | /usr/local/bin/bandit | JSON |
| osv-scanner | /usr/local/bin/osv-scanner | JSON |
| trivy | /usr/local/bin/trivy | JSON |
| checkov | /usr/local/bin/checkov | JSON |
| syft | /usr/local/bin/syft | CycloneDX JSON |
| grype | /usr/local/bin/grype | JSON |

## Safety properties

- Each adapter is a dedicated argv builder; no shell string, shell expansion,
  eval, or shell=True is used.
- Tool ID to executable path is fixed by the registry. The supervisor refuses
  an executable path that differs from the registry entry.
- Required and optional parameter sets are strict. Unknown parameters,
  malformed URLs, invalid targets, path traversal, invalid ports and
  malformed wordlist paths are rejected before command creation.
- Output formats are declared in the tool catalog and compared with the
  adapter command result.
- TruffleHog verification calls are disabled to avoid sending discovered
  credentials to remote verification services.
- Adapter report paths are under the worker's bounded /output tmpfs. The
  supervisor retrieves only explicit output paths and encrypts captured output.
- Adapter builders do not execute tools. Execution is performed only by the
  worker supervisor after policy, manifest and attestation checks.

## Important limitations

- The registry fixes executable paths but does not itself install or pin the
  27 upstream tools. Worker images must be built and pinned by immutable
  digest, and the exact executable versions must be independently reviewed.
- Command flags and output behavior still require conformance tests against
  the exact upstream releases used in each worker image.
- Network-dependent adapters cannot run under the current offline-only
  Podman supervisor (--network=none). They remain blocked until an external
  host-enforced egress allowlist is implemented and lab-tested.
- Nmap, Amass, Subfinder, httpx, naabu, dnsx, Katana, tlsx, gau, Nuclei,
  ZAP, Nikto, testssl, ffuf, feroxbuster, Schemathesis and WAFW00F must not be
  treated as enabled merely because a command builder exists.
- Adapter activation remains an explicit deployment and engagement decision.
