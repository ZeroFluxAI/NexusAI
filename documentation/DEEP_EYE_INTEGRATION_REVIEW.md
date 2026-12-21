# Deep Eye Integration Review

Status: Preliminary source-level review of the exact pinned submodule revision. No Deep Eye code was executed.

## Reviewed source revision

- Repository: `ZeroFluxAI/deep-eye`
- Pinned submodule commit: `e4397d17fcd6820489f36e0ed52f120d8a6b0c3d`
- Reviewed paths: `deep_eye.py`, `core/scanner_engine.py`, `core/vulnerability_scanner.py`, `core/injection_surfaces.py`, `core/subdomain_scanner.py`, `core/ai_payload_generator.py`, `core/plugin_manager.py`, `ai_providers/provider_manager.py`, `ai_providers/ollama_provider.py`, `utils/scope_manager.py`, `utils/http_client.py`, configuration, and scan-flow documentation.

This is not a complete review of all vulnerability modules, browser automation, templates, optional integrations, dependencies, or exploit payload behavior.

## Integration-relevant findings

### 1. Scope is opt-in and host-pattern based

The example configuration sets `scope.enabled: false`. In that state, `ScopeManager.is_in_scope` returns true for every URL. When enabled, it checks host patterns using `fnmatch`, ports, excluded paths, and optional path allow patterns. It does not resolve hostnames or check destination IP ranges.

NexusAI must not rely on this as its authorization boundary. The target and every discovered/requested URL must be checked by NexusAI, with network egress controls preventing access to private, loopback, link-local, reserved, and cloud metadata destinations.

### 2. Redirects can bypass the URL filter

`HTTPClient.get` defaults to `allow_redirects=True`. It follows redirects through a normal `requests.Session`; the reviewed implementation does not re-run `ScopeManager.is_in_scope` for every redirect destination or pin the DNS result used during authorization.

The scanner's URL filter is applied to queued URLs and at the beginning of `scan_url`, but that does not constrain the destination of a redirect performed inside the HTTP client. This creates an SSRF/scope-expansion risk if the scanner is pointed at an allowed host that redirects elsewhere.

### 3. Form injection can send requests to an off-host action

`core.injection_surfaces.inject` derives a form action with `urljoin(url, form["action"])` and sends it through the HTTP client. The helper does not itself enforce that the resolved action remains within the original host/scope. Its query, form, JSON, cookie, header, and path injection paths issue active requests.

This is not suitable for an adapter until request-level target enforcement is added or an external egress sandbox makes off-scope destinations unreachable.

### 4. The default configuration enables a broad active test set

The example configuration lists many active checks, including SQL injection, XSS, command injection, SSRF, XXE, file upload, race conditions, HTTP smuggling, Log4Shell, directory brute force, port scanning, SAML, and other modules. `passive_mode` is shown as false. The reviewed scanner dispatches checks based on `vulnerability_scanner.enabled_checks`; it is not a narrow single-capability execution model.

A NexusAI adapter must never inherit the example configuration. A future constrained configuration would need an explicit per-capability allowlist, with separate risk classifications and approvals. Severity labels do not establish whether a probe is safe.

### 5. Crawling and parallel execution increase the scope surface

`ScannerEngine` crawls URLs with a `ThreadPoolExecutor`, and later scans URL sets with parallel workers. The crawler sends the initial request before applying the link filter to discovered URLs. Subdomain discovery is optional, but when enabled it expands the target set and can scan discovered subdomains.

The current interface does not provide the job-level cancellation, per-request authorization callback, and exact target pinning required by NexusAI's adapter contract.

### 6. Plugin loading is executable code

The plugin manager dynamically imports Python plugins from a configurable directory. The example config disables it by default, which is appropriate. NexusAI must keep plugins disabled and must not load user-provided or repository-supplied plugin code in the main process.

### 7. AI provider defaults do not match NexusAI's local-first policy

The example configuration enables several external providers and stores API-key fields in the YAML configuration. The SECURITY.md explicitly warns that keys are stored in plaintext and require restricted file permissions. Ollama support exists, but is disabled in the example configuration.

Any later adapter must disable every external provider by default, avoid writing provider keys into shared config, and treat AI-generated payloads/triage as untrusted suggestions. A no-provider or Ollama-only mode requires separate validation before use.

### 8. Dependency and resource footprint is substantial

The requirements include multiple commercial AI SDKs, browser automation, Selenium/Playwright, scientific Python packages, DNS/OSINT clients, database packages, and security libraries. The scanner also initializes many feature modules. This is materially heavier than a small optional adapter and needs an isolated environment and resource budget.

### 9. Reports and secret scanning require data handling controls

The example enables secret scanning of response bodies, headers, JavaScript, and exposed Git content. This may collect sensitive material from the target. Reports and evidence therefore require access control, redaction, retention limits, and audited export. Notifications are disabled by default and should remain disabled until their data handling is reviewed.

## Decision

Deep Eye is not suitable as the first active NexusAI integration in its current pinned state. Its monolithic scan lifecycle, opt-out scope enforcement, redirect behavior, off-host form-action handling, broad active-check defaults, and resource footprint prevent safe direct dispatch.

Do not expose `deep_eye.py` as a general command capability. Do not enable subdomain scanning, plugins, OAST, browser automation, external AI providers, proxy rotation, or broad active checks by default.

A future integration would require:
1. A dedicated OS/container sandbox with restrictive network egress.
2. Redirect-by-redirect scope enforcement and DNS/IP pinning or equivalent network enforcement.
3. Per-request scope checks for every injection surface, including form actions.
4. A minimal allowlist of individually reviewed modules and explicit risk/approval mapping.
5. External-provider disablement and a validated no-provider/Ollama-only mode.
6. Bounded concurrency, total requests, response sizes, runtime, and cancellation.
7. Evidence redaction, secure storage, and audited reporting.
8. Full module-by-module and dependency/licence review before activation.

No upstream source, fork, or submodule was modified during this review.
