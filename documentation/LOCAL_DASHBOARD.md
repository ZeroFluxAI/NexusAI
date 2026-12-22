# Local Dashboard

The Phase 1 dashboard is a loopback-only catalogue and offline report-import
interface. It does not create engagements, authorize targets, schedule jobs,
or execute security tools.

## Run

From the repository root, with the package installed in the active Python
environment:

PowerShell:

```powershell
$env:NEXUSAI_API_TOKEN = (python -c "import secrets; print(secrets.token_hex(32))")
python -m nexusai.web.dashboard --host 127.0.0.1 --port 8766
```

Linux/macOS:

```sh
export NEXUSAI_API_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m nexusai.web.dashboard --host 127.0.0.1 --port 8766
```

Open http://127.0.0.1:8766. Keep the token in the local session; do not put it
in a URL, source file, screenshot, issue, or report.

## API

- `GET /api/health`: basic service status.
- `GET /api/tools`: metadata-only tool catalogue.
- `POST /api/import`: authenticated offline report import. Supply
  `Authorization: Bearer <token>` and a JSON object containing `tool_id`,
  `format`, and `content`.

The server refuses non-loopback bind addresses. Import requests are limited to
10 MiB, active request concurrency is capped at 16, and socket reads have a
10-second timeout. Excess concurrent requests receive HTTP 503. Unsupported or
malformed inputs return a bounded error response.
Imported observations remain `tool_reported`; they are not validated findings.

## Security and scope limitations

- This dashboard is a local development interface, not a production web
  application or multi-user engagement API.
- It has no user/role management, engagement CRUD, scope-rule management,
  approval workflow, persistent job controls, or live scan progress.
- It does not run external tools, access target networks, or enable catalog
  entries.
- Do not expose the service through a reverse proxy or bind it to a public
  interface. A production deployment requires a reviewed authentication
  system, TLS, CSRF protections where applicable, rate limiting, durable
  authorization, and the trusted isolated worker supervisor.
