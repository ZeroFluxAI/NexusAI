"""Loopback-only dashboard and authenticated offline report-import API."""
from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from nexusai.adapters.catalog import list_tools
from nexusai.adapters.normalizers import (
    normalize_gitleaks_json, normalize_httpx_jsonl, normalize_nuclei_jsonl,
    normalize_sarif, normalize_trivy_json,
)
from nexusai.adapters.normalizers_extended import (
    normalize_bandit_json, normalize_checkov_json, normalize_grype_json,
    normalize_nmap_xml, normalize_osv_json, normalize_trufflehog_jsonl,
)
from nexusai.adapters.normalizers_additional import (
    normalize_generic_json, normalize_generic_jsonl, normalize_generic_xml,
    normalize_projectdiscovery_jsonl, normalize_sbom_json, normalize_text_lines,
)
from nexusai.reporting import render_json_report

MAX_REQUEST_BYTES = 10 * 1024 * 1024


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key.")
        result[key] = value
    return result


def _reject_json_constant(_value):
    raise ValueError("Non-standard JSON constants are not accepted.")
PARSERS = {
    "nuclei-jsonl": normalize_nuclei_jsonl,
    "httpx-jsonl": normalize_httpx_jsonl,
    "gitleaks-json": normalize_gitleaks_json,
    "trivy-json": normalize_trivy_json,
    "bandit-json": normalize_bandit_json,
    "osv-json": normalize_osv_json,
    "checkov-json": normalize_checkov_json,
    "grype-json": normalize_grype_json,
    "trufflehog-jsonl": normalize_trufflehog_jsonl,
    "nmap-xml": normalize_nmap_xml,
    "generic-json": normalize_generic_json,
    "generic-jsonl": normalize_generic_jsonl,
    "projectdiscovery-jsonl": normalize_projectdiscovery_jsonl,
    "text-lines": normalize_text_lines,
    "sbom-json": normalize_sbom_json,
    "generic-xml": normalize_generic_xml,
}


def import_report(tool_id: str, output_format: str, content: str) -> str:
    """Parse existing output only; never launches a third-party scanner."""
    if output_format not in PARSERS and output_format != "sarif":
        raise ValueError("Unsupported report format.")
    if output_format == "sarif":
        observations = normalize_sarif(content, tool_id=tool_id)
    elif output_format in {"generic-json", "generic-jsonl", "text-lines", "sbom-json", "generic-xml"}:
        observations = PARSERS[output_format](tool_id, content)
    elif output_format == "projectdiscovery-jsonl":
        observations = normalize_projectdiscovery_jsonl(tool_id, content)
    else:
        expected = {
            "nuclei-jsonl": "nuclei", "httpx-jsonl": "httpx",
            "gitleaks-json": "gitleaks", "trivy-json": "trivy",
            "bandit-json": "bandit", "osv-json": "osv-scanner",
            "checkov-json": "checkov", "grype-json": "grype",
            "trufflehog-jsonl": "trufflehog", "nmap-xml": "nmap",
        }.get(output_format)
        if expected is not None and tool_id != expected:
            raise ValueError(f"{output_format} requires tool_id {expected}.")
        observations = PARSERS[output_format](content)
    return render_json_report(observations)


_DASHBOARD_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NexusAI Local Dashboard</title>
<style>
:root{color-scheme:dark;font:15px system-ui,sans-serif;background:#0b1220;color:#e5eef7}
body{margin:0;padding:2rem}main{max-width:960px;margin:auto}h1{color:#57e6c1}
section{background:#152235;border:1px solid #29405b;border-radius:12px;padding:1.2rem;margin:1rem 0}
label{display:block;margin:.7rem 0 .25rem}input,select,textarea,button{font:inherit;padding:.65rem;border-radius:7px;border:1px solid #49617b;background:#0e1929;color:inherit;width:100%;box-sizing:border-box}
textarea{min-height:8rem}button{background:#087f72;border:0;font-weight:650;cursor:pointer;margin-top:1rem}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#07101c;padding:1rem;border-radius:8px;max-height:32rem;overflow:auto}
small{color:#a9bbce}.grid{display:grid;grid-template-columns:1fr 1fr;gap:1rem}@media(max-width:650px){.grid{grid-template-columns:1fr}}
</style></head><body><main>
<h1>NexusAI</h1><p>Local dashboard · tool catalogue and offline report import</p>
<section><h2>Tool catalogue</h2><button id="load">Load catalogue</button><pre id="catalog">Select Load catalogue to inspect metadata-only entries.</pre></section>
<section><h2>Import an existing report</h2><small>This page does not execute scanners. Imported observations remain unvalidated.</small>
<div class="grid"><div><label for="tool">Tool ID</label><input id="tool" value="nuclei"></div>
<div><label for="format">Output format</label><select id="format">
<option>nuclei-jsonl</option><option>httpx-jsonl</option><option>sarif</option><option>gitleaks-json</option>
<option>trivy-json</option><option>bandit-json</option><option>osv-json</option><option>checkov-json</option>
<option>grype-json</option><option>trufflehog-jsonl</option><option>nmap-xml</option><option>generic-json</option>
<option>generic-jsonl</option><option>projectdiscovery-jsonl</option><option>text-lines</option><option>sbom-json</option><option>generic-xml</option>
</select></div></div>
<label for="token">Local API token</label><input id="token" type="password" autocomplete="off">
<label for="file">Report file</label><input id="file" type="file">
<button id="import">Import report</button><pre id="result">No report imported.</pre></section>
</main><script>
const $=id=>document.getElementById(id);
$("load").onclick=async()=>{const r=await fetch("/api/tools");$("catalog").textContent=JSON.stringify(await r.json(),null,2)};
$("import").onclick=async()=>{const f=$("file").files[0];if(!f){$("result").textContent="Choose a report file.";return}
if(f.size>10485760){$("result").textContent="File exceeds the 10 MiB limit.";return}
const content=await f.text();const r=await fetch("/api/import",{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+$("token").value},body:JSON.stringify({tool_id:$("tool").value,format:$("format").value,content})});
const data=await r.json();$("result").textContent=JSON.stringify(data,null,2)};
</script></body></html>"""


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Loopback dashboard server with bounded request concurrency and reads."""

    daemon_threads = True
    request_queue_size = 16
    max_concurrent_requests = 16

    def __init__(self, server_address, RequestHandlerClass):
        self._request_slots = threading.BoundedSemaphore(self.max_concurrent_requests)
        super().__init__(server_address, RequestHandlerClass)

    def get_request(self):
        request, client_address = super().get_request()
        request.settimeout(10.0)
        return request, client_address

    def process_request(self, request, client_address):
        if not self._request_slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\n"
                    b"Content-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()


def _handler(token: str | None):
    class Handler(BaseHTTPRequestHandler):
        server_version = "NexusAI/0.1"
        sys_version = ""

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, value: Any) -> None:
            self._send(status, json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def do_GET(self) -> None:
            if self.path == "/":
                self._send(200, _DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
            elif self.path == "/api/tools":
                self._json(200, [{
                    "tool_id": item.tool_id, "name": item.name,
                    "category": item.category, "repository": item.repository,
                    "status": item.status, "risk_level": item.risk_level.value,
                    "execution_mode": item.execution_mode,
                } for item in list_tools()])
            elif self.path == "/api/health":
                self._json(200, {"status": "ok", "execution_enabled": False})
            else:
                self._json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/api/import":
                self._json(404, {"error": "not_found"})
                return
            if not token:
                self._json(503, {"error": "NEXUSAI_API_TOKEN is not configured"})
                return
            authorization_headers = self.headers.get_all("Authorization", [])
            if len(authorization_headers) != 1:
                self._json(401, {"error": "exactly_one_authorization_header_required"})
                return
            supplied = authorization_headers[0]
            expected = "Bearer " + token
            if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
                self._json(401, {"error": "unauthorized"})
                return
            if self.headers.get_all("Transfer-Encoding", []):
                self._json(400, {"error": "transfer_encoding_not_supported"})
                return
            content_lengths = self.headers.get_all("Content-Length", [])
            if len(content_lengths) != 1:
                self._json(400, {"error": "exactly_one_content_length_required"})
                return
            content_types = self.headers.get_all("Content-Type", [])
            if len(content_types) != 1:
                self._json(400, {"error": "exactly_one_content_type_required"})
                return
            content_type = content_types[0]
            if content_type.split(";", 1)[0].strip().lower() != "application/json":
                self._json(415, {"error": "application_json_required"})
                return
            raw_length = content_lengths[0]
            if not raw_length or not raw_length.isascii() or not raw_length.isdecimal():
                self._json(411, {"error": "content_length_must_be_decimal"})
                return
            try:
                length = int(raw_length, 10)
            except (TypeError, ValueError):
                self._json(411, {"error": "content_length_required"})
                return
            if length <= 0:
                self._json(400, {"error": "empty_request_body"})
                return
            if length > MAX_REQUEST_BYTES:
                self._json(413, {"error": "request_too_large"})
                return
            try:
                raw_body = self.rfile.read(length)
                if len(raw_body) != length:
                    self._json(400, {"error": "incomplete_request_body"})
                    return
                payload = json.loads(raw_body.decode("utf-8"), object_pairs_hook=_strict_object, parse_constant=_reject_json_constant)
                if not isinstance(payload, dict):
                    raise ValueError("request body must be an object")
                tool_id, output_format, content = payload.get("tool_id"), payload.get("format"), payload.get("content")
                if not all(isinstance(x, str) for x in (tool_id, output_format, content)):
                    raise ValueError("tool_id, format and content must be strings")
                report = import_report(tool_id, output_format, content)
                self._send(200, report.encode("utf-8"), "application/json; charset=utf-8")
            except (UnicodeError, json.JSONDecodeError, ValueError, KeyError):
                # Parser exceptions may contain attacker-controlled report
                # fragments. Return a stable code instead of reflecting input.
                self._json(400, {"error": "invalid_report_request"})

        def log_message(self, format: str, *args: object) -> None:
            # Do not log request headers or report content.
            return

    return Handler


def serve(host: str = "127.0.0.1", port: int = 8766) -> None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("Dashboard host must be a loopback IP address.") from exc
    if not address.is_loopback:
        raise ValueError("Dashboard refuses non-loopback binding.")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535.")
    token = os.environ.get("NEXUSAI_API_TOKEN")
    server = BoundedThreadingHTTPServer((str(address), port), _handler(token))
    server.daemon_threads = True
    print(f"NexusAI local dashboard: http://{address}:{port}")
    print("Scanner execution is not provided by this dashboard.")
    server.serve_forever()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the loopback-only NexusAI dashboard.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args(argv)
    serve(args.host, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
