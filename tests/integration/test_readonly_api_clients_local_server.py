import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from nexusai.intelligence.api_clients import (
    DefectDojoReadOnlyClient, FaradayReadOnlyClient,
)


class Handler(BaseHTTPRequestHandler):
    requests_seen = []

    def do_GET(self):
        type(self).requests_seen.append({
            "path": self.path,
            "authorization": self.headers.get("Authorization"),
            "cookie": self.headers.get("Cookie"),
            "method": self.command,
        })
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "https://example.invalid/redirected")
            self.end_headers()
            return
        if self.path.startswith("/api/v2/findings/"):
            payload = {"results": [{
                "id": 1, "title": "Local API test", "severity": "High", "product": 2,
            }], "next": None}
        elif self.path.startswith("/_api/v3/ws/"):
            payload = {"vulnerabilities": [{
                "id": 2, "name": "Local Faraday test", "severity": "medium",
                "ws": "local", "parent": 3, "parent_type": "Host",
            }]}
        else:
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


def run_server():
    Handler.requests_seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def test_real_loopback_http_defectdojo_and_faraday_get_requests():
    server, thread = run_server()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        dojo = DefectDojoReadOnlyClient(base, "local-token").fetch_findings()
        faraday_cookie = FaradayReadOnlyClient(
            base, "local", "sessionid=local-session"
        ).fetch_vulnerabilities()
        faraday_token = FaradayReadOnlyClient(
            base, "local", api_token="faraday-api-token"
        ).fetch_vulnerabilities()
        assert len(dojo) == 1 and dojo[0].source == "DefectDojo"
        assert len(faraday_cookie) == len(faraday_token) == 1
        assert [item["method"] for item in Handler.requests_seen] == ["GET", "GET", "GET"]
        assert Handler.requests_seen[0]["authorization"] == "Token local-token"
        assert Handler.requests_seen[1]["cookie"] == "sessionid=local-session"
        assert Handler.requests_seen[2]["authorization"] == "Token faraday-api-token"
    finally:
        stop_server(server, thread)


def test_api_client_does_not_follow_redirects_from_local_service():
    server, thread = run_server()
    try:
        base = f"http://127.0.0.1:{server.server_port}/redirect"
        client = DefectDojoReadOnlyClient(base, "local-token")
        with pytest.raises(RuntimeError, match="HTTP 302"):
            client.fetch_findings()
        assert len(Handler.requests_seen) == 1
    finally:
        stop_server(server, thread)
