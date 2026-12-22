import pytest

from nexusai.web.dashboard import import_report, serve


def test_dashboard_import_report_uses_existing_bounded_parser():
    report = import_report(
        "subfinder", "projectdiscovery-jsonl",
        '{"host":"example.test"}',
    )
    assert '"tool_id": "subfinder"' in report
    assert '"trust": "tool_reported"' in report


def test_dashboard_import_report_rejects_tool_format_mismatch():
    with pytest.raises(ValueError):
        import_report("nmap", "nuclei-jsonl", '{"host":"example.test"}')


def test_dashboard_refuses_non_loopback_binding():
    with pytest.raises(ValueError):
        serve("0.0.0.0", 8766)
    with pytest.raises(ValueError):
        serve("192.0.2.1", 8766)


def test_dashboard_rejects_invalid_port():
    with pytest.raises(ValueError):
        serve("127.0.0.1", 0)


def test_dashboard_import_endpoint_requires_bearer_token():
    import http.client
    import json
    import threading
    from nexusai.web.dashboard import BoundedThreadingHTTPServer, _handler

    server = BoundedThreadingHTTPServer(("127.0.0.1", 0), _handler("test-token"))
    assert server.max_concurrent_requests == 16
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        body = json.dumps({
            "tool_id": "subfinder",
            "format": "projectdiscovery-jsonl",
            "content": '{"host":"example.test"}',
        })
        connection.request("POST", "/api/import", body=body, headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        assert response.status == 401
        response.read()

        connection.request("POST", "/api/import", body=body, headers={
            "Content-Type": "application/json", "Authorization": "Bearer test-token"
        })
        response = connection.getresponse()
        assert response.status == 200
        payload = json.loads(response.read())
        assert payload["observations"][0]["tool_id"] == "subfinder"
        connection.close()

    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)



def test_dashboard_rejects_requests_when_concurrency_limit_is_reached():
    import http.client
    import threading

    from nexusai.web.dashboard import BoundedThreadingHTTPServer, _handler

    server = BoundedThreadingHTTPServer(("127.0.0.1", 0), _handler(None))
    acquired = 0
    thread = None
    try:
        for _ in range(server.max_concurrent_requests):
            assert server._request_slots.acquire(blocking=False)
            acquired += 1
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        connection = http.client.HTTPConnection(
            "127.0.0.1", server.server_port, timeout=3
        )
        connection.request("GET", "/api/health")
        response = connection.getresponse()
        assert response.status == 503
        response.read()
        connection.close()
    finally:
        for _ in range(acquired):
            server._request_slots.release()
        server.shutdown()
        server.server_close()
        if thread is not None:
            thread.join(timeout=3)


def test_dashboard_rejects_ambiguous_framing_and_non_json_content_type():
    import http.client
    import json
    import threading

    from nexusai.web.dashboard import BoundedThreadingHTTPServer, _handler

    server = BoundedThreadingHTTPServer(("127.0.0.1", 0), _handler("test-token"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        body = '{"tool_id":"subfinder","format":"projectdiscovery-jsonl","content":"{}"}'
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        connection.request("POST", "/api/import", body=body, headers={
            "Content-Type": "text/plain",
            "Authorization": "Bearer test-token",
        })
        response = connection.getresponse()
        assert response.status == 415
        response.read()
        connection.close()

        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        connection.putrequest("POST", "/api/import")
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Authorization", "Bearer test-token")
        connection.putheader("Content-Length", str(len(body)))
        connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body.encode("utf-8"))
        response = connection.getresponse()
        assert response.status == 400
        assert json.loads(response.read())["error"] == "exactly_one_content_length_required"
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_dashboard_rejects_non_decimal_content_length():
    import http.client
    import json
    import threading

    from nexusai.web.dashboard import BoundedThreadingHTTPServer, _handler

    server = BoundedThreadingHTTPServer(("127.0.0.1", 0), _handler("test-token"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        body = b'{"tool_id":"subfinder","format":"projectdiscovery-jsonl","content":"{}"}'
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        connection.putrequest("POST", "/api/import")
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Authorization", "Bearer test-token")
        connection.putheader("Content-Length", f"+{len(body)}")
        connection.endheaders(body)
        response = connection.getresponse()
        assert response.status == 411
        assert json.loads(response.read())["error"] == "content_length_must_be_decimal"
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_dashboard_rejects_duplicate_security_headers_and_any_transfer_encoding():
    import http.client
    import json
    import threading

    from nexusai.web.dashboard import BoundedThreadingHTTPServer, _handler

    server = BoundedThreadingHTTPServer(("127.0.0.1", 0), _handler("test-token"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    body = b'{"tool_id":"subfinder","format":"projectdiscovery-jsonl","content":"{}"}'
    try:
        cases = (
            (("Authorization", "Bearer test-token"), ("Authorization", "Bearer other"),
             ("Content-Type", "application/json"), ("Content-Length", str(len(body))), 401,
             "exactly_one_authorization_header_required"),
            (("Authorization", "Bearer test-token"), ("Content-Type", "application/json"),
             ("Content-Type", "text/plain"), ("Content-Length", str(len(body))), 400,
             "exactly_one_content_type_required"),
            (("Authorization", "Bearer test-token"), ("Content-Type", "application/json"),
             ("Transfer-Encoding", ""), ("Transfer-Encoding", "chunked"),
             ("Content-Length", str(len(body))), 400, "transfer_encoding_not_supported"),
        )
        for headers in cases:
            expected_status, expected_error = headers[-2], headers[-1]
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            connection.putrequest("POST", "/api/import")
            for name, value in headers[:-2]:
                connection.putheader(name, value)
            connection.endheaders(body)
            response = connection.getresponse()
            assert response.status == expected_status
            assert json.loads(response.read())["error"] == expected_error
            connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_dashboard_requires_utf8_and_rejects_duplicate_json_keys():
    import http.client
    import json
    import threading

    from nexusai.web.dashboard import BoundedThreadingHTTPServer, _handler

    server = BoundedThreadingHTTPServer(("127.0.0.1", 0), _handler("test-token"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        bodies = (
            b'{"tool_id":"subfinder","tool_id":"nuclei","format":"projectdiscovery-jsonl","content":"{}"}',
            json.dumps({
                "tool_id": "subfinder", "format": "projectdiscovery-jsonl",
                "content": "{}",
            }).encode("utf-16"),
        )
        for body in bodies:
            connection = http.client.HTTPConnection(
                "127.0.0.1", server.server_port, timeout=3,
            )
            connection.request("POST", "/api/import", body=body, headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer test-token",
                "Content-Length": str(len(body)),
            })
            response = connection.getresponse()
            assert response.status == 400
            json.loads(response.read())
            connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_dashboard_does_not_reflect_untrusted_report_content_in_errors():
    import http.client
    import json
    import threading

    from nexusai.web.dashboard import BoundedThreadingHTTPServer, _handler

    secret_marker = "PRIVATE-REPORT-CONTENT-DO-NOT-REFLECT"
    server = BoundedThreadingHTTPServer(("127.0.0.1", 0), _handler("test-token"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        payload = json.dumps({
            "tool_id": "unknown-tool", "format": "unsupported-format",
            "content": secret_marker,
        })
        connection = http.client.HTTPConnection(
            "127.0.0.1", server.server_port, timeout=3,
        )
        connection.request("POST", "/api/import", body=payload, headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer test-token",
        })
        response = connection.getresponse()
        body = response.read().decode("utf-8")
        assert response.status == 400
        assert secret_marker not in body
        assert json.loads(body) == {"error": "invalid_report_request"}
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
