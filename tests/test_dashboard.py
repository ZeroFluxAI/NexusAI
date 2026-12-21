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

        # Exhaust all worker slots to verify overload is rejected instead of
        # spawning an unbounded number of request threads.
        acquired = 0
        try:
            for _ in range(server.max_concurrent_requests):
                assert server._request_slots.acquire(blocking=False)
                acquired += 1
            overload = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            overload.request("GET", "/api/health")
            overloaded = overload.getresponse()
            assert overloaded.status == 503
            overloaded.read()
            overload.close()
        finally:
            for _ in range(acquired):
                server._request_slots.release()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
