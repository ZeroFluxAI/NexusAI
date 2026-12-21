import json
from email.message import Message
from unittest.mock import patch

import pytest

from nexusai.intelligence.api_clients import (
    DefectDojoReadOnlyClient, FaradayReadOnlyClient,
)


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.status = 200
        self.headers = Message()
        self.headers["Content-Type"] = "application/json"

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def getcode(self):
        return self.status

    def read(self, limit):
        return self.payload[:limit]


class FakeOpener:
    def __init__(self, responses, requests):
        self.responses = list(responses)
        self.requests = requests

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        return self.responses.pop(0)


def test_defectdojo_client_fetches_same_origin_pages_and_parses_findings():
    requests = []
    pages = [
        {"results": [{
            "id": 1, "title": "Finding A", "severity": "High", "product": 9,
        }], "next": "https://dojo.example/api/v2/findings/?limit=1&offset=1"},
        {"results": [{
            "id": 2, "title": "Finding B", "severity": "Low", "product": 9,
        }], "next": None},
    ]
    fake = FakeOpener([FakeResponse(x) for x in pages], requests)
    with patch("nexusai.intelligence.api_clients.build_opener", return_value=fake):
        client = DefectDojoReadOnlyClient("https://dojo.example", "secret-token")
        signals = client.fetch_findings(page_size=1)
    assert len(signals) == 2
    assert signals[0].source == "DefectDojo"
    assert all(req.get_method() == "GET" for req, _ in requests)
    assert requests[0][0].get_header("Authorization") == "Token secret-token"


def test_defectdojo_client_rejects_cross_origin_pagination():
    requests = []
    fake = FakeOpener([FakeResponse({
        "results": [], "next": "https://attacker.example/api/v2/findings/"
    })], requests)
    with patch("nexusai.intelligence.api_clients.build_opener", return_value=fake):
        client = DefectDojoReadOnlyClient("https://dojo.example", "token")
        with pytest.raises(ValueError, match="leave the configured origin"):
            client.fetch_findings()


def test_faraday_client_fetches_workspace_vulnerabilities_read_only():
    requests = []
    payload = [{"id": 91, "name": "Weak SSH", "severity": "high",
                "ws": "lab team", "parent": 15, "parent_type": "Host"}]
    fake = FakeOpener([FakeResponse(payload)], requests)
    with patch("nexusai.intelligence.api_clients.build_opener", return_value=fake):
        client = FaradayReadOnlyClient(
            "http://127.0.0.1:5985", "lab team", "sessionid=opaque"
        )
        signals = client.fetch_vulnerabilities()
    assert len(signals) == 1
    assert signals[0].asset_key == "faraday:lab team:Host:15"
    request = requests[0][0]
    assert request.get_method() == "GET"
    assert request.get_header("Cookie") == "sessionid=opaque"
    assert "/lab%20team/vulns/" in request.full_url


@pytest.mark.parametrize("url", [
    "http://example.com", "ftp://dojo.example", "https://user:pass@dojo.example",
    "https://dojo.example/?token=secret",
])
def test_api_clients_reject_unsafe_base_urls(url):
    with pytest.raises(ValueError):
        DefectDojoReadOnlyClient(url, "token")


def test_faraday_cookie_and_pagination_bounds_are_validated():
    with pytest.raises(ValueError, match="session_cookie"):
        FaradayReadOnlyClient("https://faraday.example", "lab", "a=b; c=d")
    with pytest.raises(ValueError, match="max_pages"):
        DefectDojoReadOnlyClient("https://dojo.example", "token").fetch_findings(max_pages=0)


def test_api_client_rejects_duplicate_json_keys_and_non_json_content_type():
    requests = []
    duplicate = b'{"results":[],"results":[{"id":1}],"next":null}'
    fake = FakeOpener([FakeResponse(duplicate)], requests)
    with patch("nexusai.intelligence.api_clients.build_opener", return_value=fake):
        client = DefectDojoReadOnlyClient("https://dojo.example", "token")
        with pytest.raises(ValueError, match="valid UTF-8 JSON"):
            client.fetch_findings()

    response = FakeResponse({"results": [], "next": None})
    response.headers.replace_header("Content-Type", "text/html")
    fake = FakeOpener([response], requests)
    with patch("nexusai.intelligence.api_clients.build_opener", return_value=fake):
        client = DefectDojoReadOnlyClient("https://dojo.example", "token")
        with pytest.raises(ValueError, match="not JSON"):
            client.fetch_findings()


def test_api_client_rejects_base_url_path_traversal_or_invalid_port():
    for value in ("https://dojo.example/a/../b", "https://dojo.example:bad"):
        with pytest.raises(ValueError):
            DefectDojoReadOnlyClient(value, "token")


def test_api_client_rejects_duplicate_content_type_headers():
    response = FakeResponse({"results": [], "next": None})
    response.headers.add_header("Content-Type", "text/html")
    fake = FakeOpener([response], [])
    with patch("nexusai.intelligence.api_clients.build_opener", return_value=fake):
        client = DefectDojoReadOnlyClient("https://dojo.example", "test-token")
        with pytest.raises(ValueError, match="exactly one Content-Type"):
            client.fetch_findings()
