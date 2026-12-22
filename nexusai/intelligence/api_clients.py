"""Read-only API clients for DefectDojo and Faraday.

All operations are HTTP GET except Faraday's optional session login, which
accepts credentials only to obtain a session cookie. These clients never
create, update, close, or delete findings.
"""
from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urljoin, urlsplit
from urllib.request import (
    HTTPRedirectHandler, Request, build_opener,
)

from nexusai.intelligence.defectdojo import parse_defectdojo_findings_json
from nexusai.intelligence.domain_signals import DomainSignal
from nexusai.intelligence.faraday import parse_faraday_vulnerabilities_json

MAX_PAGE_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 50 * 1024 * 1024
MAX_PAGES = 500


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("API response contains duplicate JSON object keys.")
        result[key] = value
    return result


def _reject_json_constant(_value: str):
    raise ValueError("API response contains a non-standard JSON constant.")


def _validate_base_url(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 2048:
        raise ValueError("base_url must be a non-empty URL up to 2048 characters.")
    parsed = urlsplit(value.strip())
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("base_url port is invalid.") from exc
    if (
        parsed.scheme not in {"https", "http"} or not parsed.hostname
        or parsed.username or parsed.password or parsed.query or parsed.fragment
        or (parsed.path and not parsed.path.startswith("/")) or parsed.path.startswith("//")
        or "\\" in value or "\\" in unquote(parsed.path)
        or any(part in {".", ".."} for part in unquote(parsed.path).split("/"))
        or any(ord(char) < 33 for char in value)
    ):
        raise ValueError("base_url must be a safe HTTPS origin/path (or loopback HTTP for local labs).")
    if parsed.scheme == "http":
        host = parsed.hostname.casefold()
        is_loopback = host == "localhost"
        try:
            is_loopback = is_loopback or ipaddress.ip_address(host).is_loopback
        except ValueError:
            pass
        if not is_loopback:
            raise ValueError("Unencrypted HTTP is permitted only for localhost/loopback.")
    return value.strip().rstrip("/") + "/"


def _read_json(url: str, headers: Mapping[str, str], timeout: float) -> tuple[object, int]:
    request = Request(url, headers=dict(headers), method="GET")
    opener = build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.getcode()
            if status != 200:
                raise RuntimeError(f"Read-only integration returned HTTP {status}.")
            content_types = response.headers.get_all("Content-Type", [])
            if len(content_types) != 1:
                raise ValueError("API response must contain exactly one Content-Type header.")
            content_type = response.headers.get_content_type().lower()
            if content_type != "application/json" and not content_type.endswith("+json"):
                raise ValueError("Read-only integration response is not JSON.")
            raw = response.read(MAX_PAGE_BYTES + 1)
    except HTTPError as exc:
        raise RuntimeError(f"Read-only integration returned HTTP {exc.code}.") from exc
    except URLError as exc:
        raise RuntimeError("Read-only integration request failed.") from exc
    if len(raw) > MAX_PAGE_BYTES:
        raise ValueError("API response exceeds the 10 MiB per-page limit.")
    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        ), len(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError("API response must be valid UTF-8 JSON.") from exc


def _same_origin_and_path(candidate: str, base: str, required_path: str) -> str:
    resolved = urljoin(base, candidate)
    parsed, root = urlsplit(resolved), urlsplit(base)
    if (parsed.scheme, parsed.hostname, parsed.port) != (root.scheme, root.hostname, root.port):
        raise ValueError("API pagination attempted to leave the configured origin.")
    if parsed.username or parsed.password or parsed.fragment or parsed.path != required_path:
        raise ValueError("API pagination URL is outside the expected findings endpoint.")
    return resolved


class DefectDojoReadOnlyClient:
    """Pull DefectDojo API v2 findings with bounded same-origin pagination."""

    def __init__(self, base_url: str, api_token: str, *, timeout: float = 10.0) -> None:
        self.base_url = _validate_base_url(base_url)
        if not isinstance(api_token, str) or not api_token.strip() or len(api_token) > 4096:
            raise ValueError("api_token must be a non-empty token up to 4096 characters.")
        if any(ord(c) < 32 for c in api_token):
            raise ValueError("api_token contains control characters.")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.5 <= timeout <= 60:
            raise ValueError("timeout must be between 0.5 and 60 seconds.")
        self._headers = {
            "Accept": "application/json",
            "Authorization": f"Token {api_token}",
        }
        self.timeout = float(timeout)

    def fetch_findings(self, *, page_size: int = 100, max_pages: int = 100) -> tuple[DomainSignal, ...]:
        if type(page_size) is not int or not 1 <= page_size <= 1000:
            raise ValueError("page_size must be an integer from 1 to 1000.")
        if type(max_pages) is not int or not 1 <= max_pages <= MAX_PAGES:
            raise ValueError("max_pages must be an integer from 1 to 500.")
        endpoint_path = "/api/v2/findings/"
        current = self.base_url.rstrip("/") + endpoint_path + f"?limit={page_size}&offset=0"
        findings: list[object] = []
        total_bytes = 0
        visited: set[str] = set()
        for _ in range(max_pages):
            if current in visited:
                raise ValueError("DefectDojo pagination loop detected.")
            visited.add(current)
            page, size = _read_json(current, self._headers, self.timeout)
            total_bytes += size
            if total_bytes > MAX_TOTAL_BYTES:
                raise ValueError("DefectDojo pagination exceeds the 50 MiB total limit.")
            if not isinstance(page, dict) or not isinstance(page.get("results"), list):
                raise ValueError("DefectDojo API page must contain a results list.")
            findings.extend(page["results"])
            if len(findings) > 100_000:
                raise ValueError("DefectDojo findings exceed 100000 entries.")
            next_url = page.get("next")
            if next_url is None:
                return parse_defectdojo_findings_json(json.dumps({"results": findings}))
            if not isinstance(next_url, str) or not next_url.strip():
                raise ValueError("DefectDojo next must be a URL or null.")
            current = _same_origin_and_path(next_url, self.base_url, endpoint_path)
        raise ValueError("DefectDojo pagination exceeded max_pages.")


class FaradayReadOnlyClient:
    """Pull one Faraday Server API v3 workspace vulnerability export.

    Faraday supports session-cookie authentication and API tokens (v3.9+).
    Supply exactly one credential; it is never logged or persisted.
    """

    def __init__(
        self, base_url: str, workspace: str, session_cookie: str | None = None, *,
        api_token: str | None = None, timeout: float = 10.0,
    ) -> None:
        self.base_url = _validate_base_url(base_url)
        if not isinstance(workspace, str) or not workspace.strip() or len(workspace) > 250:
            raise ValueError("workspace must be a non-empty string up to 250 characters.")
        if bool(session_cookie) == bool(api_token):
            raise ValueError("Supply exactly one Faraday session_cookie or api_token.")
        headers = {"Accept": "application/json"}
        if session_cookie is not None:
            if not isinstance(session_cookie, str) or not session_cookie.strip() or len(session_cookie) > 4096:
                raise ValueError("session_cookie must be a non-empty cookie value up to 4096 characters.")
            if any(ord(c) < 32 for c in session_cookie) or ";" in session_cookie:
                raise ValueError("session_cookie contains invalid characters.")
            headers["Cookie"] = session_cookie
        if api_token is not None:
            if not isinstance(api_token, str) or not api_token.strip() or len(api_token) > 4096:
                raise ValueError("api_token must be a non-empty token up to 4096 characters.")
            if any(ord(c) < 32 for c in api_token):
                raise ValueError("api_token contains invalid characters.")
            headers["Authorization"] = f"Token {api_token}"
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.5 <= timeout <= 60:
            raise ValueError("timeout must be between 0.5 and 60 seconds.")
        self.workspace = workspace.strip()
        self._headers = headers
        self.timeout = float(timeout)

    def fetch_vulnerabilities(self) -> tuple[DomainSignal, ...]:
        endpoint = (
            self.base_url.rstrip("/") + "/_api/v3/ws/"
            + quote(self.workspace, safe="") + "/vulns/"
        )
        page, _ = _read_json(endpoint, self._headers, self.timeout)
        if isinstance(page, dict) and isinstance(page.get("results"), list):
            payload = json.dumps({"results": page["results"]})
        elif isinstance(page, dict) and isinstance(page.get("vulnerabilities"), list):
            payload = json.dumps({"vulnerabilities": page["vulnerabilities"]})
        elif isinstance(page, list):
            payload = json.dumps(page)
        else:
            raise ValueError("Faraday API response must be a vulnerability list, results envelope, or vulnerabilities envelope.")
        return parse_faraday_vulnerabilities_json(payload)
