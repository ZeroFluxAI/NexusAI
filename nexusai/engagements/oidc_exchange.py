"""Bounded HTTPS OIDC authorization-code exchange for public/confidential PKCE clients."""
from __future__ import annotations

import base64
import json
from collections.abc import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class OIDCTokenExchangeError(ValueError):
    """Generic token-exchange failure; never contains provider response data."""


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate token response JSON key.")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("Non-standard token response JSON constant.")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OIDCTokenExchange:
    """Exchange authorization codes over verified TLS without following redirects.

    Intended for public PKCE clients. The opener uses Python's default TLS
    certificate verification. The endpoint is explicitly configured and
    pinned; discovery and endpoint redirects are deliberately not followed.
    """

    def __init__(
        self,
        *,
        token_endpoint: str,
        client_id: str,
        client_secret: str | None = None,
        timeout_seconds: float = 8.0,
        max_response_bytes: int = 65_536,
        opener=None,
    ) -> None:
        if not isinstance(token_endpoint, str) or len(token_endpoint) > 2048 or token_endpoint != token_endpoint.strip():
            raise ValueError("token_endpoint must be a bounded HTTPS URL.")
        try:
            parsed = urlsplit(token_endpoint)
            parsed.port
        except ValueError as exc:
            raise ValueError("token_endpoint is malformed.") from exc
        if (
            parsed.scheme != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.fragment or any(ord(ch) < 33 for ch in token_endpoint)
        ):
            raise ValueError("token_endpoint must be HTTPS without credentials or fragment.")
        if not isinstance(client_id, str) or not client_id or len(client_id) > 512 or any(ord(ch) < 33 for ch in client_id):
            raise ValueError("client_id must be a bounded non-empty string.")
        if client_secret is not None and (
            not isinstance(client_secret, str) or not client_secret or len(client_secret) > 4096
            or any(ord(char) < 33 for char in client_secret)
        ):
            raise ValueError("client_secret must be a bounded non-empty secret without controls.")
        if type(timeout_seconds) not in (int, float) or not 1 <= timeout_seconds <= 20:
            raise ValueError("timeout_seconds must be between 1 and 20.")
        if type(max_response_bytes) is not int or not 1024 <= max_response_bytes <= 262_144:
            raise ValueError("max_response_bytes must be between 1024 and 262144.")
        self._endpoint = token_endpoint
        self._client_id = client_id
        self._client_secret = client_secret
        self._timeout = float(timeout_seconds)
        self._max_response = max_response_bytes
        self._opener = opener or build_opener(_NoRedirect())

    def __call__(self, code: str, code_verifier: str, redirect_uri: str) -> str:
        if (
            not isinstance(code, str) or not code or len(code) > 4096
            or any(ord(ch) < 33 for ch in code)
            or not isinstance(code_verifier, str) or not 43 <= len(code_verifier) <= 128
            or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~" for ch in code_verifier)
            or not isinstance(redirect_uri, str) or not redirect_uri.startswith("https://")
            or len(redirect_uri) > 2048
        ):
            raise OIDCTokenExchangeError("OIDC token exchange failed.")
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "Cache-Control": "no-store",
        }
        if self._client_secret is None:
            form["client_id"] = self._client_id
        else:
            basic_credentials = urlencode({
                "client_id": self._client_id,
                "client_secret": self._client_secret,
            }).encode("ascii")
            headers["Authorization"] = "Basic " + base64.b64encode(basic_credentials).decode("ascii")
        body = urlencode(form).encode("ascii")
        request = Request(
            self._endpoint, data=body, method="POST", headers=headers,
        )
        try:
            response = self._opener.open(request, timeout=self._timeout)
            with response:
                if getattr(response, "status", 200) != 200:
                    raise OIDCTokenExchangeError("OIDC token exchange failed.")
                headers = getattr(response, "headers", None)
                content_types = headers.get_all("Content-Type", []) if headers is not None else []
                if len(content_types) != 1:
                    raise OIDCTokenExchangeError("OIDC token exchange failed.")
                content_type = headers.get_content_type().lower()
                if content_type != "application/json" and not content_type.endswith("+json"):
                    raise OIDCTokenExchangeError("OIDC token exchange failed.")
                raw = response.read(self._max_response + 1)
            if len(raw) > self._max_response:
                raise OIDCTokenExchangeError("OIDC token exchange failed.")
            payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
            if not isinstance(payload, dict):
                raise OIDCTokenExchangeError("OIDC token exchange failed.")
            token = payload.get("id_token")
            if not isinstance(token, str) or not token or len(token) > 16_384:
                raise OIDCTokenExchangeError("OIDC token exchange failed.")
            return token
        except OIDCTokenExchangeError:
            raise
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, TypeError):
            raise OIDCTokenExchangeError("OIDC token exchange failed.") from None
        except Exception:
            raise OIDCTokenExchangeError("OIDC token exchange failed.") from None
