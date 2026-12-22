"""Strict browser cookie, Origin and CSRF middleware primitives."""
from __future__ import annotations

import hmac
from urllib.parse import urlsplit

from nexusai.engagements.session_store import (
    OIDCSessionCredentials, OIDCSessionError, OIDCSessionStore,
)


class OIDCBrowserSessionMiddleware:
    """Authenticate Secure-cookie sessions and enforce same-origin CSRF.

    The HTTP server must itself be HTTPS. This component never trusts forwarded
    headers; deployments behind a proxy must configure trusted proxy handling
    outside this module and pass the canonical Host value.
    """

    SESSION_COOKIE = "__Host-nexusai_session"
    CSRF_COOKIE = "__Host-nexusai_csrf"
    TRANSACTION_COOKIE = "__Host-nexusai_oidc_tx"

    def __init__(
        self,
        store: OIDCSessionStore,
        *,
        allowed_origins: frozenset[str],
    ) -> None:
        if not isinstance(store, OIDCSessionStore):
            raise TypeError("store must be an OIDCSessionStore.")
        if not isinstance(allowed_origins, frozenset) or not 1 <= len(allowed_origins) <= 100:
            raise ValueError("allowed_origins must contain between 1 and 100 origins.")
        for origin in allowed_origins:
            parsed = urlsplit(origin)
            try:
                parsed.port
            except ValueError as exc:
                raise ValueError("Allowed browser origins must be valid HTTPS origins.") from exc
            if (
                parsed.scheme != "https" or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment
            ):
                raise ValueError("Allowed browser origins must be HTTPS origins without paths or credentials.")
        self._store = store
        self._allowed_origins = allowed_origins

    @staticmethod
    def _cookies(cookie_header: str | None) -> dict[str, str]:
        if cookie_header is None:
            return {}
        if not isinstance(cookie_header, str) or len(cookie_header) > 8192:
            raise OIDCSessionError("Browser cookies are invalid.")
        parsed: dict[str, str] = {}
        for item in cookie_header.split(";"):
            part = item.strip()
            if not part:
                continue
            name, separator, value = part.partition("=")
            if not separator or not name or name in parsed:
                raise OIDCSessionError("Duplicate or malformed browser cookie.")
            if any(ord(char) < 33 or ord(char) > 126 for char in name + value):
                raise OIDCSessionError("Browser cookies contain invalid characters.")
            parsed[name] = value
        return parsed

    def transaction_binding(self, cookie_header: str | None) -> str:
        binding = self._cookies(cookie_header).get(self.TRANSACTION_COOKIE)
        if (
            not isinstance(binding, str) or not 43 <= len(binding) <= 256
            or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for char in binding)
        ):
            raise OIDCSessionError("OIDC browser transaction cookie is missing or invalid.")
        return binding

    @classmethod
    def transaction_cookie_header(cls, binding: str) -> str:
        if (
            not isinstance(binding, str) or not 43 <= len(binding) <= 256
            or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for char in binding)
        ):
            raise ValueError("OIDC browser transaction binding is invalid.")
        return (
            f"{cls.TRANSACTION_COOKIE}={binding}; Path=/; Max-Age=600; "
            "Secure; HttpOnly; SameSite=Lax"
        )

    @classmethod
    def clear_transaction_cookie_header(cls) -> str:
        return f"{cls.TRANSACTION_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"

    def authenticate(self, cookie_header: str | None):
        cookies = self._cookies(cookie_header)
        token = cookies.get(self.SESSION_COOKIE)
        if token is None:
            raise OIDCSessionError("Browser session is missing.")
        return self._store.authenticate(token)

    def authorize_mutation(
        self,
        *,
        method: str,
        origin: str | None,
        host: str | None,
        cookie_header: str | None,
        csrf_header: str | None,
    ) -> None:
        if not isinstance(method, str) or method.upper() not in {
            "POST", "PUT", "PATCH", "DELETE",
        }:
            raise OIDCSessionError("Unsupported state-changing HTTP method.")
        if not isinstance(origin, str) or origin not in self._allowed_origins:
            raise OIDCSessionError("Request Origin is not permitted.")
        parsed = urlsplit(origin)
        if not isinstance(host, str) or host.lower() != parsed.netloc.lower():
            raise OIDCSessionError("Request Host does not match the allowed Origin.")
        cookies = self._cookies(cookie_header)
        session = cookies.get(self.SESSION_COOKIE)
        csrf_cookie = cookies.get(self.CSRF_COOKIE)
        if not session or not csrf_cookie or not isinstance(csrf_header, str):
            raise OIDCSessionError("CSRF credentials are missing.")
        if not hmac.compare_digest(csrf_cookie, csrf_header):
            raise OIDCSessionError("CSRF token does not match the browser cookie.")
        if not self._store.verify_csrf(session, csrf_header):
            raise OIDCSessionError("CSRF token is invalid or the session is inactive.")

    def issue_cookie_headers(
        self, credentials: OIDCSessionCredentials, *, max_age: int = 3600,
    ) -> tuple[str, str]:
        if not isinstance(credentials, OIDCSessionCredentials):
            raise TypeError("credentials must be OIDCSessionCredentials.")
        if type(max_age) is not int or not 60 <= max_age <= 86_400:
            raise ValueError("max_age must be between 60 and 86400.")
        return (
            self._store.session_cookie_header(credentials, max_age=max_age),
            self._store.csrf_cookie_header(credentials, max_age=max_age),
        )

    def logout(self, cookie_header: str | None) -> tuple[str, str]:
        cookies = self._cookies(cookie_header)
        token = cookies.get(self.SESSION_COOKIE)
        if token:
            try:
                self._store.revoke(token)
            except OIDCSessionError:
                pass
        return (
            self._store.clear_session_cookie_header(),
            self._store.clear_csrf_cookie_header(),
        )
