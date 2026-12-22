import pytest

from nexusai.engagements.service import _principal_from_verified_identity
from nexusai.engagements.session_store import OIDCSessionError, OIDCSessionStore
from nexusai.web.oidc_middleware import OIDCBrowserSessionMiddleware


def test_browser_middleware_authenticates_and_enforces_origin_bound_csrf():
    store = OIDCSessionStore(":memory:", encryption_key=b"m" * 32)
    middleware = OIDCBrowserSessionMiddleware(
        store, allowed_origins=frozenset({"https://nexus.example"}),
    )
    try:
        principal = _principal_from_verified_identity(
            subject="alice", issuer="https://issuer.example",
            authentication_context="oidc:loa2",
        )
        credentials = store.create_session(principal, ttl_seconds=600)
        session_cookie, csrf_cookie = middleware.issue_cookie_headers(credentials, max_age=600)
        cookie = (
            session_cookie.split(";", 1)[0] + "; "
            + csrf_cookie.split(";", 1)[0]
        )
        assert middleware.authenticate(cookie).subject == "alice"
        middleware.authorize_mutation(
            method="POST", origin="https://nexus.example", host="nexus.example",
            cookie_header=cookie, csrf_header=credentials.csrf_token,
        )
        with pytest.raises(OIDCSessionError, match="Origin"):
            middleware.authorize_mutation(
                method="POST", origin="https://attacker.example", host="attacker.example",
                cookie_header=cookie, csrf_header=credentials.csrf_token,
            )
        with pytest.raises(OIDCSessionError, match="Host"):
            middleware.authorize_mutation(
                method="POST", origin="https://nexus.example", host="attacker.example",
                cookie_header=cookie, csrf_header=credentials.csrf_token,
            )
        with pytest.raises(OIDCSessionError, match="CSRF token"):
            middleware.authorize_mutation(
                method="POST", origin="https://nexus.example", host="nexus.example",
                cookie_header=cookie, csrf_header="x" * 43,
            )
        with pytest.raises(OIDCSessionError, match="Duplicate"):
            middleware.authenticate(cookie + "; " + cookie.split(";", 1)[0])
    finally:
        store.close()


def test_browser_middleware_logout_revokes_and_clears_cookies():
    store = OIDCSessionStore(":memory:", encryption_key=b"l" * 32)
    middleware = OIDCBrowserSessionMiddleware(
        store, allowed_origins=frozenset({"https://nexus.example"}),
    )
    try:
        principal = _principal_from_verified_identity(
            subject="bob", issuer="https://issuer.example",
            authentication_context="oidc:loa2",
        )
        credentials = store.create_session(principal)
        session_cookie, csrf_cookie = middleware.issue_cookie_headers(credentials)
        cookie = session_cookie.split(";", 1)[0] + "; " + csrf_cookie.split(";", 1)[0]
        cleared = middleware.logout(cookie)
        assert "Max-Age=0" in cleared[0]
        assert "Max-Age=0" in cleared[1]
        with pytest.raises(OIDCSessionError):
            middleware.authenticate(cookie)
    finally:
        store.close()


def test_oidc_transaction_cookie_is_short_lived_http_only_and_lax():
    store = OIDCSessionStore(":memory:", encryption_key=b"b" * 32)
    middleware = OIDCBrowserSessionMiddleware(
        store, allowed_origins=frozenset({"https://nexus.example"}),
    )
    try:
        binding = "b" * 43
        header = middleware.transaction_cookie_header(binding)
        assert "HttpOnly" in header and "Secure" in header and "SameSite=Lax" in header
        assert "Max-Age=600" in header
        assert middleware.transaction_binding(header.split(";", 1)[0]) == binding
        assert "Max-Age=0" in middleware.clear_transaction_cookie_header()
    finally:
        store.close()
