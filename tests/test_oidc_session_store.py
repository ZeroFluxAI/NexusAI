import pytest

from nexusai.engagements.service import AuthenticatedPrincipal, _principal_from_verified_identity
from nexusai.engagements.session_store import (
    OIDCSessionCredentials, OIDCSessionError, OIDCSessionStore,
)


def principal():
    return _principal_from_verified_identity(
        subject="user-123",
        issuer="https://issuer.example",
        authentication_context="acr=urn:example:loa:2;amr=pwd",
    )


def test_encrypted_session_authentication_csrf_and_revocation():
    store = OIDCSessionStore(":memory:", encryption_key=b"k" * 32)
    try:
        credentials = store.create_session(principal(), ttl_seconds=600)
        authenticated = store.authenticate(credentials.session_token)
        assert authenticated.subject == "user-123"
        assert authenticated.issuer == "https://issuer.example"
        assert store.verify_csrf(credentials.session_token, credentials.csrf_token) is True
        assert store.verify_csrf(credentials.session_token, "x" * 43) is False

        session_cookie = store.session_cookie_header(credentials, max_age=600)
        csrf_cookie = store.csrf_cookie_header(credentials, max_age=600)
        assert "__Host-nexusai_session=" in session_cookie
        assert "Secure" in session_cookie and "HttpOnly" in session_cookie
        assert "SameSite=Strict" in session_cookie
        assert "__Host-nexusai_csrf=" in csrf_cookie
        assert "HttpOnly" not in csrf_cookie
        assert "Secure" in csrf_cookie

        assert store.revoke(credentials.session_token) is True
        assert store.revoke(credentials.session_token) is False
        with pytest.raises(OIDCSessionError, match="invalid, expired or revoked"):
            store.authenticate(credentials.session_token)
        assert store.verify_csrf(credentials.session_token, credentials.csrf_token) is False
    finally:
        store.close()


def test_expired_session_is_rejected_and_cleanup_removes_it():
    now = [1000.0]
    store = OIDCSessionStore(":memory:", encryption_key=b"e" * 32, clock=lambda: now[0])
    try:
        credentials = store.create_session(principal(), ttl_seconds=60)
        now[0] += 61
        with pytest.raises(OIDCSessionError):
            store.authenticate(credentials.session_token)
        assert store.cleanup_expired() == 1
    finally:
        store.close()


def test_session_store_requires_encryption_and_verified_principal():
    with pytest.raises(ValueError, match="32-byte"):
        OIDCSessionStore(":memory:", encryption_key=b"short")
    store = OIDCSessionStore(":memory:", encryption_key=b"v" * 32)
    try:
        forged = AuthenticatedPrincipal(
            "user-123", "https://issuer.example", "acr=2", True,
        )
        with pytest.raises(OIDCSessionError, match="verified OIDC principal"):
            store.create_session(forged)
    finally:
        store.close()


def test_session_credentials_do_not_expose_tokens_in_repr():
    credentials = OIDCSessionCredentials("s" * 43, "c" * 43, 1234)
    rendered = repr(credentials)
    assert "s" * 43 not in rendered
    assert "c" * 43 not in rendered


def test_session_store_supports_deployment_key_provider():
    from nexusai.core.encrypted_sqlite import CallbackKeyProvider

    provider = CallbackKeyProvider(lambda key_id: b"p" * 32 if key_id == "oidc-sessions" else b"x")
    store = OIDCSessionStore(
        ":memory:", key_provider=provider, key_id="oidc-sessions",
    )
    try:
        credentials = store.create_session(principal())
        assert store.authenticate(credentials.session_token).subject == "user-123"
    finally:
        store.close()


def test_session_store_rejects_ambiguous_key_configuration():
    from nexusai.core.encrypted_sqlite import CallbackKeyProvider

    provider = CallbackKeyProvider(lambda key_id: b"p" * 32)
    with pytest.raises(ValueError, match="either encryption_key or key_provider"):
        OIDCSessionStore(
            ":memory:", encryption_key=b"k" * 32,
            key_provider=provider, key_id="sessions",
        )


def test_cookie_helpers_reject_non_url_safe_token_values():
    credentials = OIDCSessionCredentials(";" + "s" * 42, "c" * 43, 1234)
    with pytest.raises(OIDCSessionError):
        OIDCSessionStore.session_cookie_header(credentials, max_age=600)
    credentials = OIDCSessionCredentials("s" * 43, ";" + "c" * 42, 1234)
    with pytest.raises(OIDCSessionError):
        OIDCSessionStore.csrf_cookie_header(credentials, max_age=600)
