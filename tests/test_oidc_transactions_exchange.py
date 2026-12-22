import base64
import json
from email.message import Message
from urllib.parse import parse_qs

import pytest

from nexusai.engagements.oidc_exchange import OIDCTokenExchange, OIDCTokenExchangeError
from nexusai.engagements.oidc_transactions import OIDCTransaction, OIDCTransactionStore


def test_encrypted_oidc_transaction_store_is_one_time_and_cross_instance(tmp_path):
    path = tmp_path / "oidc-transactions.db"
    key = b"t" * 32
    first = OIDCTransactionStore(path, encryption_key=key)
    second = OIDCTransactionStore(path, encryption_key=key)
    transaction = OIDCTransaction(
        state="s" * 43, nonce="n" * 43, code_verifier="v" * 64,
        redirect_uri="https://app.example/callback", expires_at=4_000_000_000.0,
    )
    try:
        first.put(transaction)
        consumed = second.consume(transaction.state)
        assert consumed == transaction
        assert first.consume(transaction.state) is None
    finally:
        first.close()
        second.close()


def test_oidc_transaction_store_expiry_and_capacity(tmp_path):
    now = [1000.0]
    store = OIDCTransactionStore(
        tmp_path / "transactions.db", encryption_key=b"e" * 32,
        clock=lambda: now[0], max_pending_transactions=1,
    )
    first = OIDCTransaction("a" * 43, "n" * 43, "v" * 64,
                            "https://app.example/callback", 1060.0)
    try:
        store.put(first)
        with pytest.raises(ValueError, match="capacity"):
            store.put(OIDCTransaction("b" * 43, "m" * 43, "w" * 64,
                                      "https://app.example/callback", 1200.0))
        now[0] = 1061.0
        assert store.consume(first.state) is None
        assert store.put(OIDCTransaction("b" * 43, "m" * 43, "w" * 64,
                                         "https://app.example/callback", 1200.0)) is None
    finally:
        store.close()


class FakeResponse:
    status = 200
    def __init__(self, body):
        self.body = body
        self.headers = Message()
        self.headers["Content-Type"] = "application/json"
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
    def read(self, size):
        return self.body[:size]


class FakeOpener:
    def __init__(self, response):
        self.response = response
        self.request = None
        self.timeout = None
    def open(self, request, timeout):
        self.request = request
        self.timeout = timeout
        return self.response


def test_oidc_exchange_posts_pkce_form_and_returns_only_id_token():
    opener = FakeOpener(FakeResponse(json.dumps({
        "id_token": "signed-id-token", "access_token": "must-not-be-returned",
    }).encode()))
    exchange = OIDCTokenExchange(
        token_endpoint="https://issuer.example/token",
        client_id="nexusai", opener=opener,
    )
    result = exchange("auth-code", "v" * 64, "https://app.example/callback")
    assert result == "signed-id-token"
    assert opener.timeout == 8.0
    assert opener.request.get_method() == "POST"
    form = parse_qs(opener.request.data.decode())
    assert form["grant_type"] == ["authorization_code"]
    assert form["code"] == ["auth-code"]
    assert form["client_id"] == ["nexusai"]
    assert form["code_verifier"] == ["v" * 64]
    assert "access_token" not in result


def test_oidc_exchange_rejects_bad_endpoint_redirect_and_oversized_response():
    with pytest.raises(ValueError, match="HTTPS"):
        OIDCTokenExchange(token_endpoint="http://issuer.example/token", client_id="x")
    class RedirectingOpener:
        def open(self, request, timeout):
            raise RuntimeError("302 Location https://attacker.example")
    exchange = OIDCTokenExchange(
        token_endpoint="https://issuer.example/token",
        client_id="x", opener=RedirectingOpener(),
    )
    with pytest.raises(OIDCTokenExchangeError, match="failed"):
        exchange("code", "v" * 64, "https://app.example/callback")

    opener = FakeOpener(FakeResponse(b"x" * 2048))
    bounded = OIDCTokenExchange(
        token_endpoint="https://issuer.example/token", client_id="x",
        opener=opener, max_response_bytes=1024,
    )
    with pytest.raises(OIDCTokenExchangeError):
        bounded("code", "v" * 64, "https://app.example/callback")


def test_oidc_authorization_flow_uses_shared_transaction_store(tmp_path):
    from urllib.parse import parse_qs, urlsplit
    from nexusai.engagements.oidc_flow import OIDCAuthorizationFlow

    class Authenticator:
        def authenticate(self, token, *, expected_nonce):
            return (token, expected_nonce)

    key = b"f" * 32
    first_store = OIDCTransactionStore(tmp_path / "flow.db", encryption_key=key)
    second_store = OIDCTransactionStore(tmp_path / "flow.db", encryption_key=key)
    try:
        first = OIDCAuthorizationFlow(
            Authenticator(),
            authorization_endpoint="https://issuer.example/authorize",
            client_id="client",
            redirect_uri="https://app.example/callback",
            allowed_redirect_uris=frozenset({"https://app.example/callback"}),
            code_exchange=lambda code, verifier, redirect: "signed-id-token",
            transaction_store=first_store,
        )
        browser_binding = "b" * 43
        request = first.begin(browser_binding=browser_binding)
        params = parse_qs(urlsplit(request.authorization_url).query)
        second = OIDCAuthorizationFlow(
            Authenticator(),
            authorization_endpoint="https://issuer.example/authorize",
            client_id="client",
            redirect_uri="https://app.example/callback",
            allowed_redirect_uris=frozenset({"https://app.example/callback"}),
            code_exchange=lambda code, verifier, redirect: "signed-id-token",
            transaction_store=second_store,
        )
        with pytest.raises(Exception, match="unknown, expired, or already consumed"):
            second.complete(
                state=request.state, code="authorization-code",
                browser_binding="x" * 43,
            )
        assert second.complete(
            state=request.state, code="authorization-code",
            browser_binding=browser_binding,
        ) == ("signed-id-token", params["nonce"][0])
        with pytest.raises(Exception, match="unknown, expired, or already consumed"):
            first.complete(
                state=request.state, code="authorization-code",
                browser_binding=browser_binding,
            )
    finally:
        first_store.close()
        second_store.close()


def test_oidc_exchange_rejects_duplicate_content_type_and_duplicate_json_keys():
    response = FakeResponse(b'{"id_token":"one","id_token":"two"}')
    exchange = OIDCTokenExchange(
        token_endpoint="https://issuer.example/token", client_id="x",
        opener=FakeOpener(response),
    )
    with pytest.raises(OIDCTokenExchangeError):
        exchange("code", "v" * 64, "https://app.example/callback")

    response = FakeResponse(b'{"id_token":"signed-id-token"}')
    response.headers.add_header("Content-Type", "text/html")
    exchange = OIDCTokenExchange(
        token_endpoint="https://issuer.example/token", client_id="x",
        opener=FakeOpener(response),
    )
    with pytest.raises(OIDCTokenExchangeError):
        exchange("code", "v" * 64, "https://app.example/callback")


def test_oidc_exchange_rejects_non_finite_json_constants():
    response = FakeResponse(b'{"id_token":"signed-id-token","extra":NaN}')
    exchange = OIDCTokenExchange(
        token_endpoint="https://issuer.example/token", client_id="x",
        opener=FakeOpener(response),
    )
    with pytest.raises(OIDCTokenExchangeError):
        exchange("code", "v" * 64, "https://app.example/callback")


def test_oidc_exchange_supports_confidential_client_basic_auth_without_body_secret():
    opener = FakeOpener(FakeResponse(json.dumps({
        "id_token": "signed-id-token",
    }).encode()))
    exchange = OIDCTokenExchange(
        token_endpoint="https://issuer.example/token",
        client_id="nexusai", client_secret="private-client-secret",
        opener=opener,
    )
    assert exchange("auth-code", "v" * 64, "https://app.example/callback") == "signed-id-token"
    authorization = opener.request.get_header("Authorization")
    assert authorization.startswith("Basic ")
    decoded = base64.b64decode(authorization.split(" ", 1)[1]).decode("ascii")
    assert "client_id=nexusai" in decoded
    assert "client_secret=private-client-secret" in decoded
    form = parse_qs(opener.request.data.decode())
    assert "client_id" not in form
    assert "client_secret" not in form



def test_oidc_consume_rejects_malformed_state_and_browser_binding(tmp_path):
    store = OIDCTransactionStore(
        tmp_path / "transactions-validation.db", encryption_key=b"z" * 32,
    )
    try:
        assert store.consume("s" * 43, browser_binding=None) is None
        assert store.consume("s" * 43, browser_binding="invalid binding") is None
        assert store.consume("s" * 43 + "!", browser_binding="") is None
        assert store.consume("short", browser_binding="") is None
    finally:
        store.close()



def test_oidc_transaction_rejects_invalid_redirect_port(tmp_path):
    store = OIDCTransactionStore(
        tmp_path / "transactions-invalid-port.db", encryption_key=b"q" * 32,
    )
    transaction = OIDCTransaction(
        state="s" * 43, nonce="n" * 43, code_verifier="v" * 64,
        redirect_uri="https://app.example:99999/callback",
        expires_at=4_000_000_000.0,
    )
    try:
        with pytest.raises(ValueError, match="invalid port"):
            store.put(transaction)
    finally:
        store.close()
