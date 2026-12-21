import json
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
        redirect_uri="https://app.example/callback", expires_at=2000.0,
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
