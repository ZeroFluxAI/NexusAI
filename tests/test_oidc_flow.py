import base64
import hashlib
from urllib.parse import parse_qs, urlsplit

import pytest

from nexusai.engagements.oidc_flow import OIDCAuthorizationFlow, OIDCFlowError


class StubAuthenticator:
    def __init__(self):
        self.calls = []

    def authenticate(self, token, *, expected_nonce):
        self.calls.append((token, expected_nonce))
        return ("principal", token)


def make_flow(*, clock=None, max_pending=10, exchange=None):
    authenticator = StubAuthenticator()
    exchanges = []

    def token_exchange(code, verifier, redirect_uri):
        exchanges.append((code, verifier, redirect_uri))
        if exchange is not None:
            return exchange(code, verifier, redirect_uri)
        return "verified-id-token"

    flow = OIDCAuthorizationFlow(
        authenticator,
        authorization_endpoint="https://issuer.example/authorize",
        client_id="nexusai-client",
        redirect_uri="https://app.example/callback?tenant=primary",
        allowed_redirect_uris=frozenset({"https://app.example/callback?tenant=primary"}),
        code_exchange=token_exchange,
        max_pending_transactions=max_pending,
        clock=clock or (lambda: 1000.0),
    )
    return flow, authenticator, exchanges


def test_begin_builds_state_nonce_and_pkce_s256_authorization_request():
    flow, _, _ = make_flow()
    request = flow.begin()
    parsed = urlsplit(request.authorization_url)
    params = parse_qs(parsed.query)

    assert parsed.scheme == "https"
    assert parsed.netloc == "issuer.example"
    assert params["response_type"] == ["code"]
    assert params["client_id"] == ["nexusai-client"]
    assert params["redirect_uri"] == ["https://app.example/callback?tenant=primary"]
    assert params["scope"] == ["openid"]
    assert params["state"] == [request.state]
    assert len(params["nonce"][0]) >= 32
    assert params["code_challenge_method"] == ["S256"]
    assert len(params["code_challenge"][0]) == 43
    assert flow.pending_count == 1


def test_complete_exchanges_code_with_pkce_and_verifies_nonce_once():
    flow, authenticator, exchanges = make_flow()
    request = flow.begin()
    params = parse_qs(urlsplit(request.authorization_url).query)

    result = flow.complete(state=request.state, code="opaque-authorization-code")
    assert result == ("principal", "verified-id-token")
    assert len(exchanges) == 1
    code, verifier, redirect_uri = exchanges[0]
    assert code == "opaque-authorization-code"
    assert redirect_uri == "https://app.example/callback?tenant=primary"
    expected_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    assert params["code_challenge"] == [expected_challenge]
    assert authenticator.calls == [("verified-id-token", params["nonce"][0])]
    assert flow.pending_count == 0

    with pytest.raises(OIDCFlowError, match="unknown, expired, or already consumed"):
        flow.complete(state=request.state, code="opaque-authorization-code")
    assert len(exchanges) == 1


def test_unknown_state_does_not_consume_the_valid_transaction():
    flow, _, exchanges = make_flow()
    request = flow.begin()
    with pytest.raises(OIDCFlowError, match="unknown, expired, or already consumed"):
        flow.complete(state="X" * 43, code="code")
    flow.complete(state=request.state, code="code")
    assert len(exchanges) == 1


def test_expired_transactions_are_pruned_before_exchange():
    now = [1000.0]
    flow, authenticator, exchanges = make_flow(clock=lambda: now[0])
    request = flow.begin()
    now[0] += 301
    with pytest.raises(OIDCFlowError, match="unknown, expired, or already consumed"):
        flow.complete(state=request.state, code="code")
    assert flow.pending_count == 0
    assert exchanges == []
    assert authenticator.calls == []


def test_pending_transaction_capacity_is_bounded():
    flow, _, _ = make_flow(max_pending=1)
    flow.begin()
    with pytest.raises(OIDCFlowError, match="Too many pending"):
        flow.begin()


def test_redirect_uri_must_exactly_match_https_allowlist():
    authenticator = StubAuthenticator()
    with pytest.raises(ValueError, match="exactly match"):
        OIDCAuthorizationFlow(
            authenticator,
            authorization_endpoint="https://issuer.example/authorize",
            client_id="client",
            redirect_uri="https://attacker.example/callback",
            allowed_redirect_uris=frozenset({"https://app.example/callback"}),
            code_exchange=lambda code, verifier, redirect: "token",
        )
    with pytest.raises(ValueError, match="HTTPS"):
        OIDCAuthorizationFlow(
            authenticator,
            authorization_endpoint="http://issuer.example/authorize",
            client_id="client",
            redirect_uri="https://app.example/callback",
            allowed_redirect_uris=frozenset({"https://app.example/callback"}),
            code_exchange=lambda code, verifier, redirect: "token",
        )


def test_exchange_failure_is_generic_and_consumes_transaction():
    secret = "private-token-endpoint-response"
    def broken_exchange(code, verifier, redirect_uri):
        raise RuntimeError(secret)

    flow, authenticator, exchanges = make_flow(exchange=broken_exchange)
    request = flow.begin()
    with pytest.raises(OIDCFlowError) as error:
        flow.complete(state=request.state, code="secret-authorization-code")
    assert secret not in str(error.value)
    assert "secret-authorization-code" not in str(error.value)
    assert authenticator.calls == []
    assert len(exchanges) == 1
    assert flow.pending_count == 0


def test_authorization_endpoint_rejects_unpinned_query_parameters():
    with pytest.raises(ValueError, match="HTTPS"):
        OIDCAuthorizationFlow(
            StubAuthenticator(),
            authorization_endpoint="https://issuer.example/authorize?tenant=untrusted",
            client_id="client",
            redirect_uri="https://app.example/callback",
            allowed_redirect_uris=frozenset({"https://app.example/callback"}),
            code_exchange=lambda code, verifier, redirect: "token",
        )


def test_redirect_allowlist_size_is_bounded():
    allowed = frozenset(f"https://app-{index}.example/callback" for index in range(101))
    with pytest.raises(ValueError, match="between 1 and 100"):
        OIDCAuthorizationFlow(
            StubAuthenticator(),
            authorization_endpoint="https://issuer.example/authorize",
            client_id="client",
            redirect_uri="https://app-0.example/callback",
            allowed_redirect_uris=allowed,
            code_exchange=lambda code, verifier, redirect: "token",
        )
