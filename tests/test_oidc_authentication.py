import base64
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from nexusai.engagements.oidc import (
    OIDCAuthenticationError, OIDCAuthenticator, _strict_jwt_json_segments,
)


@pytest.fixture
def oidc_material():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk.update({"kid": "signing-key-1", "use": "sig", "alg": "RS256"})
    nonce = "N" * 32
    claims = {
        "iss": "https://issuer.example",
        "aud": "nexusai-client",
        "sub": "subject-123",
        "iat": int(time.time()) - 5,
        "exp": int(time.time()) + 300,
        "nonce": nonce,
        "acr": "urn:example:loa:2",
        "amr": ["pwd", "mfa"],
        "email": "private.user@example.org",
    }
    token = jwt.encode(
        claims, private_key, algorithm="RS256",
        headers={"kid": "signing-key-1", "typ": "JWT"},
    )
    authenticator = OIDCAuthenticator(
        issuer="https://issuer.example",
        client_id="nexusai-client",
        jwks_provider=lambda: {"keys": [jwk]},
        allowed_acr=frozenset({"urn:example:loa:2"}),
        required_amr=frozenset({"mfa"}),
    )
    return authenticator, private_key, jwk, nonce, claims, token


def test_oidc_verifier_accepts_valid_nonce_bound_id_token_without_pii(oidc_material):
    authenticator, _, _, nonce, _, token = oidc_material
    principal = authenticator.authenticate(token, expected_nonce=nonce)
    assert principal.subject == "subject-123"
    assert principal.issuer == "https://issuer.example"
    assert principal.authenticated is True
    assert "private.user@example.org" not in str(principal)


def test_oidc_verifier_rejects_wrong_nonce_expired_token_and_wrong_audience(oidc_material):
    authenticator, private_key, _, nonce, claims, token = oidc_material
    with pytest.raises(OIDCAuthenticationError, match="nonce"):
        authenticator.authenticate(token, expected_nonce="X" * 32)

    expired = dict(claims, exp=int(time.time()) - 60)
    expired_token = jwt.encode(expired, private_key, algorithm="RS256", headers={"kid": "signing-key-1"})
    with pytest.raises(OIDCAuthenticationError):
        authenticator.authenticate(expired_token, expected_nonce=nonce)

    wrong_audience = dict(claims, aud="other-client")
    wrong_aud_token = jwt.encode(wrong_audience, private_key, algorithm="RS256", headers={"kid": "signing-key-1"})
    with pytest.raises(OIDCAuthenticationError):
        authenticator.authenticate(wrong_aud_token, expected_nonce=nonce)


def test_oidc_verifier_rejects_unknown_kid_alg_none_and_invalid_assurance(oidc_material):
    authenticator, private_key, jwk, nonce, claims, _ = oidc_material
    unknown = jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "unknown"})
    with pytest.raises(OIDCAuthenticationError):
        authenticator.authenticate(unknown, expected_nonce=nonce)

    none_token = jwt.encode(claims, key="", algorithm="none", headers={"kid": "signing-key-1"})
    with pytest.raises(OIDCAuthenticationError):
        authenticator.authenticate(none_token, expected_nonce=nonce)

    weak = OIDCAuthenticator(
        issuer="https://issuer.example", client_id="nexusai-client",
        jwks_provider=lambda: {"keys": [jwk]},
        allowed_acr=frozenset({"urn:example:loa:3"}),
    )
    valid = jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "signing-key-1"})
    with pytest.raises(OIDCAuthenticationError):
        weak.authenticate(valid, expected_nonce=nonce)


def test_oidc_verifier_rejects_duplicate_jwks_kids_and_oversized_tokens(oidc_material):
    authenticator, _, jwk, nonce, _, token = oidc_material
    duplicate = OIDCAuthenticator(
        issuer="https://issuer.example", client_id="nexusai-client",
        jwks_provider=lambda: {"keys": [jwk, dict(jwk)]},
    )
    with pytest.raises(OIDCAuthenticationError):
        duplicate.authenticate(token, expected_nonce=nonce)
    with pytest.raises(OIDCAuthenticationError, match="16 KiB"):
        authenticator.authenticate("x" * 16_385, expected_nonce=nonce)


def test_oidc_verifier_does_not_expose_jwks_or_token_errors(oidc_material):
    _, _, _, nonce, _, token = oidc_material
    broken = OIDCAuthenticator(
        issuer="https://issuer.example", client_id="nexusai-client",
        jwks_provider=lambda: (_ for _ in ()).throw(RuntimeError("private JWKS transport details")),
    )
    with pytest.raises(OIDCAuthenticationError) as exc:
        broken.authenticate(token, expected_nonce=nonce)
    assert "private JWKS" not in str(exc.value)
    assert token not in str(exc.value)


def test_oidc_verifier_rejects_private_jwk_material_and_malformed_issuer(oidc_material):
    authenticator, _, jwk, nonce, _, token = oidc_material
    private_jwk = dict(jwk, d="should-never-be-published")
    broken = OIDCAuthenticator(
        issuer="https://issuer.example",
        client_id="nexusai-client",
        jwks_provider=lambda: {"keys": [private_jwk]},
    )
    with pytest.raises(OIDCAuthenticationError, match="public verification keys"):
        broken.authenticate(token, expected_nonce=nonce)

    with pytest.raises(ValueError, match="valid HTTPS URL"):
        OIDCAuthenticator(
            issuer="https://user:pass@issuer.example?token=secret",
            client_id="nexusai-client",
            jwks_provider=lambda: {"keys": [jwk]},
        )


def test_oidc_verifier_rejects_weak_rsa_signing_key(oidc_material):
    _, _, _, nonce, _, valid_token = oidc_material
    weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(weak_key.public_key()))
    jwk.update({"kid": "signing-key-1", "use": "sig", "alg": "RS256"})
    weak_authenticator = OIDCAuthenticator(
        issuer="https://issuer.example",
        client_id="nexusai-client",
        jwks_provider=lambda: {"keys": [jwk]},
    )
    with pytest.raises(OIDCAuthenticationError, match="2048 bits"):
        weak_authenticator.authenticate(valid_token, expected_nonce=nonce)


def test_jwt_compact_segments_reject_duplicate_keys_and_nonstandard_constants():
    def segment(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

    duplicate_header = segment(b'{"alg":"RS256","kid":"trusted","kid":"attacker"}')
    empty_claims = segment(b'{}')
    with pytest.raises(ValueError, match="Duplicate JWT JSON key"):
        _strict_jwt_json_segments(duplicate_header + "." + empty_claims + ".signature")

    valid_header = segment(b'{"alg":"RS256","kid":"trusted"}')
    non_finite_claims = segment(b'{"sub":"user","iat":NaN}')
    with pytest.raises(ValueError, match="Non-standard JWT JSON constant"):
        _strict_jwt_json_segments(valid_header + "." + non_finite_claims + ".signature")


def test_oidc_verifier_caches_jwks_until_ttl_expires(oidc_material):
    _, private_key, jwk, nonce, claims, _ = oidc_material
    calls = []
    now = [100.0]

    def provider():
        calls.append(now[0])
        return {"keys": [jwk]}

    authenticator = OIDCAuthenticator(
        issuer="https://issuer.example", client_id="nexusai-client",
        jwks_provider=provider, jwks_cache_ttl_seconds=60,
        clock=lambda: now[0],
    )
    token = jwt.encode(
        claims, private_key, algorithm="RS256", headers={"kid": "signing-key-1"},
    )
    authenticator.authenticate(token, expected_nonce=nonce)
    authenticator.authenticate(token, expected_nonce=nonce)
    assert len(calls) == 1
    now[0] += 61
    authenticator.authenticate(token, expected_nonce=nonce)
    assert len(calls) == 2


def test_oidc_verifier_refreshes_cached_jwks_once_for_rotated_kid(oidc_material):
    _, private_key, jwk, nonce, claims, _ = oidc_material
    calls = []

    def provider():
        calls.append(len(calls))
        return {"keys": [dict(jwk, kid="old-signing-key")]} if len(calls) == 1 else {"keys": [jwk]}

    authenticator = OIDCAuthenticator(
        issuer="https://issuer.example", client_id="nexusai-client",
        jwks_provider=provider,
    )
    token = jwt.encode(
        claims, private_key, algorithm="RS256", headers={"kid": "signing-key-1"},
    )
    authenticator.authenticate(token, expected_nonce=nonce)
    assert len(calls) == 2
