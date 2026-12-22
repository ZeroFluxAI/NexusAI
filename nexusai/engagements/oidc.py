"""Strict OIDC ID-token verification against deployment-supplied JWKS.

No discovery/JWKS network client is bundled. The deployment supplies a TLS-
verified, issuer-pinned JWKS callback and an authorization-request nonce.
"""
from __future__ import annotations

import base64
import hmac
import json
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

from nexusai.engagements.service import AuthenticatedPrincipal, _principal_from_verified_identity


class OIDCAuthenticationError(ValueError):
    """Raised for any invalid or unverifiable OIDC ID token."""


def _reject_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JWT JSON key.")
        result[key] = value
    return result


def _reject_nonstandard_json_constant(_value):
    raise ValueError("Non-standard JWT JSON constant.")


def _strict_jwt_json_segments(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3 or any(not part for part in parts):
        raise ValueError("JWT must have three non-empty compact segments.")
    decoded = []
    for segment in parts[:2]:
        if any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for char in segment):
            raise ValueError("JWT segments must use unpadded base64url encoding.")
        padded = segment + "=" * (-len(segment) % 4)
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_nonstandard_json_constant,
        )
        if not isinstance(value, dict):
            raise ValueError("JWT header and claims must be JSON objects.")
        decoded.append(value)
    return {"header": decoded[0], "claims": decoded[1]}


class OIDCAuthenticator:
    """Verify OIDC ID tokens; never trust caller-supplied identity/role claims."""

    _ALGORITHMS = frozenset({"RS256", "ES256", "EdDSA"})

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        jwks_provider: Callable[[], Mapping[str, Any]],
        allowed_acr: frozenset[str] | None = None,
        required_amr: frozenset[str] = frozenset(),
        max_token_age_seconds: int = 3600,
        clock_skew_seconds: int = 30,
        jwks_cache_ttl_seconds: int = 300,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        for name, value in (("issuer", issuer), ("client_id", client_id)):
            if not isinstance(value, str) or not value or len(value) > 512 or value != value.strip():
                raise ValueError(f"{name} must be a bounded non-empty string.")
        parsed_issuer = urlsplit(issuer)
        try:
            parsed_issuer.port
        except ValueError as exc:
            raise ValueError("OIDC issuer port is invalid.") from exc
        if (
            parsed_issuer.scheme != "https" or not parsed_issuer.hostname
            or parsed_issuer.username is not None or parsed_issuer.password is not None
            or parsed_issuer.query or parsed_issuer.fragment
            or any(ord(char) < 33 for char in issuer)
        ):
            raise ValueError("OIDC issuer must be a valid HTTPS URL without credentials, query or fragment.")
        if not callable(jwks_provider):
            raise TypeError("jwks_provider must be callable.")
        if allowed_acr is not None and (
            not isinstance(allowed_acr, frozenset)
            or any(not isinstance(item, str) or not item or len(item) > 256 for item in allowed_acr)
        ):
            raise ValueError("allowed_acr must be a frozenset of bounded strings.")
        if not isinstance(required_amr, frozenset) or any(
            not isinstance(item, str) or not item or len(item) > 64 for item in required_amr
        ):
            raise ValueError("required_amr must be a frozenset of bounded strings.")
        if type(max_token_age_seconds) is not int or not 60 <= max_token_age_seconds <= 86400:
            raise ValueError("max_token_age_seconds must be between 60 and 86400.")
        if type(clock_skew_seconds) is not int or not 0 <= clock_skew_seconds <= 60:
            raise ValueError("clock_skew_seconds must be between 0 and 60.")
        if type(jwks_cache_ttl_seconds) is not int or not 1 <= jwks_cache_ttl_seconds <= 3600:
            raise ValueError("jwks_cache_ttl_seconds must be between 1 and 3600.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        self._issuer = issuer
        self._client_id = client_id
        self._jwks_provider = jwks_provider
        self._allowed_acr = allowed_acr
        self._required_amr = required_amr
        self._max_age = max_token_age_seconds
        self._leeway = clock_skew_seconds
        self._jwks_cache_ttl = jwks_cache_ttl_seconds
        self._clock = clock
        self._jwks_lock = threading.RLock()
        self._jwks_cache = None
        self._jwks_cached_at = 0.0
        self._jwks_last_forced_refresh = float("-inf")

    def _get_jwks(self, *, force_refresh: bool = False) -> Mapping[str, Any]:
        now = self._clock()
        with self._jwks_lock:
            cache_fresh = (
                self._jwks_cache is not None
                and now - self._jwks_cached_at < self._jwks_cache_ttl
            )
            if cache_fresh and not force_refresh:
                return self._jwks_cache
            if (
                force_refresh and cache_fresh
                and now - self._jwks_last_forced_refresh < 30
            ):
                return self._jwks_cache
            try:
                response = self._jwks_provider()
            except Exception:
                raise OIDCAuthenticationError("Issuer signing keys are temporarily unavailable.") from None
            if not isinstance(response, Mapping) or not isinstance(response.get("keys"), list):
                raise OIDCAuthenticationError("Issuer JWKS response is invalid.")
            keys = response["keys"]
            if not 1 <= len(keys) <= 50 or any(not isinstance(item, Mapping) for item in keys):
                raise OIDCAuthenticationError("Issuer JWKS key count or shape is invalid.")
            snapshot = {"keys": [dict(item) for item in keys]}
            self._jwks_cache = snapshot
            self._jwks_cached_at = now
            if force_refresh:
                self._jwks_last_forced_refresh = now
            return snapshot

    @staticmethod
    def _select_jwks_key(
        jwks: Mapping[str, Any], *, kid: str, algorithm: str,
    ) -> Mapping[str, Any] | None:
        keys = jwks["keys"]
        seen: set[str] = set()
        selected = None
        for item in keys:
            key_id = item.get("kid")
            if not isinstance(key_id, str) or not key_id or len(key_id) > 256 or key_id in seen:
                raise OIDCAuthenticationError("Issuer JWKS contains missing or duplicate key IDs.")
            seen.add(key_id)
            if any(name in item for name in ("d", "p", "q", "dp", "dq", "qi", "oth", "k")):
                raise OIDCAuthenticationError("Issuer JWKS must contain public verification keys only.")
            if item.get("use") not in (None, "sig"):
                continue
            operations = item.get("key_ops")
            if operations is not None and (
                not isinstance(operations, list) or set(operations) != {"verify"}
            ):
                continue
            if item.get("alg") not in (None, algorithm):
                continue
            if key_id == kid:
                selected = item
        return selected

    def authenticate(self, token: str, *, expected_nonce: str) -> AuthenticatedPrincipal:
        if not isinstance(token, str) or not token or len(token) > 16_384:
            raise OIDCAuthenticationError("OIDC token is missing or exceeds the 16 KiB limit.")
        if not isinstance(expected_nonce, str) or not 16 <= len(expected_nonce) <= 256:
            raise OIDCAuthenticationError("Expected OIDC nonce is missing or invalid.")
        try:
            import jwt
            from jwt import PyJWK
            strict_segments = _strict_jwt_json_segments(token)
            header = jwt.get_unverified_header(token)
            if header != strict_segments["header"]:
                raise OIDCAuthenticationError("OIDC token header is ambiguous.")
            if set(header) - {"alg", "kid", "typ"}:
                raise OIDCAuthenticationError("OIDC token contains unsupported header parameters.")
            algorithm = header.get("alg")
            kid = header.get("kid")
            if (
                algorithm not in self._ALGORITHMS
                or not isinstance(kid, str) or not kid or len(kid) > 256
                or header.get("crit") or header.get("jku") or header.get("x5u")
                or header.get("typ", "JWT") != "JWT"
            ):
                raise OIDCAuthenticationError("OIDC token header is not permitted.")

            jwks = self._get_jwks()
            selected = self._select_jwks_key(jwks, kid=kid, algorithm=algorithm)
            if selected is None:
                jwks = self._get_jwks(force_refresh=True)
                selected = self._select_jwks_key(jwks, kid=kid, algorithm=algorithm)
            if selected is None:
                raise OIDCAuthenticationError("OIDC signing key ID is not present in the trusted JWKS.")
            expected_key = {
                "RS256": ("RSA", None),
                "ES256": ("EC", "P-256"),
                "EdDSA": ("OKP", "Ed25519"),
            }[algorithm]
            if selected.get("kty") != expected_key[0] or (
                expected_key[1] is not None and selected.get("crv") != expected_key[1]
            ):
                raise OIDCAuthenticationError("OIDC signing key type or curve does not match its algorithm.")
            signing_key = PyJWK.from_dict(selected, algorithm=algorithm).key
            if algorithm == "RS256" and getattr(signing_key, "key_size", 0) < 2048:
                raise OIDCAuthenticationError("OIDC RSA signing keys must be at least 2048 bits.")
            claims = jwt.decode(
                token,
                key=signing_key,
                algorithms=[algorithm],
                issuer=self._issuer,
                audience=self._client_id,
                leeway=self._leeway,
                options={
                    "require": ["exp", "iat", "iss", "aud", "sub", "nonce"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
            nonce = claims.get("nonce")
            if not isinstance(nonce, str) or not hmac.compare_digest(nonce, expected_nonce):
                raise OIDCAuthenticationError("OIDC nonce verification failed.")
            subject = claims.get("sub")
            if (
                not isinstance(subject, str) or not subject or len(subject) > 256
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in subject)
            ):
                raise OIDCAuthenticationError("OIDC subject is invalid.")
            issued_at, expires_at = claims.get("iat"), claims.get("exp")
            if (
                type(issued_at) not in (int, float)
                or type(expires_at) not in (int, float)
                or expires_at <= issued_at
                or expires_at - issued_at > self._max_age + self._leeway
            ):
                raise OIDCAuthenticationError("OIDC token lifetime exceeds the configured maximum.")
            acr = claims.get("acr", "")
            if not isinstance(acr, str) or len(acr) > 256 or any(ord(ch) < 32 for ch in acr):
                raise OIDCAuthenticationError("OIDC authentication context is invalid.")
            if self._allowed_acr is not None and acr not in self._allowed_acr:
                raise OIDCAuthenticationError("OIDC authentication assurance level is not accepted.")
            amr = claims.get("amr", [])
            if not isinstance(amr, list) or len(amr) > 16 or any(not isinstance(x, str) or len(x) > 64 or any(ord(ch) < 32 for ch in x) for x in amr):
                raise OIDCAuthenticationError("OIDC authentication methods are invalid.")
            if not self._required_amr.issubset(set(amr)):
                raise OIDCAuthenticationError("OIDC authentication methods do not meet policy.")
            audiences = claims.get("aud")
            if isinstance(audiences, list) and len(audiences) > 1 and claims.get("azp") != self._client_id:
                raise OIDCAuthenticationError("OIDC authorized party does not match this client.")
            context = "oidc:" + (acr or ",".join(sorted(set(amr))) or "authenticated")
            return _principal_from_verified_identity(
                subject=subject, issuer=self._issuer,
                authentication_context=context,
            )
        except OIDCAuthenticationError:
            raise
        except Exception:
            # Do not include token, claims, JWKS or cryptographic details in
            # the public exception; these may contain secrets or identity data.
            raise OIDCAuthenticationError("OIDC token could not be verified.") from None
