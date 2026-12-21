"""One-time OIDC authorization-code transactions with PKCE S256.

The deployment supplies the HTTPS token-endpoint exchange callback and the
session layer. This module owns state/nonce/PKCE generation, exact redirect-URI
pinning, bounded pending transactions, and one-time callback consumption. Its
default transaction store is process-local; multi-process deployments must use
a shared, protected transaction store before exposing multiple web workers.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit, urlunsplit

from nexusai.engagements.oidc import OIDCAuthenticator
from nexusai.engagements.oidc_transactions import OIDCTransaction, OIDCTransactionStore


class OIDCFlowError(ValueError):
    """Raised when an authorization-code transaction cannot be completed."""


@dataclass(frozen=True, slots=True)
class OIDCAuthorizationRequest:
    authorization_url: str = field(repr=False)
    state: str = field(repr=False)
    expires_at: int


@dataclass(frozen=True, slots=True)
class _PendingTransaction:
    state: str = field(repr=False)
    nonce: str = field(repr=False)
    code_verifier: str = field(repr=False)
    redirect_uri: str = field(repr=False)
    expires_at: float
    browser_binding: str = field(default="", repr=False)


class OIDCAuthorizationFlow:
    """Build and consume bounded one-time OIDC authorization-code transactions.

    The code_exchange callback must POST the code and PKCE verifier to the
    configured issuer's HTTPS token endpoint, validate TLS, reject redirects,
    bound the response, and return only the ID-token string. Access and refresh
    tokens are neither requested nor retained by this flow manager.
    """

    def __init__(
        self,
        authenticator: OIDCAuthenticator,
        *,
        authorization_endpoint: str,
        client_id: str,
        redirect_uri: str,
        allowed_redirect_uris: frozenset[str],
        code_exchange: Callable[[str, str, str], str],
        transaction_ttl_seconds: int = 300,
        max_pending_transactions: int = 1024,
        clock: Callable[[], float] = time.time,
        transaction_store: OIDCTransactionStore | None = None,
    ) -> None:
        if not callable(getattr(authenticator, "authenticate", None)):
            raise TypeError("authenticator must provide an authenticate method.")
        if not callable(code_exchange):
            raise TypeError("code_exchange must be callable.")
        if not isinstance(client_id, str) or not client_id or len(client_id) > 512:
            raise ValueError("client_id must be a bounded non-empty string.")
        if any(ord(char) < 33 for char in client_id):
            raise ValueError("client_id must not contain whitespace or control characters.")
        self._validate_https_url(authorization_endpoint, "authorization_endpoint")
        if (
            not isinstance(allowed_redirect_uris, frozenset)
            or not 1 <= len(allowed_redirect_uris) <= 100
        ):
            raise ValueError("allowed_redirect_uris must contain between 1 and 100 entries.")
        for candidate in allowed_redirect_uris:
            self._validate_https_url(candidate, "allowed redirect URI", allow_query=True)
        if redirect_uri not in allowed_redirect_uris:
            raise ValueError("redirect_uri must exactly match an allowlisted redirect URI.")
        if type(transaction_ttl_seconds) is not int or not 60 <= transaction_ttl_seconds <= 600:
            raise ValueError("transaction_ttl_seconds must be between 60 and 600.")
        if type(max_pending_transactions) is not int or not 1 <= max_pending_transactions <= 10_000:
            raise ValueError("max_pending_transactions must be between 1 and 10000.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._authenticator = authenticator
        self._authorization_endpoint = authorization_endpoint
        self._client_id = client_id
        self._redirect_uri = redirect_uri
        self._code_exchange = code_exchange
        self._ttl = transaction_ttl_seconds
        self._max_pending = max_pending_transactions
        if transaction_store is not None and not callable(getattr(transaction_store, "put", None)):
            raise TypeError("transaction_store must provide put and consume methods.")
        if transaction_store is not None and not callable(getattr(transaction_store, "consume", None)):
            raise TypeError("transaction_store must provide put and consume methods.")
        self._transaction_store = transaction_store
        self._clock = clock
        self._lock = threading.RLock()
        self._pending: dict[bytes, _PendingTransaction] = {}

    @staticmethod
    def _validate_https_url(value: object, field_name: str, *, allow_query: bool = False) -> None:
        if not isinstance(value, str) or not value or len(value) > 2048 or value != value.strip():
            raise ValueError(f"{field_name} must be a bounded HTTPS URL.")
        try:
            parsed = urlsplit(value)
            parsed.port
        except ValueError as exc:
            raise ValueError(f"{field_name} is malformed.") from exc
        if (
            parsed.scheme != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.fragment or (parsed.query and not allow_query)
            or any(ord(char) < 33 for char in value)
        ):
            raise ValueError(f"{field_name} must be HTTPS without credentials or a fragment.")

    def _prune_locked(self, now: float) -> None:
        expired = [key for key, transaction in self._pending.items() if transaction.expires_at <= now]
        for key in expired:
            self._pending.pop(key, None)

    def begin(self, *, browser_binding: str = "") -> OIDCAuthorizationRequest:
        """Create an authorization URL containing state, nonce, and PKCE S256."""
        if (
            not isinstance(browser_binding, str)
            or (browser_binding and (
                not 43 <= len(browser_binding) <= 256
                or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for char in browser_binding)
            ))
        ):
            raise OIDCFlowError("OIDC browser binding is invalid.")
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        now = self._clock()
        expires_at = now + self._ttl
        key = hashlib.sha256(state.encode("ascii")).digest()

        transaction = OIDCTransaction(
            state=state, nonce=nonce, code_verifier=verifier,
            redirect_uri=self._redirect_uri, expires_at=expires_at,
            browser_binding=browser_binding,
        )
        if self._transaction_store is not None:
            try:
                self._transaction_store.put(transaction)
            except Exception:
                raise OIDCFlowError("OIDC authorization could not be started.") from None
        else:
            with self._lock:
                self._prune_locked(now)
                if len(self._pending) >= self._max_pending:
                    raise OIDCFlowError("Too many pending OIDC authorization transactions.")
                if key in self._pending:
                    raise OIDCFlowError("Could not allocate a unique OIDC transaction.")
                self._pending[key] = _PendingTransaction(
                    state=state, nonce=nonce, code_verifier=verifier,
                    redirect_uri=self._redirect_uri, expires_at=expires_at,
                    browser_binding=browser_binding,
                )

        parsed = urlsplit(self._authorization_endpoint)
        parameters = urlencode({
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": self._redirect_uri,
            "scope": "openid",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        authorization_url = urlunsplit((
            parsed.scheme, parsed.netloc, parsed.path, parameters, "",
        ))
        return OIDCAuthorizationRequest(
            authorization_url=authorization_url,
            state=state,
            expires_at=int(expires_at),
        )

    def complete(self, *, state: str, code: str, browser_binding: str = ""):
        """Consume state once, exchange the code, then verify the ID token nonce."""
        if (
            not isinstance(state, str) or not 32 <= len(state) <= 256
            or any(ord(char) < 33 for char in state)
        ):
            raise OIDCFlowError("OIDC state is missing or invalid.")
        if (
            not isinstance(code, str) or not code or len(code) > 4096
            or any(ord(char) < 33 for char in code)
        ):
            raise OIDCFlowError("OIDC authorization code is missing or invalid.")

        if (
            not isinstance(browser_binding, str)
            or (browser_binding and (
                not 43 <= len(browser_binding) <= 256
                or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for char in browser_binding)
            ))
        ):
            raise OIDCFlowError("OIDC browser binding is invalid.")

        key = hashlib.sha256(state.encode("utf-8")).digest()
        now = self._clock()
        if self._transaction_store is not None:
            try:
                transaction = self._transaction_store.consume(state, browser_binding=browser_binding)
            except Exception:
                raise OIDCFlowError("OIDC authorization could not be completed.") from None
            if transaction is None:
                raise OIDCFlowError("OIDC state is unknown, expired, or already consumed.")
        else:
            with self._lock:
                self._prune_locked(now)
                transaction = self._pending.get(key)
                if (
                    transaction is None or not hmac.compare_digest(transaction.state, state)
                    or not hmac.compare_digest(transaction.browser_binding, browser_binding)
                ):
                    raise OIDCFlowError("OIDC state is unknown, expired, or already consumed.")
                del self._pending[key]

        try:
            id_token = self._code_exchange(
                code, transaction.code_verifier, transaction.redirect_uri,
            )
            if not isinstance(id_token, str) or not id_token or len(id_token) > 16_384:
                raise ValueError("invalid ID token response")
            return self._authenticator.authenticate(
                id_token, expected_nonce=transaction.nonce,
            )
        except Exception:
            # Never echo authorization codes, verifier, token, claims, or
            # provider transport errors to the caller.
            raise OIDCFlowError("OIDC authorization could not be completed.") from None

    @property
    def pending_count(self) -> int:
        with self._lock:
            self._prune_locked(self._clock())
            return len(self._pending)
