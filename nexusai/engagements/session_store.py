"""Encrypted, revocable OIDC browser-session metadata.

Raw session and CSRF tokens are returned once and never persisted. The
metadata database is SQLCipher-only: this store fails closed without a
32-byte encryption key. HTTP handlers remain responsible for cookie parsing,
origin checks and enforcing CSRF on state-changing routes.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from threading import RLock

from nexusai.core.encrypted_sqlite import (
    DatabaseKeyProvider, connect_database, connect_database_with_provider,
)
from nexusai.core.sqlite_security import prepare_private_sqlite_path
from nexusai.engagements.service import (
    AuthenticatedPrincipal,
    _is_verified_principal,
    _principal_from_verified_identity,
)


class OIDCSessionError(PermissionError):
    """Raised when a browser session is invalid, expired or revoked."""


@dataclass(frozen=True, slots=True)
class OIDCSessionCredentials:
    session_token: str = field(repr=False)
    csrf_token: str = field(repr=False)
    expires_at: int


class OIDCSessionStore:
    """SQLCipher-backed session metadata with hashed bearer and CSRF tokens."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        encryption_key: bytes | None = None,
        key_provider: DatabaseKeyProvider | None = None,
        key_id: str | None = None,
        clock=time.time,
    ) -> None:
        if key_provider is None:
            if key_id is not None:
                raise ValueError("key_id requires a configured key_provider.")
            if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
                raise ValueError("OIDC session metadata requires an exact 32-byte SQLCipher key.")
        else:
            if encryption_key is not None:
                raise ValueError("Specify either encryption_key or key_provider, not both.")
            if not isinstance(key_id, str) or not key_id.strip():
                raise ValueError("key_id is required with key_provider.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        path = str(database_path)
        if not path:
            raise ValueError("database_path must not be empty.")
        if path != ":memory:":
            expanded = Path(path).expanduser()
            expanded.parent.mkdir(parents=True, exist_ok=True)
            path = prepare_private_sqlite_path(expanded, encrypted=True)
        if key_provider is None:
            self._db = connect_database(
                path, encryption_key=encryption_key, timeout=5, check_same_thread=False,
            )
        else:
            self._db = connect_database_with_provider(
                path, key_provider=key_provider, key_id=key_id,
                timeout=5, check_same_thread=False,
            )
        self._clock = clock
        self._lock = RLock()
        with self._lock:
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA trusted_schema=OFF")
            self._db.execute("PRAGMA busy_timeout=5000")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS oidc_sessions (
                    session_id TEXT PRIMARY KEY,
                    token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
                    csrf_hash TEXT NOT NULL CHECK(length(csrf_hash)=64),
                    subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 256),
                    issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 512),
                    authentication_context TEXT NOT NULL CHECK(length(authentication_context) BETWEEN 1 AND 256),
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_oidc_sessions_expiry
                    ON oidc_sessions(expires_at);
            """)

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    @staticmethod
    def _validate_token(token: object, name: str) -> str:
        if (
            not isinstance(token, str) or not 43 <= len(token) <= 256
            or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for char in token)
        ):
            raise OIDCSessionError(f"{name} is missing or invalid.")
        return token

    def create_session(
        self,
        principal: AuthenticatedPrincipal,
        *,
        ttl_seconds: int = 3600,
    ) -> OIDCSessionCredentials:
        if not _is_verified_principal(principal):
            raise OIDCSessionError("A verified OIDC principal is required.")
        if type(ttl_seconds) is not int or not 60 <= ttl_seconds <= 86_400:
            raise ValueError("ttl_seconds must be between 60 and 86400.")
        session_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        now = int(self._clock())
        expires_at = now + ttl_seconds
        with self._lock:
            self._db.execute(
                """INSERT INTO oidc_sessions
                   (session_id,token_hash,csrf_hash,subject,issuer,authentication_context,created_at,expires_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (
                    str(uuid.uuid4()), self._digest(session_token), self._digest(csrf_token),
                    principal.subject, principal.issuer, principal.authentication_context,
                    now, expires_at,
                ),
            )
        return OIDCSessionCredentials(session_token, csrf_token, expires_at)

    def authenticate(self, session_token: str) -> AuthenticatedPrincipal:
        token = self._validate_token(session_token, "Session token")
        with self._lock:
            row = self._db.execute(
                """SELECT subject,issuer,authentication_context,expires_at,revoked_at
                   FROM oidc_sessions WHERE token_hash=?""",
                (self._digest(token),),
            ).fetchone()
        if row is None or row["revoked_at"] is not None or int(row["expires_at"]) <= int(self._clock()):
            raise OIDCSessionError("Session is invalid, expired or revoked.")
        return _principal_from_verified_identity(
            subject=row["subject"], issuer=row["issuer"],
            authentication_context=row["authentication_context"],
        )

    def verify_csrf(self, session_token: str, csrf_token: str) -> bool:
        token = self._validate_token(session_token, "Session token")
        csrf = self._validate_token(csrf_token, "CSRF token")
        with self._lock:
            row = self._db.execute(
                """SELECT csrf_hash,expires_at,revoked_at FROM oidc_sessions
                   WHERE token_hash=?""",
                (self._digest(token),),
            ).fetchone()
        if (
            row is None or row["revoked_at"] is not None
            or int(row["expires_at"]) <= int(self._clock())
        ):
            return False
        return hmac.compare_digest(row["csrf_hash"], self._digest(csrf))

    def revoke(self, session_token: str) -> bool:
        token = self._validate_token(session_token, "Session token")
        with self._lock:
            cursor = self._db.execute(
                """UPDATE oidc_sessions SET revoked_at=?
                   WHERE token_hash=? AND revoked_at IS NULL""",
                (int(self._clock()), self._digest(token)),
            )
        return cursor.rowcount == 1

    def cleanup_expired(self) -> int:
        with self._lock:
            cursor = self._db.execute(
                "DELETE FROM oidc_sessions WHERE expires_at<=? OR revoked_at IS NOT NULL",
                (int(self._clock()),),
            )
        return cursor.rowcount

    @staticmethod
    def session_cookie_header(credentials: OIDCSessionCredentials, *, max_age: int) -> str:
        if not isinstance(credentials, OIDCSessionCredentials):
            raise TypeError("credentials must be OIDCSessionCredentials.")
        if type(max_age) is not int or not 60 <= max_age <= 86_400:
            raise ValueError("max_age must be between 60 and 86400.")
        OIDCSessionStore._validate_token(credentials.session_token, "Session token")
        return (
            f"__Host-nexusai_session={credentials.session_token}; Path=/; "
            f"Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict"
        )

    @staticmethod
    def csrf_cookie_header(credentials: OIDCSessionCredentials, *, max_age: int) -> str:
        if not isinstance(credentials, OIDCSessionCredentials):
            raise TypeError("credentials must be OIDCSessionCredentials.")
        if type(max_age) is not int or not 60 <= max_age <= 86_400:
            raise ValueError("max_age must be between 60 and 86400.")
        OIDCSessionStore._validate_token(credentials.csrf_token, "CSRF token")
        return (
            f"__Host-nexusai_csrf={credentials.csrf_token}; Path=/; "
            f"Max-Age={max_age}; Secure; SameSite=Strict"
        )

    @staticmethod
    def clear_session_cookie_header() -> str:
        return "__Host-nexusai_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"

    @staticmethod
    def clear_csrf_cookie_header() -> str:
        return "__Host-nexusai_csrf=; Path=/; Max-Age=0; Secure; SameSite=Strict"

    def close(self) -> None:
        with self._lock:
            self._db.close()
