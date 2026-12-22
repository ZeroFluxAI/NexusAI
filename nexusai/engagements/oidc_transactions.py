"""SQLCipher-backed, cross-process OIDC authorization transactions."""
from __future__ import annotations

import hashlib
import math
import time
from urllib.parse import urlsplit
from dataclasses import dataclass, field
from pathlib import Path
from threading import RLock

from nexusai.core.encrypted_sqlite import (
    DatabaseKeyProvider, connect_database, connect_database_with_provider,
)
from nexusai.core.sqlite_security import prepare_private_sqlite_path


@dataclass(frozen=True, slots=True)
class OIDCTransaction:
    state: str = field(repr=False)
    nonce: str = field(repr=False)
    code_verifier: str = field(repr=False)
    redirect_uri: str = field(repr=False)
    expires_at: float
    browser_binding: str = field(default="", repr=False)


class OIDCTransactionStore:
    """One-time transactions stored encrypted; consume is atomic across processes."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        encryption_key: bytes | None = None,
        key_provider: DatabaseKeyProvider | None = None,
        key_id: str | None = None,
        clock=time.time,
        max_pending_transactions: int = 10_000,
    ) -> None:
        if key_provider is None:
            if key_id is not None or not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
                raise ValueError("OIDC transaction store requires a 32-byte key or key-provider/key-ID pair.")
        elif encryption_key is not None or not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("Specify only key_provider and a non-empty key_id.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        if type(max_pending_transactions) is not int or not 1 <= max_pending_transactions <= 100_000:
            raise ValueError("max_pending_transactions must be between 1 and 100000.")
        path = str(database_path)
        if not path:
            raise ValueError("database_path must not be empty.")
        if path != ":memory:":
            expanded = Path(path).expanduser()
            expanded.parent.mkdir(parents=True, exist_ok=True)
            path = prepare_private_sqlite_path(expanded, encrypted=True)
        if key_provider is None:
            self._db = connect_database(path, encryption_key=encryption_key, timeout=5, check_same_thread=False)
        else:
            self._db = connect_database_with_provider(
                path, key_provider=key_provider, key_id=key_id, timeout=5, check_same_thread=False,
            )
        self._clock = clock
        self._max_pending = max_pending_transactions
        self._lock = RLock()
        with self._lock:
            self._db.execute("PRAGMA busy_timeout=5000")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA trusted_schema=OFF")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("""
                CREATE TABLE IF NOT EXISTS oidc_transactions (
                    state_hash BLOB PRIMARY KEY CHECK(length(state_hash)=32),
                    nonce TEXT NOT NULL CHECK(length(nonce) BETWEEN 32 AND 256),
                    code_verifier TEXT NOT NULL CHECK(length(code_verifier) BETWEEN 43 AND 128),
                    redirect_uri TEXT NOT NULL CHECK(length(redirect_uri) BETWEEN 1 AND 2048),
                    expires_at REAL NOT NULL,
                    browser_binding_hash BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000' CHECK(length(browser_binding_hash)=32)
                )
            """)
            columns = {row["name"] for row in self._db.execute("PRAGMA table_info(oidc_transactions)")}
            if "browser_binding_hash" not in columns:
                self._db.execute("ALTER TABLE oidc_transactions ADD COLUMN browser_binding_hash BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000'")
            self._db.execute("CREATE INDEX IF NOT EXISTS idx_oidc_transactions_expiry ON oidc_transactions(expires_at)")

    @staticmethod
    def _state_hash(state: str) -> bytes:
        return hashlib.sha256(state.encode("utf-8")).digest()

    def put(self, transaction: OIDCTransaction) -> None:
        if not isinstance(transaction, OIDCTransaction):
            raise TypeError("transaction must be OIDCTransaction.")
        strings = (
            transaction.state, transaction.nonce, transaction.code_verifier,
            transaction.redirect_uri, transaction.browser_binding,
        )
        if any(not isinstance(value, str) for value in strings):
            raise ValueError("OIDC transaction fields must be strings.")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        if (
            not 32 <= len(transaction.state) <= 256
            or any(char not in alphabet for char in transaction.state)
            or not 32 <= len(transaction.nonce) <= 256
            or any(char not in alphabet for char in transaction.nonce)
            or not 43 <= len(transaction.code_verifier) <= 128
            or any(char not in alphabet for char in transaction.code_verifier)
            or not 1 <= len(transaction.redirect_uri) <= 2048
            or not transaction.redirect_uri.startswith("https://")
            or (transaction.browser_binding and (
                not 43 <= len(transaction.browser_binding) <= 256
                or any(char not in alphabet for char in transaction.browser_binding)
            ))
            or type(transaction.expires_at) not in (int, float)
            or not math.isfinite(transaction.expires_at)
        ):
            raise ValueError("OIDC transaction fields are outside their bounds.")
        parsed_redirect = urlsplit(transaction.redirect_uri)
        try:
            parsed_redirect.port
        except ValueError as exc:
            raise ValueError("OIDC transaction redirect URI has an invalid port.") from exc
        if (
            parsed_redirect.scheme != "https" or not parsed_redirect.hostname
            or parsed_redirect.username is not None or parsed_redirect.password is not None
            or parsed_redirect.fragment
        ):
            raise ValueError("OIDC transaction redirect URI must be HTTPS and credential-free.")
        now = self._clock()
        if transaction.expires_at <= now:
            raise ValueError("OIDC transaction must expire in the future.")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("DELETE FROM oidc_transactions WHERE expires_at<=?", (now,))
                count = self._db.execute("SELECT count(*) FROM oidc_transactions").fetchone()[0]
                if count >= self._max_pending:
                    raise ValueError("OIDC pending transaction capacity has been reached.")
                self._db.execute(
                    """INSERT INTO oidc_transactions
                       (state_hash,nonce,code_verifier,redirect_uri,expires_at,browser_binding_hash)
                       VALUES (?,?,?,?,?,?)""",
                    (self._state_hash(transaction.state), transaction.nonce,
                     transaction.code_verifier, transaction.redirect_uri, transaction.expires_at,
                     self._state_hash(transaction.browser_binding)),
                )
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def consume(self, state: str, *, browser_binding: str = "") -> OIDCTransaction | None:
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        if (
            not isinstance(state, str) or not 32 <= len(state) <= 256
            or any(char not in alphabet for char in state)
            or not isinstance(browser_binding, str)
            or (browser_binding and (
                not 43 <= len(browser_binding) <= 256
                or any(char not in alphabet for char in browser_binding)
            ))
        ):
            return None
        digest = self._state_hash(state)
        now = self._clock()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    """SELECT nonce,code_verifier,redirect_uri,expires_at
                       FROM oidc_transactions
                       WHERE state_hash=? AND expires_at>? AND browser_binding_hash=?""",
                    (digest, now, self._state_hash(browser_binding)),
                ).fetchone()
                if row is not None:
                    self._db.execute("DELETE FROM oidc_transactions WHERE state_hash=?", (digest,))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        if row is None:
            return None
        return OIDCTransaction(state, row["nonce"], row["code_verifier"], row["redirect_uri"], row["expires_at"], browser_binding)

    def cleanup_expired(self) -> int:
        with self._lock:
            cursor = self._db.execute("DELETE FROM oidc_transactions WHERE expires_at<=?", (self._clock(),))
        return cursor.rowcount

    def close(self) -> None:
        with self._lock:
            self._db.close()
