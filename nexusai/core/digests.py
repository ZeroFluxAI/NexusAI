"""Canonical JSON digest helpers for request binding."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize JSON-compatible data deterministically.

    Callers must supply plain JSON-compatible values. Unsupported objects,
    NaN, and Infinity are rejected instead of being silently stringified.
    """
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_digest(value: Any) -> str:
    """Return the lowercase SHA-256 hex digest of canonical JSON data."""
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()
