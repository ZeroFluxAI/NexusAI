"""Encrypted immutable request-payload blobs bound to durable job digests."""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Mapping

from nexusai.core.digests import canonical_json_bytes, sha256_digest
from nexusai.core.encrypted_sqlite import DatabaseKeyProvider
from nexusai.evidence.encrypted_file_store import EncryptedFileBlobStore


class EncryptedJobRequestStore:
    """Store sensitive targets/parameters outside the job metadata database."""

    def __init__(
        self,
        root: str | Path,
        *,
        encryption_key: bytes | None = None,
        key_provider: DatabaseKeyProvider | None = None,
        key_id: str | None = None,
        max_request_bytes: int = 1_048_576,
    ) -> None:
        if type(max_request_bytes) is not int or not 1024 <= max_request_bytes <= 1_048_576:
            raise ValueError("max_request_bytes must be between 1 KiB and 1 MiB.")
        if key_provider is None:
            if key_id is not None:
                raise ValueError("key_id requires a configured key_provider.")
            if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
                raise ValueError("Encrypted job requests require an exact 32-byte key.")
        else:
            if encryption_key is not None:
                raise ValueError("Specify either encryption_key or key_provider, not both.")
            if not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128:
                raise ValueError("A bounded key_id is required with key_provider.")
            try:
                encryption_key = key_provider.get_key(key_id)
            except Exception:
                raise RuntimeError("Deployment key provider could not resolve the job request key.") from None
            if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
                raise RuntimeError("Deployment key provider returned invalid job request key material.")
        self._max_request_bytes = max_request_bytes
        self._blobs = EncryptedFileBlobStore(
            root, encryption_key, max_bytes=max_request_bytes + 4096,
        )

    @staticmethod
    def _job_id(value: str) -> str:
        try:
            return str(uuid.UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("job_id must be a valid UUID.") from exc

    @staticmethod
    def _digest(value: str) -> str:
        if not isinstance(value, str) or len(value) != 64:
            raise ValueError("request_digest must be a SHA-256 hex digest.")
        try:
            int(value, 16)
        except ValueError as exc:
            raise ValueError("request_digest is malformed.") from exc
        return value.lower()

    def put(
        self,
        job_id: str,
        request_payload: Mapping[str, object],
        *,
        request_digest: str,
    ) -> str:
        job_id = self._job_id(job_id)
        digest = self._digest(request_digest)
        if not isinstance(request_payload, Mapping):
            raise TypeError("request_payload must be a mapping.")
        payload = dict(request_payload)
        if sha256_digest(payload) != digest:
            raise ValueError("Request payload does not match the authorized request digest.")
        envelope = {
            "job_id": job_id,
            "request_digest": digest,
            "request": payload,
        }
        encoded = canonical_json_bytes(envelope)
        if len(encoded) > self._max_request_bytes:
            raise ValueError("Encrypted job request exceeds the configured payload limit.")
        return self._blobs.put(encoded, media_type="application/json")

    def get(
        self,
        job_id: str,
        request_ref: str,
        *,
        expected_digest: str,
    ) -> dict[str, object]:
        job_id = self._job_id(job_id)
        digest = self._digest(expected_digest)
        raw = self._blobs.get(request_ref)
        if len(raw) > self._max_request_bytes:
            raise ValueError("Encrypted job request exceeds the configured payload limit.")
        try:
            envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=self._reject_duplicates,
                                  parse_constant=self._reject_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            raise ValueError("Encrypted job request is malformed.") from None
        if (
            not isinstance(envelope, dict)
            or set(envelope) != {"job_id", "request_digest", "request"}
            or envelope["job_id"] != job_id
            or envelope["request_digest"] != digest
            or not isinstance(envelope["request"], dict)
            or sha256_digest(envelope["request"]) != digest
        ):
            raise ValueError("Encrypted job request does not match durable job authorization.")
        return envelope["request"]

    @staticmethod
    def _reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate request payload key.")
            result[key] = value
        return result

    @staticmethod
    def _reject_constant(_value):
        raise ValueError("Non-standard JSON constant.")

    def reencrypt_to(
        self, destination_root: str | Path, new_key: bytes,
    ) -> "EncryptedJobRequestStore":
        """Stage a complete key rotation while preserving all durable blob refs."""
        rotated_blobs = self._blobs.reencrypt_to(destination_root, new_key)
        rotated = object.__new__(EncryptedJobRequestStore)
        rotated._max_request_bytes = self._max_request_bytes
        rotated._blobs = rotated_blobs
        return rotated

    def delete(self, request_ref: str) -> None:
        self._blobs.delete(request_ref)
