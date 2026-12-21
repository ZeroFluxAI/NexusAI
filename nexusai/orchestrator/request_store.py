"""Encrypted immutable request-payload blobs bound to durable job digests."""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Mapping

from nexusai.core.digests import canonical_json_bytes, sha256_digest
from nexusai.evidence.encrypted_file_store import EncryptedFileBlobStore


class EncryptedJobRequestStore:
    """Store sensitive targets/parameters outside the job metadata database."""

    def __init__(
        self,
        root: str | Path,
        *,
        encryption_key: bytes,
        max_request_bytes: int = 1_048_576,
    ) -> None:
        if type(max_request_bytes) is not int or not 1024 <= max_request_bytes <= 1_048_576:
            raise ValueError("max_request_bytes must be between 1 KiB and 1 MiB.")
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

    def delete(self, request_ref: str) -> None:
        self._blobs.delete(request_ref)
