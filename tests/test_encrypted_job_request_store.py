import uuid

import pytest

from nexusai.orchestrator.request_store import EncryptedJobRequestStore


def test_encrypted_request_store_binds_job_and_request_digest(tmp_path):
    store = EncryptedJobRequestStore(
        tmp_path / "requests", encryption_key=b"R" * 32,
    )
    job_id = str(uuid.uuid4())
    payload = {
        "engagement_id": str(uuid.uuid4()),
        "actor": "operator-1",
        "actor_role": "operator",
        "actor_authenticated": True,
        "engagement_active": True,
        "capability_id": "asset.inventory",
        "adapter_id": "adapter.inventory",
        "adapter_version": "1.0.0",
        "capability_version": "1",
        "side_effects": [],
        "risk_level": "read_only",
        "targets": ["8.8.8.8"],
        "operations": ["inventory"],
        "parameters": {"api_token": "must-remain-encrypted"},
        "budget": {
            "timeout_seconds": 30, "max_operations": 10,
            "max_output_bytes": 4096, "max_concurrency": 1,
        },
    }
    from nexusai.core.digests import sha256_digest

    digest = sha256_digest(payload)
    request_ref = store.put(job_id, payload, request_digest=digest)
    blob = next((tmp_path / "requests").glob("*.blob")).read_bytes()
    assert b"must-remain-encrypted" not in blob
    assert store.get(job_id, request_ref, expected_digest=digest) == payload

    with pytest.raises(ValueError, match="does not match"):
        store.get(str(uuid.uuid4()), request_ref, expected_digest=digest)
    with pytest.raises(ValueError, match="does not match"):
        store.get(job_id, request_ref, expected_digest="f" * 64)

    store.delete(request_ref)
    with pytest.raises(KeyError):
        store.get(job_id, request_ref, expected_digest=digest)


def test_encrypted_request_store_rejects_payload_digest_mismatch(tmp_path):
    store = EncryptedJobRequestStore(
        tmp_path / "requests", encryption_key=b"S" * 32,
    )
    with pytest.raises(ValueError, match="does not match"):
        store.put(
            str(uuid.uuid4()), {"targets": ["attacker.example"]},
            request_digest="a" * 64,
        )


def test_job_request_store_supports_vault_key_and_staged_rotation(tmp_path):
    from nexusai.core.encrypted_sqlite import CallbackKeyProvider
    from nexusai.core.digests import sha256_digest

    payload = {
        "engagement_id": str(uuid.uuid4()), "actor": "operator",
        "actor_role": "operator", "actor_authenticated": True,
        "engagement_active": True, "capability_id": "asset.inventory",
        "adapter_id": "adapter.inventory", "adapter_version": "1.0.0",
        "capability_version": "1", "side_effects": [], "risk_level": "read_only",
        "targets": ["8.8.8.8"], "operations": ["inventory"],
        "parameters": {}, "budget": {
            "timeout_seconds": 30, "max_operations": 10,
            "max_output_bytes": 4096, "max_concurrency": 1,
        },
    }
    digest = sha256_digest(payload)
    job_id = str(uuid.uuid4())
    provider = CallbackKeyProvider(lambda key_id: b"K" * 32 if key_id == "request-v1" else b"X" * 32)
    store = EncryptedJobRequestStore(
        tmp_path / "source", key_provider=provider, key_id="request-v1",
    )
    reference = store.put(job_id, payload, request_digest=digest)
    rotated = store.reencrypt_to(tmp_path / "rotated", b"N" * 32)
    assert rotated.get(job_id, reference, expected_digest=digest) == payload
    assert store.get(job_id, reference, expected_digest=digest) == payload
