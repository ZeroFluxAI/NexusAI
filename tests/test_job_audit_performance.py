import sqlite3
import uuid

import pytest

from nexusai.core.models import JobStatus, ResourceBudget, RiskLevel
from nexusai.orchestrator.job_store import JobStore
from nexusai.orchestrator.state_machine import InvalidTransition


def create_job(store):
    return store.create_job(
        engagement_id=str(uuid.uuid4()),
        capability_id="capability.test",
        adapter_id="adapter.test",
        adapter_version="1.0.0",
        capability_version="1",
        capability_risk_level=RiskLevel.LOW,
        requested_by="test-actor",
        request_digest="a" * 64,
        budget=ResourceBudget(30, 10, 4096, 1),
    )


def test_job_audit_appends_use_incremental_verification(tmp_path, monkeypatch):
    store = JobStore(tmp_path / "job-audit-cache.db")
    calls = {"count": 0}
    original = store.verify_audit_chain

    def counted_verify():
        calls["count"] += 1
        return original()

    monkeypatch.setattr(store, "verify_audit_chain", counted_verify)
    for _ in range(21):
        create_job(store)
    assert calls["count"] == 1
    assert store.verify_audit_chain()
    store.close()


def test_job_audit_external_tampering_invalidates_incremental_cache(tmp_path):
    path = tmp_path / "job-audit-tamper.db"
    store = JobStore(path)
    job = create_job(store)
    assert store.verify_audit_chain()
    external = sqlite3.connect(path)
    external.execute("UPDATE job_events SET payload_digest=? WHERE sequence=1", ("f" * 64,))
    external.commit()
    external.close()
    with pytest.raises(InvalidTransition, match="audit chain is invalid"):
        store.transition(
            job.job_id, JobStatus.CANCELLED,
            actor="test-actor", reason="test cancellation",
        )
    assert store.get_job(job.job_id).status == JobStatus.QUEUED
    store.close()
