from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from nexusai.core.models import ResourceBudget, RiskLevel
from nexusai.orchestrator.service import JobCoordinator
from nexusai.runtime.adapter_factory import WorkerAdapterProfile, build_worker_launch_spec
from nexusai.runtime.contracts import (
    EgressDestination, NetworkEgressPolicy, WorkerLimits,
)
from nexusai.runtime.dispatch_gate import DispatchAuthorization


class StubCoordinator(JobCoordinator):
    def __init__(self, authorization):
        self.authorization = authorization

    def dispatch_authorization(self, job_id):
        assert job_id == self.authorization.job_id
        return self.authorization


def make_authorization():
    return DispatchAuthorization(
        job_id=str(uuid4()), engagement_id=str(uuid4()),
        capability_id="network.nmap", adapter_id="adapter.nmap",
        adapter_version="1.0.0", capability_version="1",
        risk_level=RiskLevel.HIGH, approved_addresses=(),
        request_digest="a" * 64, budget=ResourceBudget(
            timeout_seconds=60, max_operations=100,
            max_output_bytes=2 * 1024 * 1024, max_concurrency=1,
        ),
        policy_decision_id=str(uuid4()), policy_version="policy-v1",
        policy_expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        approval_id=str(uuid4()),
    )


def make_profile(**overrides):
    values = {
        "tool_id": "nmap", "adapter_id": "adapter.nmap",
        "adapter_version": "1.0.0", "capability_id": "network.nmap",
        "capability_version": "1", "image_digest": "sha256:" + "b" * 64,
        "limits": WorkerLimits(
            timeout_seconds=30, memory_bytes=512 * 1024 * 1024,
            cpu_millicores=1000, process_count=16,
            file_size_bytes=10 * 1024 * 1024, output_bytes=1024 * 1024,
        ),
        "network_policy_resolver": lambda authorization, parameters: NetworkEgressPolicy(),
        "mount_resolver": lambda authorization, parameters: (),
    }
    values.update(overrides)
    return WorkerAdapterProfile(**values)


def test_executable_adapter_builds_only_authorized_worker_launch_spec():
    authorization = make_authorization()
    spec = build_worker_launch_spec(
        StubCoordinator(authorization), job_id=authorization.job_id,
        profile=make_profile(), parameters={"target": "example.com", "ports": "80,443"},
    )
    assert spec.job_id == authorization.job_id
    assert spec.argv[0] == "/usr/bin/nmap"
    assert "-p" in spec.argv and "80,443" in spec.argv
    assert spec.network.allowed_destinations == ()
    assert spec.image_digest == "sha256:" + "b" * 64


def test_adapter_factory_rejects_profile_mismatch_and_unapproved_egress():
    authorization = make_authorization()
    with pytest.raises(ValueError, match="does not match"):
        build_worker_launch_spec(
            StubCoordinator(authorization), job_id=authorization.job_id,
            profile=make_profile(adapter_version="9.9.9"),
            parameters={"target": "example.com"},
        )
    profile = make_profile(network_policy_resolver=lambda auth, params: NetworkEgressPolicy(
        allowed_destinations=(EgressDestination("8.8.8.8", (443,)),),
    ))
    with pytest.raises(ValueError, match="exceeds durable policy"):
        build_worker_launch_spec(
            StubCoordinator(authorization), job_id=authorization.job_id,
            profile=profile, parameters={"target": "example.com"},
        )


def test_adapter_factory_rejects_unsafe_target_before_worker_spec_creation():
    authorization = make_authorization()
    with pytest.raises(ValueError, match="metadata"):
        build_worker_launch_spec(
            StubCoordinator(authorization), job_id=authorization.job_id,
            profile=make_profile(), parameters={"target": "169.254.169.254"},
        )
