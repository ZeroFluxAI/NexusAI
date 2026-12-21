import uuid

import pytest

from nexusai.core.models import CapabilityDescriptor, JobStatus, ResourceBudget, RiskLevel, ScopeRule
from nexusai.engagements import (
    AuthenticatedPrincipal, EngagementAccessDenied, EngagementConflict,
    EngagementAuthorizationService, EngagementStore,
)
from nexusai.orchestrator import EncryptedJobRequestStore, JobCoordinator, JobStore
from nexusai.runtime.adapter_factory import (
    WorkerAdapterProfile, WorkerAdapterProfileRegistry, dispatch_authorized_job,
)
from nexusai.runtime.contracts import NetworkEgressPolicy, WorkerLimits
from nexusai.runtime.dispatcher import WorkerDispatcher
from nexusai.engagements.service import _principal_from_verified_identity
from nexusai.policy.engine import PolicyEngine, PolicyRequest


def principal(subject, *, authenticated=True):
    if not authenticated:
        return AuthenticatedPrincipal(
            subject=subject, issuer="https://identity.example.test",
            authentication_context="mfa", authenticated=False,
        )
    return _principal_from_verified_identity(
        subject=subject, issuer="https://identity.example.test",
        authentication_context="mfa",
    )


def make_request(engagement_id, *, actor="untrusted-spoof", role="owner"):
    capability = CapabilityDescriptor(
        capability_id="network.scan", adapter_id="nmap", adapter_version="1.0.0",
        name="Network scan", version="1", risk_level=RiskLevel.HIGH,
        side_effects=("network_probe",), input_schema_id="nmap.input",
        output_schema_id="nmap.output", enabled=True,
    )
    return PolicyRequest(
        engagement_id=engagement_id, actor=actor, actor_role=role,
        actor_authenticated=True, capability=capability,
        targets=("8.8.8.8",), operations=("scan",),
        parameters={"ports": "443"},
        budget=ResourceBudget(30, 10, 1024 * 1024, 1),
    )


def setup_services(tmp_path):
    store = EngagementStore(tmp_path / "engagement.sqlite")
    engagement_id = str(uuid.uuid4())
    rules = (ScopeRule(engagement_id, "allow-dns", "allow", "8.8.8.8", ("scan",)),)
    store.create(
        engagement_id=engagement_id, name="Authorized lab", owner="owner-1",
        scope=rules, status="active",
    )
    store.add_member(engagement_id, "operator-1", "operator", actor="owner-1")
    store.add_member(engagement_id, "reviewer-1", "reviewer", actor="owner-1")
    role_caps = {
        "owner": ("network.scan",), "admin": ("network.scan",),
        "operator": ("network.scan",), "reviewer": (), "viewer": (),
    }
    engine = PolicyEngine(
        audit_recorder=store.record_policy_event,
        role_capabilities=role_caps,
    )
    jobs = JobStore(tmp_path / "jobs.sqlite")
    request_store = EncryptedJobRequestStore(
        tmp_path / "encrypted-job-requests", encryption_key=b"J" * 32,
    )
    coordinator = JobCoordinator(engine, jobs, request_store=request_store)
    service = EngagementAuthorizationService(
        store, engine, coordinator, role_capabilities=role_caps,
        trusted_issuers=frozenset({"https://identity.example.test"}),
    )
    return store, engine, jobs, service, engagement_id


def test_membership_role_overrides_untrusted_request_role_and_actor(tmp_path):
    store, _, _, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    bound = service.bind(principal("operator-1"), request)
    assert bound.request.actor == "operator-1"
    assert bound.request.actor_role == "operator"
    assert bound.request.actor_authenticated is True
    assert bound.request.engagement_active is True
    store.close()


def test_unverified_or_nonmember_principal_is_denied(tmp_path):
    store, _, _, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    with pytest.raises(EngagementAccessDenied):
        service.bind(principal("operator-1", authenticated=False), request)
    with pytest.raises(EngagementAccessDenied):
        service.bind(principal("stranger"), request)
    store.close()


def test_viewer_cannot_submit_scan_capability(tmp_path):
    store, _, _, service, engagement_id = setup_services(tmp_path)
    store.add_member(engagement_id, "viewer-1", "viewer", actor="owner-1")
    with pytest.raises(EngagementAccessDenied):
        service.bind(principal("viewer-1"), make_request(engagement_id))
    store.close()


def test_high_risk_job_requires_independent_durable_approval_and_is_one_use(tmp_path):
    store, _, jobs, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    approval = service.request_approval(
        principal("operator-1"), request,
        designated_approver="reviewer-1", reason="Approved scheduled assessment",
    )
    assert approval.status == "pending"
    with pytest.raises(EngagementAccessDenied):
        service.decide_approval(principal("operator-1"), approval.approval_id, approve=True)
    decided = service.decide_approval(
        principal("reviewer-1"), approval.approval_id, approve=True, reason="Scope verified",
    )
    assert decided.status == "approved"
    submission = service.submit(
        principal("operator-1"), request, approval_id=approval.approval_id,
    )
    assert submission.job.status.value == "authorized"
    assert store.get_approval(approval.approval_id).status == "consumed"
    with pytest.raises(EngagementAccessDenied):
        service.submit(principal("operator-1"), request, approval_id=approval.approval_id)
    assert store.verify_audit_chain()
    jobs.close()
    store.close()


def test_approval_cannot_be_reused_for_changed_request_or_self_approved(tmp_path):
    store, _, _, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    with pytest.raises(EngagementAccessDenied):
        service.request_approval(
            principal("operator-1"), request,
            designated_approver="operator-1", reason="self approval",
        )
    approval = service.request_approval(
        principal("operator-1"), request,
        designated_approver="reviewer-1", reason="valid request",
    )
    service.decide_approval(principal("reviewer-1"), approval.approval_id, approve=True)
    changed = make_request(engagement_id)
    changed = PolicyRequest(
        **{**changed.__dict__, "parameters": {"ports": "22"}}
    ) if hasattr(changed, "__dict__") else changed
    # Altering a request's target is sufficient to invalidate the exact digest.
    changed = PolicyRequest(
        engagement_id=changed.engagement_id, actor=changed.actor,
        actor_role=changed.actor_role, actor_authenticated=changed.actor_authenticated,
        capability=changed.capability, targets=("1.1.1.1",), operations=changed.operations,
        parameters=changed.parameters, budget=changed.budget,
    )
    with pytest.raises(EngagementAccessDenied):
        service.submit(principal("operator-1"), changed, approval_id=approval.approval_id)
    store.close()


def test_paused_engagement_fails_closed(tmp_path):
    store, _, _, service, engagement_id = setup_services(tmp_path)
    store.set_status(engagement_id, "paused", actor="owner-1")
    bound = service.bind(principal("operator-1"), make_request(engagement_id))
    assert bound.request.engagement_active is False
    store.close()



def test_scope_changes_are_audited_and_member_removal_revokes_access(tmp_path):
    store, _, _, service, engagement_id = setup_services(tmp_path)
    store.replace_scope(
        engagement_id,
        (ScopeRule(engagement_id, "deny-ip", "deny", "8.8.8.8", ("scan",)),),
        actor="owner-1",
    )
    rules = store.scope_rules(engagement_id, actor="operator-1")
    assert rules[0].effect == "deny"
    store.remove_member(engagement_id, "operator-1", actor="owner-1")
    with pytest.raises(EngagementAccessDenied):
        service.bind(principal("operator-1"), make_request(engagement_id))
    assert store.verify_audit_chain()
    store.close()


def test_approval_is_invalidated_when_reviewer_membership_is_revoked(tmp_path):
    store, _, jobs, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    approval = service.request_approval(
        principal("operator-1"), request,
        designated_approver="reviewer-1", reason="valid reason",
    )
    assert len(approval.reason_digest) == 64
    assert "valid reason" not in approval.reason_digest
    service.decide_approval(principal("reviewer-1"), approval.approval_id, approve=True)
    store.remove_member(engagement_id, "reviewer-1", actor="owner-1")
    with pytest.raises(EngagementAccessDenied, match="(?i)approver no longer"):
        service.submit(principal("operator-1"), request, approval_id=approval.approval_id)
    jobs.close()
    store.close()


def test_admin_cannot_appoint_admin_or_remove_owner_and_closed_is_terminal(tmp_path):
    store, _, _, service, engagement_id = setup_services(tmp_path)
    store.add_member(engagement_id, "admin-1", "admin", actor="owner-1")
    with pytest.raises(EngagementAccessDenied, match="(?i)only the engagement owner"):
        store.add_member(engagement_id, "admin-2", "admin", actor="admin-1")
    with pytest.raises(EngagementAccessDenied, match="owner cannot be removed"):
        store.remove_member(engagement_id, "owner-1", actor="owner-1")
    store.set_status(engagement_id, "closed", actor="owner-1")
    with pytest.raises(EngagementConflict, match="Invalid engagement status transition"):
        store.set_status(engagement_id, "active", actor="owner-1")
    assert store.verify_audit_chain()
    store.close()



def test_policy_audit_events_require_real_engagement_membership(tmp_path):
    store, _, _, _, engagement_id = setup_services(tmp_path)
    with pytest.raises(EngagementAccessDenied):
        store.record_policy_event(engagement_id, "spoofed-actor", "policy.allowed", "a" * 64)
    assert store.verify_audit_chain()
    store.close()


def test_caller_constructed_authenticated_principal_is_not_trusted(tmp_path):
    _, _, _, service, engagement_id = setup_services(tmp_path)
    forged = AuthenticatedPrincipal(
        subject="owner-1", issuer="https://identity.example.test",
        authentication_context="mfa", authenticated=True,
    )
    with pytest.raises(EngagementAccessDenied, match="verified authenticated principal"):
        service.bind(forged, make_request(engagement_id))



def test_verified_principal_from_untrusted_issuer_is_denied(tmp_path):
    _, _, _, service, engagement_id = setup_services(tmp_path)
    foreign = _principal_from_verified_identity(
        subject="owner-1", issuer="https://attacker.example.test",
        authentication_context="mfa",
    )
    with pytest.raises(EngagementAccessDenied, match="verified authenticated principal"):
        service.bind(foreign, make_request(engagement_id))


def test_engagement_service_rejects_malformed_trusted_issuer_url(tmp_path):
    store, engine, jobs, _, _ = setup_services(tmp_path)
    with pytest.raises(ValueError, match="trusted_issuers"):
        EngagementAuthorizationService(
            store, engine, JobCoordinator(engine, jobs),
            role_capabilities=engine.role_capabilities,
            trusted_issuers=frozenset({"https://identity.example.test:invalid"}),
        )
    jobs.close()
    store.close()


def test_job_read_and_cancel_reject_forged_principal_and_enforce_membership(tmp_path):
    store, _, jobs, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    submission = service.submit(principal("operator-1"), request)
    job_id = submission.job.job_id
    forged = AuthenticatedPrincipal(
        subject="operator-1", issuer="https://identity.example.test",
        authentication_context="mfa", authenticated=True,
    )
    with pytest.raises(EngagementAccessDenied, match="verified authenticated"):
        service.get_job(forged, job_id)
    with pytest.raises(EngagementAccessDenied, match="verified authenticated"):
        service.cancel_job(forged, job_id)
    store.add_member(engagement_id, "viewer-2", "viewer", actor="owner-1")
    with pytest.raises(EngagementAccessDenied):
        service.cancel_job(principal("viewer-2"), job_id)
    cancelled = service.cancel_job(principal("operator-1"), job_id)
    assert cancelled.status.value == "cancelled"
    with pytest.raises(EngagementAccessDenied, match="not available"):
        service.get_job(principal("stranger"), job_id)
    jobs.close()
    store.close()


def test_engagement_audit_append_uses_incremental_verification(tmp_path, monkeypatch):
    store = EngagementStore(tmp_path / "audit-cache.db")
    calls = {"count": 0}
    original = store.verify_audit_chain

    def counted_verify():
        calls["count"] += 1
        return original()

    monkeypatch.setattr(store, "verify_audit_chain", counted_verify)
    engagement_id = str(uuid.uuid4())
    store.create(
        engagement_id=engagement_id, name="Audit cache", owner="owner",
        scope=(ScopeRule(engagement_id, "allow", "allow", "8.8.8.8", ("scan",)),),
    )
    for index in range(20):
        store.add_member(engagement_id, f"member-{index}", "viewer", actor="owner")
    assert calls["count"] == 1
    assert store.verify_audit_chain()
    store.close()


def test_engagement_audit_external_tampering_invalidates_incremental_cache(tmp_path):
    import sqlite3

    path = tmp_path / "audit-tamper.db"
    store = EngagementStore(path)
    engagement_id = str(uuid.uuid4())
    store.create(
        engagement_id=engagement_id, name="Audit tamper", owner="owner",
        scope=(ScopeRule(engagement_id, "allow", "allow", "8.8.8.8", ("scan",)),),
    )
    assert store.verify_audit_chain()
    external = sqlite3.connect(path)
    external.execute("UPDATE engagement_events SET payload_digest=? WHERE sequence=1", ("f" * 64,))
    external.commit()
    external.close()
    with pytest.raises(EngagementConflict, match="audit chain is invalid"):
        store.set_status(engagement_id, "active", actor="owner")
    assert store.get(engagement_id).status == "draft"
    store.close()


def test_worker_execution_guard_rechecks_membership_role_and_engagement_state(tmp_path):
    store, policy, jobs, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    approval = service.request_approval(
        principal("operator-1"), request,
        designated_approver="reviewer-1", reason="Authorized worker execution",
    )
    service.decide_approval(principal("reviewer-1"), approval.approval_id, approve=True)
    submission = service.submit(
        principal("operator-1"), request, approval_id=approval.approval_id,
    )
    coordinator = service._jobs
    coordinator.start(submission.job.job_id, actor="worker-service")
    snapshot = coordinator.dispatch_authorization(submission.job.job_id)
    assert coordinator.execution_guard(submission.job.job_id, actor="worker-service") is True

    store.change_member_role(engagement_id, "operator-1", "viewer", actor="owner-1")
    assert coordinator.verify_dispatch_authorization(snapshot) is False
    assert coordinator.execution_guard(submission.job.job_id, actor="worker-service") is False
    jobs.close()
    store.close()


def test_worker_execution_guard_stops_when_engagement_is_no_longer_active(tmp_path):
    store, policy, jobs, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    approval = service.request_approval(
        principal("operator-1"), request,
        designated_approver="reviewer-1", reason="Authorized worker execution",
    )
    service.decide_approval(principal("reviewer-1"), approval.approval_id, approve=True)
    submission = service.submit(
        principal("operator-1"), request, approval_id=approval.approval_id,
    )
    coordinator = service._jobs
    coordinator.start(submission.job.job_id, actor="worker-service")
    assert coordinator.execution_guard(submission.job.job_id, actor="worker-service") is True

    store.set_status(engagement_id, "closed", actor="owner-1")
    assert coordinator.execution_guard(submission.job.job_id, actor="worker-service") is False
    jobs.close()
    store.close()


def test_authorized_job_runner_builds_and_dispatches_from_encrypted_request(tmp_path):
    store, policy, jobs, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    approval = service.request_approval(
        principal("operator-1"), request,
        designated_approver="reviewer-1", reason="Authorized worker execution",
    )
    service.decide_approval(principal("reviewer-1"), approval.approval_id, approve=True)
    submission = service.submit(
        principal("operator-1"), request, approval_id=approval.approval_id,
    )

    class RecordingDispatcher(WorkerDispatcher):
        def __init__(self):
            self._actor = "worker-service"
            self.spec = None

        def dispatch(self, spec):
            self.spec = spec
            return "dispatched"

    profile = WorkerAdapterProfile(
        tool_id="nmap", adapter_id="nmap",
        adapter_version="1.0.0", capability_id="network.scan",
        capability_version="1", image_digest="sha256:" + "c" * 64,
        limits=WorkerLimits(
            timeout_seconds=30, memory_bytes=512 * 1024 * 1024,
            cpu_millicores=1000, process_count=16,
            file_size_bytes=10 * 1024 * 1024, output_bytes=1024 * 1024,
        ),
        network_policy_resolver=lambda auth, params: NetworkEgressPolicy(),
        mount_resolver=lambda auth, params: (),
        parameter_binder=lambda params, targets, operations: {
            **params, "target": params.get("target", targets[0]),
        },
        target_extractor=lambda params: (params["target"],),
        operation_extractor=lambda params: ("scan",),
    )
    dispatcher = RecordingDispatcher()
    result = dispatch_authorized_job(
        dispatcher, service._jobs, WorkerAdapterProfileRegistry((profile,)),
        job_id=submission.job.job_id,
    )
    assert result == "dispatched"
    assert dispatcher.spec.job_id == submission.job.job_id
    assert dispatcher.spec.argv[0] == "/usr/bin/nmap"
    assert dispatcher.spec.argv[-1] == request.targets[0]
    assert service._jobs.get_job(submission.job.job_id).status == JobStatus.RUNNING
    jobs.close()
    store.close()


def test_designated_approver_inbox_and_membership_revocation(tmp_path):
    store, policy, jobs, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    approval = service.request_approval(
        principal("operator-1"), request,
        designated_approver="reviewer-1", reason="Independent review",
    )
    inbox = service.list_pending_approvals(principal("reviewer-1"))
    assert [item.approval_id for item in inbox] == [approval.approval_id]
    assert inbox[0].request_summary["capability_id"] == "network.scan"
    assert inbox[0].request_summary["targets"] == ["8.8.8.8"]
    assert "parameters" in inbox[0].request_summary
    assert service.list_pending_approvals(principal("operator-1")) == ()

    service.decide_approval(
        principal("reviewer-1"), approval.approval_id,
        approve=False, reason="Rejected by reviewer",
    )
    assert service.list_pending_approvals(principal("reviewer-1")) == ()

    service.remove_member(principal("owner-1"), engagement_id, "operator-1")
    with pytest.raises(EngagementAccessDenied):
        service.bind(principal("operator-1"), request)
    jobs.close()
    store.close()


def test_approval_request_summary_tampering_is_detected(tmp_path):
    store, policy, jobs, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    approval = service.request_approval(
        principal("operator-1"), request,
        designated_approver="reviewer-1", reason="Review required",
    )
    store._db.execute(
        "UPDATE approvals SET request_summary_json=? WHERE approval_id=?",
        ('{"targets":["attacker.example"]}', approval.approval_id),
    )
    with pytest.raises(EngagementConflict, match="integrity check failed"):
        store.get_approval(approval.approval_id)
    jobs.close()
    store.close()


def test_scope_replacement_revokes_active_job_execution(tmp_path):
    store, policy, jobs, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    approval = service.request_approval(
        principal("operator-1"), request,
        designated_approver="reviewer-1", reason="Scoped operation approval",
    )
    service.decide_approval(principal("reviewer-1"), approval.approval_id, approve=True)
    submission = service.submit(
        principal("operator-1"), request, approval_id=approval.approval_id,
    )
    coordinator = service._jobs
    coordinator.start(submission.job.job_id, actor="worker-service")
    assert coordinator.execution_guard(submission.job.job_id, actor="worker-service") is True

    store.replace_scope(
        engagement_id,
        (ScopeRule(engagement_id, "replacement", "allow", "1.1.1.1", ("scan",)),),
        actor="owner-1",
    )
    assert coordinator.execution_guard(submission.job.job_id, actor="worker-service") is False
    jobs.close()
    store.close()
