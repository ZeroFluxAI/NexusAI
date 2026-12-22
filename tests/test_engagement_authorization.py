import uuid

import pytest

from nexusai.core.models import CapabilityDescriptor, JobStatus, ResourceBudget, RiskLevel, ScopeRule
from nexusai.engagements import (
    AuthenticatedPrincipal, EngagementAccessDenied, EngagementConflict,
    EngagementAuthorizationService, EngagementStore,
)
from nexusai.orchestrator import JobCoordinator, JobStore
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
    coordinator = JobCoordinator(engine, jobs)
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



def test_engagement_service_crud_and_membership_listing_are_authorized(tmp_path):
    _, _, _, service, _ = setup_services(tmp_path)
    owner = principal("owner-1")
    created = service.create_engagement(
        owner, name="Created through service",
        scope=(ScopeRule("placeholder-id", "allow-web", "allow", "example.org", ("scan",)),),
    )
    assert created.owner == "owner-1"
    assert created.status == "draft"
    assert created.engagement_id
    assert created in service.list_engagements(owner)
    assert service.get_engagement(owner, created.engagement_id) == created
    assert service.get_scope_rules(owner, created.engagement_id)[0].engagement_id == created.engagement_id

    service.add_member(
        owner, created.engagement_id, subject="viewer-1", role="viewer"
    )
    viewer = principal("viewer-1")
    assert service.get_engagement(viewer, created.engagement_id) == created
    assert created in service.list_engagements(viewer)
    with pytest.raises(EngagementAccessDenied, match="Only engagement owners and admins"):
        service.list_members(viewer, created.engagement_id)

    members = service.list_members(owner, created.engagement_id)
    assert {member.subject for member in members} == {"owner-1", "viewer-1"}
    service.replace_scope(
        owner, created.engagement_id,
        scope=(ScopeRule(created.engagement_id, "deny-web", "deny", "example.org", ("scan",)),),
    )
    assert service.get_scope_rules(owner, created.engagement_id)[0].effect == "deny"
    active = service.set_engagement_status(owner, created.engagement_id, status="active")
    assert active.status == "active"
    service.remove_member(owner, created.engagement_id, subject="viewer-1")
    with pytest.raises(EngagementAccessDenied):
        service.get_engagement(viewer, created.engagement_id)


def test_engagement_service_scoped_job_listing_cancellation_and_forgery_rejection(tmp_path):
    _, _, _, service, engagement_id = setup_services(tmp_path)
    owner = principal("owner-1")
    operator = principal("operator-1")
    submission = service.submit(owner, make_request(engagement_id))
    job_id = submission.job.job_id
    job_repr = repr(submission.job)
    assert "owner-1" not in job_repr
    assert engagement_id not in job_repr
    listed = service.list_jobs(owner, engagement_id)
    assert any(job.job_id == job_id for job in listed)

    forged = AuthenticatedPrincipal(
        subject="owner-1", issuer="https://identity.example.test",
        authentication_context="mfa", authenticated=True,
    )
    with pytest.raises(EngagementAccessDenied, match="verified authenticated principal"):
        service.get_job(forged, job_id)
    assert service.get_job(owner, job_id).job_id == job_id

    outsider = principal("outsider-1")
    with pytest.raises(EngagementAccessDenied) as existing_error:
        service.get_job(outsider, job_id)
    with pytest.raises(EngagementAccessDenied) as missing_error:
        service.get_job(outsider, str(uuid.uuid4()))
    assert str(existing_error.value) == str(missing_error.value)

    cancelled = service.cancel_job(operator, job_id)
    assert cancelled.status == JobStatus.CANCELLED
    assert service.get_job(owner, job_id).status == JobStatus.CANCELLED


def test_authenticated_principal_repr_does_not_disclose_identity():
    trusted = principal("sensitive-subject-id")
    rendered = repr(trusted)
    assert "sensitive-subject-id" not in rendered
    assert "identity.example.test" not in rendered
    assert "mfa" not in rendered


def test_authorized_request_repr_does_not_disclose_targets_or_parameters(tmp_path):
    _, _, _, service, engagement_id = setup_services(tmp_path)
    bound = service.bind(principal("owner-1"), make_request(engagement_id))
    rendered = repr(bound)
    assert "8.8.8.8" not in rendered
    assert "ports" not in rendered
    assert "allow-dns" not in rendered


def test_policy_request_repr_omits_actor_target_and_sensitive_parameters(tmp_path):
    _, _, _, service, engagement_id = setup_services(tmp_path)
    request = make_request(engagement_id)
    rendered = repr(request)
    assert "untrusted-spoof" not in rendered
    assert "8.8.8.8" not in rendered
    assert "ports" not in rendered


def test_scope_rule_repr_does_not_disclose_target_patterns():
    rule = ScopeRule(
        str(uuid.uuid4()), "allow-sensitive", "allow",
        "10.0.0.0/8", ("scan",),
    )
    assert "10.0.0.0/8" not in repr(rule)
