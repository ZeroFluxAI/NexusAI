"""Trusted-principal to engagement authorization and job submission boundary.

OIDC ID-token verification is provided by the companion verifier; authorization-code
and session management remain deployment responsibilities. Callers must pass a
verifier-issued AuthenticatedPrincipal from an allowlisted issuer. This service
adds persistent engagement RBAC, exact scope, two-person approval, durable job
submission and membership-scoped engagement/job management.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Mapping
from urllib.parse import urlsplit
from uuid import uuid4

from nexusai.core.models import RiskLevel, ScopeRule
from nexusai.engagements.store import (
    ApprovalRequest, EngagementAccessDenied, EngagementRecord, EngagementStore, Membership,
)
from nexusai.orchestrator.service import JobCoordinator, JobSubmission
from nexusai.policy.engine import ApprovalGrant, PolicyDecision, PolicyEngine, PolicyRequest


def _is_https_issuer(value: object) -> bool:
    if not isinstance(value, str) or len(value) > 512 or value != value.strip():
        return False
    try:
        parsed = urlsplit(value)
        parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme == "https" and bool(parsed.hostname)
        and parsed.username is None and parsed.password is None
        and not parsed.query and not parsed.fragment
        and not any(ord(char) < 33 for char in value)
    )


_PRINCIPAL_VERIFICATION_PROOF = object()


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    subject: str = field(repr=False)
    issuer: str = field(repr=False)
    authentication_context: str = field(repr=False)
    authenticated: bool = field(repr=False)
    _verification_proof: object = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        limits = {"subject": 128, "issuer": 512, "authentication_context": 256}
        for field, limit in limits.items():
            value = getattr(self, field)
            if (
                not isinstance(value, str) or not value.strip() or len(value) > limit
                or any(ord(char) < 33 for char in value)
            ):
                raise ValueError(f"{field} must be a bounded non-empty string without control characters.")
        if type(self.authenticated) is not bool:
            raise TypeError("authenticated must be a boolean.")


def _principal_from_verified_identity(
    *, subject: str, issuer: str, authentication_context: str,
) -> AuthenticatedPrincipal:
    """Create an in-process principal only after a trusted verifier succeeds."""
    principal = AuthenticatedPrincipal(
        subject=subject, issuer=issuer,
        authentication_context=authentication_context, authenticated=True,
    )
    object.__setattr__(principal, "_verification_proof", _PRINCIPAL_VERIFICATION_PROOF)
    return principal


def _is_verified_principal(principal: object) -> bool:
    return (
        isinstance(principal, AuthenticatedPrincipal)
        and principal.authenticated is True
        and principal._verification_proof is _PRINCIPAL_VERIFICATION_PROOF
    )


@dataclass(frozen=True, slots=True)
class AuthorizedRequest:
    request: PolicyRequest = field(repr=False)
    engagement: EngagementRecord = field(repr=False)
    role: str
    scope_rules: tuple = field(repr=False)


class EngagementAuthorizationService:
    """Applies membership-derived roles and durable approval before job submit."""

    def __init__(
        self,
        store: EngagementStore,
        policy_engine: PolicyEngine,
        coordinator: JobCoordinator,
        *,
        role_capabilities: Mapping[str, tuple[str, ...]],
        trusted_issuers: frozenset[str],
    ) -> None:
        if not isinstance(store, EngagementStore):
            raise TypeError("store must be an EngagementStore.")
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(coordinator, JobCoordinator):
            raise TypeError("coordinator must be a JobCoordinator.")
        if coordinator.policy_version != policy_engine.policy_version:
            raise ValueError("JobCoordinator and authorization service must use the same policy version.")
        if not policy_engine.audit_configured:
            raise ValueError("Persistent policy audit is required.")
        if (
            not isinstance(trusted_issuers, frozenset) or not trusted_issuers
            or any(not _is_https_issuer(issuer) for issuer in trusted_issuers)
        ):
            raise ValueError("trusted_issuers must be a non-empty HTTPS issuer allowlist.")
        if not isinstance(role_capabilities, Mapping):
            raise TypeError("role_capabilities must be a role-to-capability mapping.")
        normalized = {}
        for role, capabilities in role_capabilities.items():
            if role not in {"owner", "admin", "operator", "reviewer", "viewer"}:
                raise ValueError(f"Unsupported engagement role: {role}")
            values = tuple(capabilities)
            if any(not isinstance(item, str) or not item.strip() for item in values):
                raise ValueError("Capability allowlists must contain non-empty strings.")
            if len(set(values)) != len(values):
                raise ValueError("Capability allowlists must not contain duplicates.")
            normalized[role] = frozenset(values)
        if normalized != policy_engine.role_capabilities:
            raise ValueError("Engagement role capability allowlist must exactly match the PolicyEngine configuration.")
        self._store = store
        self._policy = policy_engine
        self._jobs = coordinator
        self._role_capabilities = normalized
        self._trusted_issuers = trusted_issuers

    def _trusted_principal(self, principal: object) -> bool:
        return (
            _is_verified_principal(principal)
            and principal.issuer in self._trusted_issuers
        )

    def create_engagement(
        self,
        principal: AuthenticatedPrincipal,
        *,
        name: str,
        scope: tuple[ScopeRule, ...],
        engagement_id: str | None = None,
        status: str = "draft",
        policy_profile: str = "default",
        approval_policy: str = "two_person",
    ) -> EngagementRecord:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        if not isinstance(scope, tuple) or not scope or any(
            not isinstance(rule, ScopeRule) for rule in scope
        ):
            raise ValueError("scope must be a non-empty tuple of ScopeRule values.")
        if engagement_id is None:
            engagement_id = str(uuid4())
            scope = tuple(replace(rule, engagement_id=engagement_id) for rule in scope)
        elif any(rule.engagement_id != engagement_id for rule in scope):
            raise ValueError("Every initial scope rule must reference the new engagement ID.")
        return self._store.create(
            name=name, owner=principal.subject, scope=scope,
            engagement_id=engagement_id, status=status,
            policy_profile=policy_profile, approval_policy=approval_policy,
        )

    def list_engagements(
        self, principal: AuthenticatedPrincipal, *, limit: int = 100,
    ) -> tuple[EngagementRecord, ...]:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        return self._store.list_for_subject(principal.subject, limit=limit)

    def get_engagement(
        self, principal: AuthenticatedPrincipal, engagement_id: str,
    ) -> EngagementRecord:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        self._store.membership(engagement_id, principal.subject)
        return self._store.get(engagement_id)

    def list_members(
        self, principal: AuthenticatedPrincipal, engagement_id: str,
    ) -> tuple[Membership, ...]:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        return self._store.list_members(engagement_id, actor=principal.subject)

    def add_member(
        self, principal: AuthenticatedPrincipal, engagement_id: str,
        *, subject: str, role: str,
    ) -> Membership:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        return self._store.add_member(
            engagement_id, subject, role, actor=principal.subject,
        )

    def remove_member(
        self, principal: AuthenticatedPrincipal, engagement_id: str,
        *, subject: str,
    ) -> None:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        self._store.remove_member(engagement_id, subject, actor=principal.subject)

    def set_engagement_status(
        self, principal: AuthenticatedPrincipal, engagement_id: str, *, status: str,
    ) -> EngagementRecord:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        return self._store.set_status(
            engagement_id, status, actor=principal.subject,
        )

    def replace_scope(
        self, principal: AuthenticatedPrincipal, engagement_id: str,
        *, scope: tuple[ScopeRule, ...],
    ) -> None:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        self._store.replace_scope(engagement_id, scope, actor=principal.subject)

    def get_scope_rules(
        self, principal: AuthenticatedPrincipal, engagement_id: str,
    ) -> tuple[ScopeRule, ...]:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        return self._store.scope_rules(engagement_id, actor=principal.subject)

    def list_jobs(
        self, principal: AuthenticatedPrincipal, engagement_id: str, *, limit: int = 100,
    ):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        self._store.membership(engagement_id, principal.subject)
        return self._jobs.list_jobs(engagement_id, limit=limit)

    def cancel_job(
        self, principal: AuthenticatedPrincipal, job_id: str,
    ):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        try:
            job = self._jobs.get_job(job_id)
            membership = self._store.membership(job.engagement_id, principal.subject)
        except (KeyError, EngagementAccessDenied):
            raise EngagementAccessDenied("Job not found or access denied.") from None
        if membership.role not in {"owner", "admin", "operator"}:
            raise EngagementAccessDenied("Job not found or access denied.")
        return self._jobs.cancel(job_id, actor=principal.subject)

    def get_approval(
        self, principal: AuthenticatedPrincipal, approval_id: str,
    ) -> ApprovalRequest:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        try:
            approval = self._store.get_approval(approval_id)
            membership = self._store.membership(approval.engagement_id, principal.subject)
        except (KeyError, EngagementAccessDenied):
            raise EngagementAccessDenied("Approval not found or access denied.") from None
        if (
            principal.subject not in {approval.requester, approval.designated_approver}
            and membership.role not in {"owner", "admin"}
        ):
            raise EngagementAccessDenied("Approval not found or access denied.")
        return approval

    def bind(self, principal: AuthenticatedPrincipal, request: PolicyRequest) -> AuthorizedRequest:
        """Derive actor role and engagement state from trusted persistent records."""
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        if not isinstance(request, PolicyRequest):
            raise TypeError("request must be a PolicyRequest.")
        engagement = self._store.get(request.engagement_id)
        membership = self._store.membership(request.engagement_id, principal.subject)
        if request.capability.capability_id not in self._role_capabilities.get(membership.role, frozenset()):
            raise EngagementAccessDenied("Engagement role is not permitted to request this capability.")
        trusted_request = replace(
            request,
            actor=principal.subject,
            actor_role=membership.role,
            actor_authenticated=True,
            engagement_active=engagement.status == "active",
        )
        rules = self._store.scope_rules(request.engagement_id, actor=principal.subject)
        return AuthorizedRequest(trusted_request, engagement, membership.role, rules)

    def request_approval(
        self,
        principal: AuthenticatedPrincipal,
        request: PolicyRequest,
        *,
        designated_approver: str,
        reason: str,
        ttl_seconds: int = 900,
    ) -> ApprovalRequest:
        bound = self.bind(principal, request)
        if bound.request.capability.risk_level not in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
            raise ValueError("This approval workflow is reserved for high/critical risk capabilities.")
        preview = self._policy.evaluate(bound.request, bound.scope_rules)
        if preview.reason_code != "HUMAN_APPROVAL_REQUIRED":
            raise EngagementAccessDenied(
                f"Request is not eligible for approval: {preview.reason_code}."
            )
        return self._store.request_approval(
            bound.request.engagement_id, bound.request.request_digest,
            requester=principal.subject, designated_approver=designated_approver,
            reason=reason, ttl_seconds=ttl_seconds,
        )

    def decide_approval(
        self,
        principal: AuthenticatedPrincipal,
        approval_id: str,
        *,
        approve: bool,
        reason: str = "",
    ) -> ApprovalRequest:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        return self._store.decide_approval(
            approval_id, approver=principal.subject, approve=approve, reason=reason,
        )

    def submit(
        self,
        principal: AuthenticatedPrincipal,
        request: PolicyRequest,
        *,
        approval_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> JobSubmission:
        bound = self.bind(principal, request)
        trusted_request = bound.request
        if approval_id is not None:
            if idempotency_key is not None:
                raise ValueError("One-time approvals cannot be combined with an idempotency key in this release.")
            approval = self._store.get_approval(approval_id)
            if (
                approval.engagement_id != trusted_request.engagement_id
                or approval.requester != principal.subject
                or approval.request_digest != trusted_request.request_digest
                or approval.status != "approved"
                or approval.designated_approver == principal.subject
            ):
                raise EngagementAccessDenied("Approval is not valid for this exact engagement request.")
            # Burn the durable grant before handing it to the in-memory policy
            # engine. A crash can waste an approval, but cannot replay it.
            self._store.consume_approval(
                approval_id, requester=principal.subject,
                request_digest=trusted_request.request_digest,
            )
            self._policy.register_approval(ApprovalGrant(
                approval_id=approval_id,
                request_digest=trusted_request.request_digest,
                approver=approval.designated_approver,
                expires_at=datetime.fromisoformat(approval.expires_at),
            ))
        return self._jobs.submit(
            trusted_request, bound.scope_rules,
            approval_id=approval_id, idempotency_key=idempotency_key,
        )

    def get_job(self, principal: AuthenticatedPrincipal, job_id: str):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        try:
            job = self._jobs.get_job(job_id)
            self._store.membership(job.engagement_id, principal.subject)
        except (KeyError, EngagementAccessDenied):
            raise EngagementAccessDenied("Job not found or access denied.") from None
        return job
