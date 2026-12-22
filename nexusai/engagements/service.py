"""Trusted-principal to engagement authorization and job submission boundary.

Authentication is performed by deployment middleware (OIDC/SAML/session
verification). Callers must pass an AuthenticatedPrincipal created only after
that verification; this service adds persistent engagement RBAC, exact scope,
two-person approval and durable job submission.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Mapping
from urllib.parse import urlsplit

from nexusai.core.models import RiskLevel
from nexusai.engagements.store import (
    ApprovalRequest, EngagementAccessDenied, EngagementRecord, EngagementStore,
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
    subject: str
    issuer: str
    authentication_context: str
    authenticated: bool
    _verification_proof: object = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        for field in ("subject", "issuer", "authentication_context"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ValueError(f"{field} must be a bounded non-empty string.")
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
    request: PolicyRequest
    engagement: EngagementRecord
    role: str
    scope_rules: tuple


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
        self._jobs.set_authorization_guard(self._job_membership_guard)

    def _job_membership_guard(self, job) -> bool:
        """Fail closed if membership, role or engagement state changed mid-run."""
        try:
            if not self._store.active_membership_matches(
                job.engagement_id, job.requested_by, job.requested_by_role,
            ):
                return False
            current_scope_digest = JobCoordinator.scope_digest(
                self._store.scope_rules(job.engagement_id, actor=job.requested_by)
            )
            return current_scope_digest == job.scope_digest
        except Exception:
            return False

    @property
    def request_storage_ready(self) -> bool:
        return self._jobs.request_storage_ready

    def _trusted_principal(self, principal: object) -> bool:
        return (
            _is_verified_principal(principal)
            and principal.issuer in self._trusted_issuers
        )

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

    @staticmethod
    def _safe_approval_target(target: str) -> str:
        if target.lower().startswith(("https://", "http://")):
            try:
                parsed = urlsplit(target)
                if not parsed.hostname or parsed.username is not None or parsed.password is not None:
                    return "<redacted-url>"
                host = parsed.hostname
                if ":" in host and not host.startswith("["):
                    host = f"[{host}]"
                port = f":{parsed.port}" if parsed.port is not None else ""
                return f"{parsed.scheme}://{host}{port}"
            except ValueError:
                return "<redacted-url>"
        return target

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
        request_payload = bound.request.digest_payload()
        safe_parameter_names = {
            "ports", "protocols", "method", "depth", "severity", "format",
            "include_subdomains", "rate_limit", "timeout", "extensions",
            "max_pages", "recursive", "follow_redirects", "max_depth",
        }
        safe_parameters = {
            key: value for key, value in bound.request.parameters.items()
            if key in safe_parameter_names
            and (
                isinstance(value, (str, int, float, bool))
                or (
                    isinstance(value, (list, tuple)) and len(value) <= 64
                    and all(isinstance(item, str) and len(item) <= 256 for item in value)
                )
            )
        }
        summary = {
            "capability_id": bound.request.capability.capability_id,
            "adapter_id": bound.request.capability.adapter_id,
            "adapter_version": bound.request.capability.adapter_version,
            "risk_level": bound.request.capability.risk_level.value,
            "targets": [
                self._safe_approval_target(target) for target in bound.request.targets
            ],
            "operations": list(bound.request.operations),
            "side_effects": list(bound.request.capability.side_effects),
            "budget": dict(request_payload["budget"]),
            "parameters": safe_parameters,
        }
        return self._store.request_approval(
            bound.request.engagement_id, bound.request.request_digest,
            requester=principal.subject, designated_approver=designated_approver,
            reason=reason, ttl_seconds=ttl_seconds, request_summary=summary,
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

    def get_approval(
        self, principal: AuthenticatedPrincipal, approval_id: str,
    ) -> ApprovalRequest:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        approval = self._store.get_approval(approval_id)
        if principal.subject not in {approval.requester, approval.designated_approver}:
            raise EngagementAccessDenied("Approval is not visible to this principal.")
        try:
            self._store.membership(approval.engagement_id, principal.subject)
        except Exception:
            raise EngagementAccessDenied("Current engagement membership is required.") from None
        return approval

    def list_pending_approvals(
        self, principal: AuthenticatedPrincipal, *, limit: int = 100,
    ):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        return self._store.list_pending_approvals(principal.subject, limit=limit)

    def change_member_role(
        self, principal: AuthenticatedPrincipal, engagement_id: str,
        subject: str, role: str,
    ):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        return self._store.change_member_role(
            engagement_id, subject, role, actor=principal.subject,
        )

    def remove_member(
        self, principal: AuthenticatedPrincipal, engagement_id: str, subject: str,
    ) -> None:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        self._store.remove_member(
            engagement_id, subject, actor=principal.subject,
        )

    def get_scope_rules(
        self, principal: AuthenticatedPrincipal, engagement_id: str,
    ):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        self._store.membership(engagement_id, principal.subject)
        return self._store.scope_rules(engagement_id, actor=principal.subject)

    def replace_scope(
        self, principal: AuthenticatedPrincipal, engagement_id: str,
        scope: tuple[ScopeRule, ...],
    ) -> None:
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        self._store.replace_scope(engagement_id, scope, actor=principal.subject)

    def list_engagements(self, principal: AuthenticatedPrincipal, *, limit: int = 100):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        return self._store.list_for_member(principal.subject, limit=limit)

    def list_members(self, principal: AuthenticatedPrincipal, engagement_id: str, *, limit: int = 100):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        return self._store.list_members(engagement_id, actor=principal.subject, limit=limit)

    def get_job(self, principal: AuthenticatedPrincipal, job_id: str):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        try:
            job = self._jobs.get_job(job_id)
            self._store.membership(job.engagement_id, principal.subject)
        except (KeyError, EngagementAccessDenied):
            # Do not disclose whether an inaccessible job identifier exists.
            raise EngagementAccessDenied("Job is not available to this principal.") from None
        return job

    def list_job_events(self, principal: AuthenticatedPrincipal, job_id: str, *, limit: int = 100):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        try:
            job = self._jobs.get_job(job_id)
            self._store.membership(job.engagement_id, principal.subject)
            return self._jobs.list_job_events(job_id, limit=limit)
        except (KeyError, ValueError):
            raise EngagementAccessDenied("Job is not available to this principal.") from None

    def list_jobs(self, principal: AuthenticatedPrincipal, engagement_id: str, *, limit: int = 100):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        try:
            self._store.membership(engagement_id, principal.subject)
            return self._jobs.list_jobs_for_engagement(engagement_id, limit=limit)
        except (KeyError, ValueError):
            raise EngagementAccessDenied("Engagement is not available to this principal.") from None

    def cancel_job(self, principal: AuthenticatedPrincipal, job_id: str):
        if not self._trusted_principal(principal):
            raise EngagementAccessDenied("A verified authenticated principal is required.")
        try:
            job = self._jobs.get_job(job_id)
            membership = self._store.membership(job.engagement_id, principal.subject)
            if membership.role not in {"owner", "admin", "operator"}:
                raise EngagementAccessDenied("Engagement role cannot cancel jobs.")
            return self._jobs.cancel(job_id, actor=principal.subject)
        except KeyError:
            raise EngagementAccessDenied("Job is not available to this principal.") from None
