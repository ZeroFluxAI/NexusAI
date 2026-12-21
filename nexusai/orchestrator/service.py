"""Policy-to-job coordination without direct tool execution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable
from uuid import uuid4

from nexusai.core.digests import sha256_digest
from nexusai.core.models import JobStatus, ScopeRule
from nexusai.orchestrator.job_store import JobRecord, JobStore
from nexusai.orchestrator.request_store import EncryptedJobRequestStore
from nexusai.policy.engine import PolicyDecision, PolicyEngine, PolicyRequest
from nexusai.runtime.dispatch_gate import DispatchAuthorization
from nexusai.orchestrator.state_machine import InvalidTransition


@dataclass(frozen=True, slots=True)
class JobSubmission:
    job: JobRecord
    decision: PolicyDecision | None


class JobCoordinator:
    """Connect policy evaluation to durable job state; never launches adapters."""

    def __init__(
        self, policy_engine: PolicyEngine, job_store: JobStore,
        *, request_store: EncryptedJobRequestStore | None = None,
    ) -> None:
        if not policy_engine.audit_configured:
            raise ValueError("JobCoordinator requires a policy engine with an audit recorder.")
        if request_store is not None and not isinstance(request_store, EncryptedJobRequestStore):
            raise TypeError("request_store must be an EncryptedJobRequestStore.")
        self._policy = policy_engine
        self._jobs = job_store
        self._request_store = request_store
        self._authorization_guard = None

    def set_authorization_guard(self, guard) -> None:
        if not callable(guard):
            raise TypeError("authorization guard must be callable.")
        if self._authorization_guard is not None and self._authorization_guard is not guard:
            raise ValueError("An authorization guard is already configured.")
        self._authorization_guard = guard

    def _authorization_permitted(self, job: JobRecord) -> bool:
        if self._authorization_guard is None:
            return job.request_ref is None
        try:
            return self._authorization_guard(job) is True
        except Exception:
            return False

    @property
    def request_storage_ready(self) -> bool:
        return self._request_store is not None

    def load_request_payload(self, job_id: str) -> dict[str, object]:
        """Load exact encrypted request inputs for a running, authorized job."""
        job = self._jobs.get_job(job_id)
        if job.status != JobStatus.RUNNING:
            raise ValueError("Only running jobs may load executable request inputs.")
        if not self._authorization_permitted(job):
            raise InvalidTransition("Current engagement membership no longer authorizes request loading.")
        if self._request_store is None or job.request_ref is None:
            raise ValueError("Job has no encrypted request payload store/reference.")
        payload = self._request_store.get(
            job.job_id, job.request_ref, expected_digest=job.request_digest,
        )
        budget = payload.get("budget")
        if (
            payload.get("engagement_id") != job.engagement_id
            or payload.get("actor") != job.requested_by
            or payload.get("actor_role") != job.requested_by_role
            or payload.get("actor_authenticated") is not True
            or payload.get("capability_id") != job.capability_id
            or payload.get("adapter_id") != job.adapter_id
            or payload.get("adapter_version") != job.adapter_version
            or payload.get("capability_version") != job.capability_version
            or payload.get("risk_level") != job.capability_risk_level.value
            or budget != {
                "timeout_seconds": job.budget.timeout_seconds,
                "max_operations": job.budget.max_operations,
                "max_output_bytes": job.budget.max_output_bytes,
                "max_concurrency": job.budget.max_concurrency,
            }
        ):
            raise ValueError("Encrypted request payload does not match durable job metadata.")
        return payload

    @property
    def policy_engine(self) -> PolicyEngine:
        return self._policy

    @property
    def policy_version(self) -> str:
        return self._policy.policy_version

    @staticmethod
    def scope_digest(scope_rules) -> str:
        if not isinstance(scope_rules, tuple) or not scope_rules:
            raise ValueError("A non-empty immutable scope rule set is required.")
        normalized = []
        for rule in scope_rules:
            if not isinstance(rule, ScopeRule):
                raise TypeError("Scope rules must be ScopeRule instances.")
            normalized.append({
                "rule_id": rule.rule_id,
                "effect": rule.effect,
                "target_pattern": rule.target_pattern,
                "operations": list(rule.operations),
            })
        normalized.sort(key=lambda item: item["rule_id"])
        return sha256_digest(normalized)

    def submit(
        self,
        request: PolicyRequest,
        rules: Iterable[ScopeRule],
        *,
        approval_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> JobSubmission:
        collected_rules = []
        for rule in rules:
            if len(collected_rules) >= 10_000:
                raise ValueError("Job scope rule set exceeds 10000 entries.")
            collected_rules.append(rule)
        rules = tuple(collected_rules)
        candidate_job_id = str(uuid4()) if self._request_store is not None else None
        request_ref = None
        if self._request_store is not None:
            request_ref = self._request_store.put(
                candidate_job_id, request.digest_payload(),
                request_digest=request.request_digest,
            )
        try:
            job = self._jobs.create_job(
                engagement_id=request.engagement_id,
                capability_id=request.capability.capability_id,
                adapter_id=request.capability.adapter_id,
                adapter_version=request.capability.adapter_version,
                capability_version=request.capability.version,
                capability_risk_level=request.capability.risk_level,
                requested_by=request.actor,
                requested_by_role=request.actor_role,
                request_digest=request.request_digest,
                scope_digest=self.scope_digest(rules),
                budget=request.budget,
                idempotency_key=idempotency_key,
                job_id=candidate_job_id,
                request_ref=request_ref,
            )
        except Exception:
            if request_ref is not None:
                self._request_store.delete(request_ref)
            raise
        if (
            request_ref is not None and candidate_job_id is not None
            and job.job_id != candidate_job_id
        ):
            # An idempotent replay reuses the original encrypted request blob.
            self._request_store.delete(request_ref)
        if job.status not in {JobStatus.QUEUED, JobStatus.AWAITING_APPROVAL}:
            return JobSubmission(job=job, decision=None)

        decision = self._policy.evaluate(
            request, rules, approval_id=approval_id
        )
        if decision.allowed:
            authorized = self._jobs.authorize_job(
                job.job_id, decision, actor=request.actor
            )
            return JobSubmission(job=authorized, decision=decision)

        if decision.reason_code == "HUMAN_APPROVAL_REQUIRED":
            if job.status == JobStatus.QUEUED:
                job = self._jobs.transition(
                    job.job_id,
                    JobStatus.AWAITING_APPROVAL,
                    actor=request.actor,
                    reason=decision.reason_code,
                )
            return JobSubmission(job=job, decision=decision)

        if job.status in {JobStatus.QUEUED, JobStatus.AWAITING_APPROVAL}:
            job = self._jobs.transition(
                job.job_id,
                JobStatus.DENIED,
                actor=request.actor,
                reason=decision.reason_code,
            )
        return JobSubmission(job=job, decision=decision)

    def get_job(self, job_id: str) -> JobRecord:
        """Read the authoritative durable job record for runtime lifecycle decisions."""
        return self._jobs.get_job(job_id)

    def start(self, job_id: str, *, actor: str) -> JobRecord:
        """Move an authorized job to running only with a fresh lease and membership."""
        job = self._jobs.get_job(job_id)
        if not self._authorization_permitted(job):
            raise InvalidTransition("Current engagement membership no longer authorizes this job.")
        return self._jobs.start_job(
            job_id, actor=actor, policy_version=self._policy.policy_version
        )

    def list_running_jobs(self) -> tuple[JobRecord, ...]:
        """List jobs whose worker ownership or cleanup may need reconciliation."""
        return self._jobs.list_running_jobs()

    def dispatch_authorization(self, job_id: str) -> DispatchAuthorization:
        """Return a dispatch snapshot sourced from the durable job record.

        The runtime must still poll execution_guard() while a worker runs;
        this snapshot is not a substitute for continuous cancellation/lease
        enforcement.
        """
        job = self._jobs.get_job(job_id)
        if not self._authorization_permitted(job):
            raise InvalidTransition("Current engagement membership no longer authorizes dispatch.")
        return self._jobs.get_dispatch_authorization(
            job_id, policy_version=self._policy.policy_version
        )

    def verify_dispatch_authorization(
        self, authorization: DispatchAuthorization
    ) -> bool:
        """Verify a dispatch snapshot still exactly matches live durable state."""
        try:
            job = self._jobs.get_job(authorization.job_id)
        except KeyError:
            return False
        if not self._authorization_permitted(job):
            return False
        return self._jobs.verify_dispatch_authorization(
            authorization, policy_version=self._policy.policy_version
        )

    def record_runtime_event(
        self,
        job_id: str,
        event_type: str,
        *,
        actor: str,
        payload_digest: str,
    ):
        """Append a worker lifecycle event to the durable job audit chain."""
        return self._jobs.record_runtime_event(
            job_id, event_type, actor=actor, payload_digest=payload_digest
        )

    def execution_guard(self, job_id: str, *, actor: str) -> bool:
        """Adapters must poll this guard and stop when it returns False."""
        try:
            job = self._jobs.get_job(job_id)
        except KeyError:
            return False
        if not self._authorization_permitted(job):
            return False
        return self._jobs.check_execution_guard(
            job_id, actor=actor, policy_version=self._policy.policy_version
        )

    def list_jobs_for_engagement(self, engagement_id: str, *, limit: int = 100):
        return self._jobs.list_jobs_for_engagement(engagement_id, limit=limit)

    def list_job_events(self, job_id: str, *, limit: int = 100):
        return self._jobs.list_events_for_job(job_id, limit=limit)

    def cancel(self, job_id: str, *, actor: str) -> JobRecord:
        """Request cancellation in durable state; workers must observe their guard."""
        return self._jobs.request_cancel(job_id, actor=actor)

    def finish(
        self,
        job_id: str,
        status: JobStatus,
        *,
        actor: str,
        reason: str,
    ) -> JobRecord:
        if status not in {
            JobStatus.SUCCEEDED,
            JobStatus.FAILED,
            JobStatus.CANCELLED,
            JobStatus.TIMED_OUT,
        }:
            raise ValueError("finish() accepts only terminal execution outcomes.")
        return self._jobs.transition(
            job_id, status, actor=actor, reason=reason,
            policy_version=self._policy.policy_version if status == JobStatus.SUCCEEDED else None,
        )
