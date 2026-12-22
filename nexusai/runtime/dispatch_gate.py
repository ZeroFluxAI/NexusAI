"""Fail-closed worker provisioning and start gate.

A supervisor must provision a dormant sandbox first. The tool executable must
not start until the supervisor's isolation attestation and policy lease have
both been verified.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable
from uuid import UUID, uuid4

from nexusai.core.models import ResourceBudget, RiskLevel
from nexusai.runtime.contracts import (
    IsolationAttestation,
    WorkerContractError,
    WorkerLaunchSpec,
    WorkerTerminationUnconfirmed,
    WorkerSupervisor,
)


@dataclass(frozen=True, slots=True)
class DispatchAuthorization:
    job_id: str
    engagement_id: str
    capability_id: str
    adapter_id: str
    adapter_version: str
    capability_version: str
    risk_level: RiskLevel
    approved_addresses: tuple[str, ...]
    request_digest: str
    budget: ResourceBudget
    policy_decision_id: str
    policy_version: str
    policy_expires_at: datetime
    approval_id: str | None = None
    request_ref: str | None = None
    scope_digest: str = ""

    def __post_init__(self) -> None:
        try:
            UUID(self.job_id)
            UUID(self.engagement_id)
            UUID(self.policy_decision_id)
            if self.approval_id is not None:
                UUID(self.approval_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise WorkerContractError("Dispatch authorization IDs must be UUIDs.") from exc
        if any(not isinstance(value, str) or not value.strip() for value in (
            self.capability_id, self.adapter_id, self.adapter_version, self.capability_version
        )):
            raise WorkerContractError("Capability and adapter identity/version fields are required.")
        if not isinstance(self.risk_level, RiskLevel):
            raise WorkerContractError("Authorized risk level must be a RiskLevel.")
        if not isinstance(self.approved_addresses, tuple) or len(self.approved_addresses) > 8192:
            raise WorkerContractError("Approved egress addresses must be a bounded immutable tuple.")
        for address in self.approved_addresses:
            try:
                parsed = ipaddress.ip_address(address)
            except (ValueError, TypeError) as exc:
                raise WorkerContractError("Approved egress address is not an IP literal.") from exc
            if parsed.compressed != address:
                raise WorkerContractError("Approved egress addresses must be canonical.")
        if len(set(self.approved_addresses)) != len(self.approved_addresses):
            raise WorkerContractError("Approved egress addresses must be unique.")
        if not isinstance(self.budget, ResourceBudget):
            raise WorkerContractError("Dispatch budget must come from the durable job record.")
        if not isinstance(self.request_digest, str) or len(self.request_digest) != 64:
            raise WorkerContractError("Dispatch request digest must be SHA-256.")
        try:
            int(self.request_digest, 16)
        except ValueError as exc:
            raise WorkerContractError("Dispatch request digest is malformed.") from exc
        if (
            not isinstance(self.scope_digest, str)
            or (self.scope_digest and (
                len(self.scope_digest) != 64
                or any(char not in "0123456789abcdef" for char in self.scope_digest)
            ))
        ):
            raise WorkerContractError("Dispatch scope digest must be lowercase SHA-256.")
        if self.request_ref is not None:
            if not self.scope_digest:
                raise WorkerContractError("Dispatch authorization is missing its scope digest.")
            try:
                request_reference = UUID(hex=self.request_ref)
            except (ValueError, TypeError, AttributeError) as exc:
                raise WorkerContractError("Request reference must be an opaque UUID-hex value.") from exc
            if request_reference.hex != self.request_ref:
                raise WorkerContractError("Request reference must be canonical lowercase UUID hex.")
        if not isinstance(self.policy_version, str) or not self.policy_version.strip():
            raise WorkerContractError("Policy version is required.")
        if not isinstance(self.policy_expires_at, datetime) or self.policy_expires_at.tzinfo is None:
            raise WorkerContractError("Policy expiry must be timezone-aware.")


@dataclass(frozen=True, slots=True)
class VerifiedWorker:
    handle: str
    attestation: IsolationAttestation
    spec_digest: str
    challenge: str


def _authorization_is_fresh(
    authorization: DispatchAuthorization,
    spec: WorkerLaunchSpec,
    *,
    current_policy_version: str,
    now: datetime,
) -> bool:
    return (
        authorization.job_id == spec.job_id
        and authorization.engagement_id == spec.engagement_id
        and authorization.capability_id == spec.capability_id
        and authorization.adapter_id == spec.adapter_id
        and authorization.adapter_version == spec.adapter_version
        and authorization.capability_version == spec.capability_version
        and authorization.risk_level == spec.risk_level
        and {
            destination.address for destination in spec.network.allowed_destinations
        }.issubset(set(authorization.approved_addresses))
        and authorization.request_digest == spec.request_digest
        and authorization.budget == spec.budget
        and authorization.policy_version == current_policy_version
        and authorization.policy_expires_at > now
        and (
            spec.risk_level not in {RiskLevel.HIGH, RiskLevel.CRITICAL}
            or authorization.approval_id is not None
        )
    )


def _require_authorization(
    authorization: DispatchAuthorization,
    spec: WorkerLaunchSpec,
    *,
    current_policy_version: str,
    execution_guard: Callable[[], bool],
    authorization_verifier: Callable[[DispatchAuthorization], bool],
) -> None:
    now = datetime.now(timezone.utc)
    if not _authorization_is_fresh(
        authorization, spec, current_policy_version=current_policy_version, now=now
    ):
        raise WorkerContractError("Dispatch authorization is stale or mismatched.")
    if not callable(authorization_verifier) or authorization_verifier(authorization) is not True:
        raise WorkerContractError("Dispatch authorization is not present in live durable state.")
    if not callable(execution_guard) or execution_guard() is not True:
        raise WorkerContractError("Execution guard denied dispatch.")


def prepare_verified_worker(
    supervisor: WorkerSupervisor,
    spec: WorkerLaunchSpec,
    authorization: DispatchAuthorization,
    *,
    current_policy_version: str,
    execution_guard: Callable[[], bool],
    authorization_verifier: Callable[[DispatchAuthorization], bool],
) -> VerifiedWorker:
    """Provision a dormant sandbox and verify its signed isolation attestation.

    The supervisor's provision() operation must not start the tool executable.
    Dispatch authorization must be loaded from the authoritative durable job
    store, never from model output or an untrusted caller.
    """
    _require_authorization(
        authorization, spec, current_policy_version=current_policy_version,
        execution_guard=execution_guard,
        authorization_verifier=authorization_verifier,
    )
    handle = supervisor.provision(spec)
    if not isinstance(handle, str) or not handle.strip():
        raise WorkerContractError("Supervisor did not return a valid worker handle.")

    challenge = str(uuid4())
    try:
        attestation = supervisor.attest(handle, challenge=challenge)
        if not isinstance(attestation, IsolationAttestation):
            raise WorkerContractError("Supervisor returned an invalid isolation attestation.")
        if attestation.nonce != challenge:
            raise WorkerContractError("Supervisor attestation challenge does not match.")
        if supervisor.verify_attestation(
            attestation, worker_handle=handle, challenge=challenge
        ) is not True:
            raise WorkerContractError("Supervisor attestation signature is not trusted.")
        if not attestation.satisfies(spec):
            raise WorkerContractError("Isolation attestation is stale or does not satisfy the launch contract.")
        _require_authorization(
            authorization, spec, current_policy_version=current_policy_version,
            execution_guard=execution_guard,
            authorization_verifier=authorization_verifier,
        )
        return VerifiedWorker(handle=handle, attestation=attestation, spec_digest=spec.spec_digest, challenge=challenge)
    except Exception:
        _stop_untrusted_worker(supervisor, handle)
        raise


def start_verified_worker(
    supervisor: WorkerSupervisor,
    worker: VerifiedWorker,
    spec: WorkerLaunchSpec,
    authorization: DispatchAuthorization,
    *,
    current_policy_version: str,
    execution_guard: Callable[[], bool],
    authorization_verifier: Callable[[DispatchAuthorization], bool],
) -> None:
    """Start the tool only after rechecking policy and the verified dormant worker."""
    try:
        if worker.spec_digest != spec.spec_digest or not worker.attestation.satisfies(spec):
            raise WorkerContractError("Verified worker no longer matches the launch specification.")
        if worker.attestation.nonce != worker.challenge:
            raise WorkerContractError("Worker attestation challenge is invalid.")
        if supervisor.verify_attestation(
            worker.attestation, worker_handle=worker.handle, challenge=worker.challenge
        ) is not True:
            raise WorkerContractError("Worker attestation signature is no longer trusted.")
        _require_authorization(
            authorization, spec, current_policy_version=current_policy_version,
            execution_guard=execution_guard,
            authorization_verifier=authorization_verifier,
        )
        if supervisor.start(worker.handle, spec) is not True:
            raise WorkerContractError("Supervisor refused to start the verified worker.")
    except Exception:
        _stop_untrusted_worker(supervisor, worker.handle)
        raise


def _stop_untrusted_worker(supervisor: WorkerSupervisor, handle: str) -> None:
    """Require confirmed cleanup; never silently swallow an orphaned worker."""
    try:
        if supervisor.terminate(handle, reason="dispatch_gate_failed") is True:
            return
    except Exception as terminate_error:
        first_error = terminate_error
    else:
        first_error = None
    try:
        if supervisor.kill(handle, reason="dispatch_gate_failed") is True:
            return
    except Exception as kill_error:
        raise WorkerTerminationUnconfirmed(
            "CRITICAL: supervisor could not confirm worker termination or kill."
        ) from kill_error
    raise WorkerTerminationUnconfirmed(
        "CRITICAL: supervisor did not confirm worker termination or kill."
    ) from first_error
