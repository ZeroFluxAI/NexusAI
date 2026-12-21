"""Fail-closed launch gate for an injected, trusted worker supervisor.

This gate verifies policy/job binding and supervisor attestation. It does not
implement container/process isolation and cannot make an untrusted supervisor
safe. No adapter code is invoked by this module.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable
from uuid import UUID

from nexusai.runtime.contracts import (
    IsolationAttestation,
    WorkerContractError,
    WorkerLaunchSpec,
    WorkerSupervisor,
)


@dataclass(frozen=True, slots=True)
class DispatchAuthorization:
    job_id: str
    request_digest: str
    policy_decision_id: str
    policy_version: str
    policy_expires_at: datetime
    approval_id: str | None = None

    def __post_init__(self) -> None:
        try:
            UUID(self.job_id)
            UUID(self.policy_decision_id)
            if self.approval_id is not None:
                UUID(self.approval_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise WorkerContractError("Dispatch authorization IDs must be UUIDs.") from exc
        if len(self.request_digest) != 64:
            raise WorkerContractError("Dispatch request digest must be SHA-256.")
        try:
            int(self.request_digest, 16)
        except ValueError as exc:
            raise WorkerContractError("Dispatch request digest is malformed.") from exc
        if not self.policy_version.strip():
            raise WorkerContractError("Policy version is required.")
        if self.policy_expires_at.tzinfo is None:
            raise WorkerContractError("Policy expiry must be timezone-aware.")


@dataclass(frozen=True, slots=True)
class VerifiedWorker:
    handle: str
    attestation: IsolationAttestation


def _authorization_is_fresh(
    authorization: DispatchAuthorization,
    spec: WorkerLaunchSpec,
    *,
    current_policy_version: str,
    now: datetime,
) -> bool:
    return (
        authorization.job_id == spec.job_id
        and authorization.request_digest == spec.request_digest
        and authorization.policy_version == current_policy_version
        and authorization.policy_expires_at > now
    )


def launch_verified_worker(
    supervisor: WorkerSupervisor,
    spec: WorkerLaunchSpec,
    authorization: DispatchAuthorization,
    *,
    current_policy_version: str,
    execution_guard: Callable[[], bool],
) -> VerifiedWorker:
    """Launch only after fresh authorization and verified isolation attestation.

    The caller must still avoid sending tool input until this function returns.
    The execution_guard must consult the durable job store for cancellation and
    current policy-lease state. Any failure after launch triggers termination.
    """
    now = datetime.now(timezone.utc)
    if not _authorization_is_fresh(
        authorization, spec, current_policy_version=current_policy_version, now=now
    ):
        raise WorkerContractError("Dispatch authorization is stale or mismatched.")
    if not callable(execution_guard) or not execution_guard():
        raise WorkerContractError("Execution guard denied dispatch.")

    handle = supervisor.launch(spec)
    if not isinstance(handle, str) or not handle.strip():
        raise WorkerContractError("Supervisor did not return a valid worker handle.")

    try:
        attestation = supervisor.attest(handle)
        if not isinstance(attestation, IsolationAttestation):
            raise WorkerContractError("Supervisor returned an invalid isolation attestation.")
        if supervisor.verify_attestation(attestation) is not True:
            raise WorkerContractError("Supervisor attestation signature is not trusted.")
        if not attestation.satisfies(spec):
            raise WorkerContractError("Isolation attestation is stale or does not satisfy the launch contract.")

        now = datetime.now(timezone.utc)
        if not _authorization_is_fresh(
            authorization, spec, current_policy_version=current_policy_version, now=now
        ):
            raise WorkerContractError("Policy authorization expired during worker startup.")
        if not execution_guard():
            raise WorkerContractError("Execution guard denied dispatch after worker startup.")
        return VerifiedWorker(handle=handle, attestation=attestation)
    except Exception:
        try:
            terminated = supervisor.terminate(handle, reason="dispatch_gate_failed")
        except Exception:
            terminated = False
        if not terminated:
            try:
                supervisor.kill(handle, reason="dispatch_gate_failed")
            except Exception:
                pass
        raise
