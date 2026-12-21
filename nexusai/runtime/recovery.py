"""Pure, fail-closed recovery decisions for durable worker executions.

This module does not mutate jobs, terminate workers, or import evidence. A
trusted supervisor and durable job store remain responsible for those actions.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Callable
from uuid import UUID

from nexusai.core.digests import sha256_digest
from nexusai.core.models import JobStatus
from nexusai.runtime.contracts import WorkerRecoverySnapshot, WorkerResult


class RecoveryDecisionKind(StrEnum):
    UNRESOLVED = "unresolved"
    TERMINATE_REQUIRED = "terminate_required"
    COMPLETION_REQUIRED = "completion_required"
    RESULT_IMPORTABLE = "result_importable"


@dataclass(frozen=True, slots=True)
class WorkerCompletionRecord:
    """Supervisor-authenticated durable completion envelope.

    The signature must be verified by a deployment trust store. This record
    binds the exact worker result digest to its job, worker, supervisor and
    launch-spec identity; it is not itself proof of signature validity.
    """

    job_id: str
    supervisor_id: str
    worker_id: str
    spec_digest: str
    result_digest: str
    completed_at: datetime
    signature: str

    def __post_init__(self) -> None:
        try:
            UUID(self.job_id)
        except (TypeError, ValueError) as exc:
            raise ValueError("Completion record job_id must be a UUID.") from exc
        for name, value, maximum in (
            ("supervisor_id", self.supervisor_id, 256),
            ("worker_id", self.worker_id, 256),
            ("signature", self.signature, 4096),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > maximum:
                raise ValueError(f"Completion record {name} is required and bounded.")
        for name, value in (("spec_digest", self.spec_digest), ("result_digest", self.result_digest)):
            if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise ValueError(f"Completion record {name} must be a lowercase SHA-256 digest.")
        if not isinstance(self.completed_at, datetime) or self.completed_at.tzinfo is None:
            raise ValueError("Completion record time must be timezone-aware.")

    @property
    def payload_digest(self) -> str:
        """Canonical digest of all signed fields, excluding the signature."""
        return sha256_digest({
            "job_id": self.job_id,
            "supervisor_id": self.supervisor_id,
            "worker_id": self.worker_id,
            "spec_digest": self.spec_digest,
            "result_digest": self.result_digest,
            "completed_at": self.completed_at.astimezone(timezone.utc).isoformat(),
        })

    def matches(self, result: WorkerResult) -> bool:
        """Bind this record to one exact result envelope."""
        return (
            isinstance(result, WorkerResult)
            and self.job_id == result.job_id
            and self.worker_id == result.worker_id
            and self.result_digest == worker_result_digest(result)
            and self.completed_at.astimezone(timezone.utc)
            == result.finished_at.astimezone(timezone.utc)
        )


@dataclass(frozen=True, slots=True)
class RecoveryDecision:
    kind: RecoveryDecisionKind
    reason: str
    snapshot_digest: str | None = None
    completion_digest: str | None = None


def worker_result_digest(result: WorkerResult) -> str:
    """Return a canonical digest of every field in a worker result."""
    if not isinstance(result, WorkerResult):
        raise TypeError("result must be a WorkerResult.")
    return sha256_digest({
        "worker_id": result.worker_id,
        "job_id": result.job_id,
        "status": result.status,
        "output_ref": result.output_ref,
        "output_bytes": result.output_bytes,
        "exit_code": result.exit_code,
        "started_at": result.started_at.astimezone(timezone.utc).isoformat(),
        "finished_at": result.finished_at.astimezone(timezone.utc).isoformat(),
        "error_code": result.error_code,
    })


def recovery_snapshot_digest(snapshot: WorkerRecoverySnapshot) -> str:
    """Return the canonical digest of a snapshot's signed payload."""
    if not isinstance(snapshot, WorkerRecoverySnapshot):
        raise TypeError("snapshot must be a WorkerRecoverySnapshot.")
    return sha256_digest({
        "job_id": snapshot.job_id,
        "supervisor_id": snapshot.supervisor_id,
        "state": snapshot.state,
        "inspected_at": snapshot.inspected_at.astimezone(timezone.utc).isoformat(),
        "worker_id": snapshot.worker_id,
        "spec_digest": snapshot.spec_digest,
    })


def decide_recovery(
    *,
    job_status: JobStatus,
    expected_job_id: str,
    expected_spec_digest: str,
    snapshot: WorkerRecoverySnapshot,
    snapshot_verifier: Callable[[WorkerRecoverySnapshot], bool],
    completion_record: WorkerCompletionRecord | None = None,
    result: WorkerResult | None = None,
    completion_verifier: Callable[[WorkerCompletionRecord], bool] | None = None,
    now: datetime | None = None,
    max_snapshot_age: timedelta = timedelta(seconds=60),
) -> RecoveryDecision:
    """Choose a conservative next action without mutating durable state.

    A running worker must be terminated and independently confirmed before
    terminal state is considered. A stopped worker needs an authenticated
    completion record matching the exact result. Every uncertainty is
    unresolved; no branch automatically relaunches a worker.
    """
    unresolved = lambda reason: RecoveryDecision(RecoveryDecisionKind.UNRESOLVED, reason)
    if job_status != JobStatus.RUNNING:
        return unresolved("Only a durably RUNNING job can enter worker recovery.")
    try:
        UUID(expected_job_id)
    except (TypeError, ValueError):
        return unresolved("Expected job identity is invalid.")
    if (
        not isinstance(expected_spec_digest, str)
        or len(expected_spec_digest) != 64
        or any(char not in "0123456789abcdef" for char in expected_spec_digest)
    ):
        return unresolved("Expected launch-spec digest is invalid.")
    if not isinstance(max_snapshot_age, timedelta) or max_snapshot_age <= timedelta(0):
        return unresolved("Snapshot freshness window is invalid.")
    if not isinstance(snapshot, WorkerRecoverySnapshot):
        return unresolved("Supervisor snapshot is missing or malformed.")
    instant = now or datetime.now(timezone.utc)
    if not isinstance(instant, datetime) or instant.tzinfo is None:
        return unresolved("Recovery clock must be timezone-aware.")
    age = instant.astimezone(timezone.utc) - snapshot.inspected_at.astimezone(timezone.utc)
    if age < timedelta(0) or age > max_snapshot_age:
        return unresolved("Supervisor snapshot is stale or from the future.")
    if snapshot.job_id != expected_job_id:
        return unresolved("Supervisor snapshot belongs to a different job.")
    try:
        trusted = callable(snapshot_verifier) and snapshot_verifier(snapshot) is True
    except Exception:
        trusted = False
    if not trusted:
        return unresolved("Supervisor snapshot signature or trust binding is invalid.")
    snapshot_digest = recovery_snapshot_digest(snapshot)
    if snapshot.state == "unknown":
        return RecoveryDecision(
            RecoveryDecisionKind.UNRESOLVED,
            "Supervisor cannot establish worker identity or liveness.",
            snapshot_digest=snapshot_digest,
        )
    if snapshot.spec_digest != expected_spec_digest:
        return RecoveryDecision(
            RecoveryDecisionKind.UNRESOLVED,
            "Supervisor snapshot launch-spec digest does not match durable authorization.",
            snapshot_digest=snapshot_digest,
        )
    if snapshot.state == "running":
        return RecoveryDecision(
            RecoveryDecisionKind.TERMINATE_REQUIRED,
            "Worker is still running; terminate and confirm the complete process tree before finalization.",
            snapshot_digest=snapshot_digest,
        )
    if completion_record is None or result is None:
        return RecoveryDecision(
            RecoveryDecisionKind.COMPLETION_REQUIRED,
            "Worker is stopped, but an authenticated durable completion record and matching result are required.",
            snapshot_digest=snapshot_digest,
        )
    if not isinstance(completion_record, WorkerCompletionRecord) or not isinstance(result, WorkerResult):
        return RecoveryDecision(
            RecoveryDecisionKind.UNRESOLVED,
            "Completion evidence is malformed.",
            snapshot_digest=snapshot_digest,
        )
    if (
        completion_record.job_id != expected_job_id
        or completion_record.supervisor_id != snapshot.supervisor_id
        or completion_record.worker_id != snapshot.worker_id
        or completion_record.spec_digest != expected_spec_digest
        or not completion_record.matches(result)
    ):
        return RecoveryDecision(
            RecoveryDecisionKind.UNRESOLVED,
            "Completion record does not bind the stopped worker to the exact durable job and result.",
            snapshot_digest=snapshot_digest,
        )
    try:
        trusted_completion = (
            callable(completion_verifier)
            and completion_verifier(completion_record) is True
        )
    except Exception:
        trusted_completion = False
    if not trusted_completion:
        return RecoveryDecision(
            RecoveryDecisionKind.UNRESOLVED,
            "Completion record signature or supervisor trust binding is invalid.",
            snapshot_digest=snapshot_digest,
        )
    return RecoveryDecision(
        RecoveryDecisionKind.RESULT_IMPORTABLE,
        "Stopped worker and authenticated completion evidence match; result may be imported by a separate guarded workflow.",
        snapshot_digest=snapshot_digest,
        completion_digest=completion_record.payload_digest,
    )
