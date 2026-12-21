"""Lifecycle coordinator for policy-bound isolated workers.

This module coordinates an injected trusted supervisor. It does not implement
containerization, process creation, firewall rules, or security-tool adapters.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from nexusai.core.models import JobStatus
from nexusai.orchestrator.service import JobCoordinator
from nexusai.runtime.contracts import (
    WorkerLaunchSpec,
    WorkerResult,
    WorkerSupervisor,
)
from nexusai.runtime.dispatch_gate import (
    DispatchAuthorization,
    VerifiedWorker,
    prepare_verified_worker,
    start_verified_worker,
)


class WorkerDispatchError(RuntimeError):
    """Raised when worker lifecycle or result validation fails."""


@dataclass(frozen=True, slots=True)
class DispatchOutcome:
    result: WorkerResult
    job_status: JobStatus


class WorkerDispatcher:
    """Run one already-planned worker through the fail-closed lifecycle."""

    def __init__(
        self,
        coordinator: JobCoordinator,
        supervisor: WorkerSupervisor,
        *,
        launch_spec_validator: Callable[[WorkerLaunchSpec, DispatchAuthorization], bool],
        actor: str = "nexusai-runtime",
    ) -> None:
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required.")
        if not callable(launch_spec_validator):
            raise TypeError("launch_spec_validator is required and must be callable.")
        self._coordinator = coordinator
        self._supervisor = supervisor
        self._launch_spec_validator = launch_spec_validator
        self._actor = actor

    def dispatch(self, spec: WorkerLaunchSpec) -> DispatchOutcome:
        """Authorize, attest, start, wait, validate and finalize one job.

        The job must already be RUNNING in the durable store. This method
        cannot create policy approval and accepts no authorization from an AI
        response. The supervisor is a trusted deployment dependency.
        """
        if not isinstance(spec, WorkerLaunchSpec):
            raise TypeError("spec must be a WorkerLaunchSpec.")

        guard: Callable[[], bool] = lambda: self._coordinator.execution_guard(
            spec.job_id, actor=self._actor
        )
        verified: VerifiedWorker | None = None
        started = False
        try:
            authorization = self._coordinator.dispatch_authorization(spec.job_id)
            if self._launch_spec_validator(spec, authorization) is not True:
                raise WorkerDispatchError(
                    "Launch specification is not approved by the trusted adapter manifest validator."
                )
            verified = prepare_verified_worker(
                self._supervisor,
                spec,
                authorization,
                current_policy_version=authorization.policy_version,
                execution_guard=guard,
                authorization_verifier=self._coordinator.verify_dispatch_authorization,
            )
            start_verified_worker(
                self._supervisor,
                verified,
                spec,
                authorization,
                current_policy_version=authorization.policy_version,
                execution_guard=guard,
                authorization_verifier=self._coordinator.verify_dispatch_authorization,
            )
            started = True

            result = self._supervisor.wait(
                verified.handle,
                timeout_seconds=min(
                    spec.limits.timeout_seconds,
                    spec.budget.timeout_seconds,
                ),
                execution_guard=guard,
            )
            self._confirm_stopped(verified.handle)
            started = False
            self._validate_result(result, spec, verified.attestation.worker_id)
            if result.status == "succeeded" and guard() is not True:
                raise WorkerDispatchError(
                    "Execution guard no longer permits successful completion."
                )
            terminal = {
                "succeeded": JobStatus.SUCCEEDED,
                "failed": JobStatus.FAILED,
                "cancelled": JobStatus.CANCELLED,
                "timed_out": JobStatus.TIMED_OUT,
                "partial": JobStatus.FAILED,
            }[result.status]
            final = self._coordinator.finish(
                spec.job_id,
                terminal,
                actor=self._actor,
                reason=f"worker_{result.status}",
            )
            return DispatchOutcome(result=result, job_status=final.status)
        except Exception as exc:
            if started and verified is not None:
                self._stop_or_raise(verified.handle, exc)
            try:
                current = self._coordinator.get_job(spec.job_id)
                if current.status == JobStatus.RUNNING:
                    cancelled = current.cancel_requested
                    if not cancelled:
                        try:
                            cancelled = guard() is not True
                        except Exception:
                            cancelled = True
                    self._coordinator.finish(
                        spec.job_id,
                        JobStatus.CANCELLED if cancelled else JobStatus.FAILED,
                        actor=self._actor,
                        reason="worker_lifecycle_error",
                    )
            except Exception as state_error:
                raise WorkerDispatchError(
                    "Worker lifecycle failed and durable job finalization also failed."
                ) from state_error
            if isinstance(exc, WorkerDispatchError):
                raise
            raise WorkerDispatchError("Worker lifecycle failed.") from exc

    @staticmethod
    def _validate_result(
        result: WorkerResult,
        spec: WorkerLaunchSpec,
        expected_worker_id: str,
    ) -> None:
        if not isinstance(result, WorkerResult):
            raise WorkerDispatchError("Supervisor returned an invalid worker result.")
        if result.job_id != spec.job_id or result.worker_id != expected_worker_id:
            raise WorkerDispatchError("Worker result identity does not match the dispatched job.")
        output_limit = min(spec.limits.output_bytes, spec.budget.max_output_bytes)
        if result.output_bytes > output_limit:
            raise WorkerDispatchError("Worker result exceeded the authorized output limit.")
        if result.status == "succeeded" and result.exit_code != 0:
            raise WorkerDispatchError("Successful worker result must have exit code zero.")
        if result.status in {"failed", "timed_out"} and not result.error_code:
            raise WorkerDispatchError("Failed worker result must include a stable error code.")

    def _confirm_stopped(self, handle: str) -> None:
        """Require confirmed process-tree cleanup after the supervisor wait."""
        try:
            if self._supervisor.terminate(handle, reason="worker_completed") is True:
                return
        except Exception:
            pass
        try:
            if self._supervisor.kill(handle, reason="worker_completed") is True:
                return
        except Exception as kill_error:
            raise WorkerDispatchError(
                "CRITICAL: completed worker cleanup could not be confirmed."
            ) from kill_error
        raise WorkerDispatchError(
            "CRITICAL: completed worker cleanup could not be confirmed."
        )

    def _stop_or_raise(self, handle: str, cause: Exception) -> None:
        try:
            if self._supervisor.terminate(
                handle, reason="worker_lifecycle_error"
            ) is True:
                return
        except Exception:
            pass
        try:
            if self._supervisor.kill(handle, reason="worker_lifecycle_error") is True:
                return
        except Exception as kill_error:
            raise WorkerDispatchError(
                "CRITICAL: worker termination and forced kill were not confirmed."
            ) from kill_error
        raise WorkerDispatchError(
            "CRITICAL: worker termination and forced kill were not confirmed."
        ) from cause
