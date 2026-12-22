"""Lifecycle coordinator for policy-bound isolated workers.

This module coordinates an injected trusted supervisor and administrator-
controlled adapter manifest registry. It does not implement containerization,
process creation, firewall rules, or security-tool adapters.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from nexusai.core.digests import sha256_digest
from nexusai.core.models import JobStatus
from nexusai.evidence.service import EvidenceKind, EvidenceRef, EvidenceService, RedactionState
from nexusai.orchestrator.service import JobCoordinator
from nexusai.observations.service import ObservationRecord, ObservationService
from nexusai.runtime.contracts import (
    HostResourceCeiling,
    WorkerLaunchSpec,
    WorkerResult,
    WorkerSupervisor,
    WorkerTerminationUnconfirmed,
)
from nexusai.runtime.dispatch_gate import (
    VerifiedWorker,
    prepare_verified_worker,
    start_verified_worker,
)
from nexusai.runtime.manifest import AdapterManifestRegistry


class WorkerDispatchError(RuntimeError):
    """Raised when worker lifecycle or result validation fails."""


@dataclass(frozen=True, slots=True)
class DispatchOutcome:
    result: WorkerResult
    job_status: JobStatus
    evidence: EvidenceRef | None = None
    observation: ObservationRecord | None = None
    observation_error: str | None = None


class WorkerDispatcher:
    """Run one job through manifest validation and the fail-closed worker gates."""

    def __init__(
        self,
        coordinator: JobCoordinator,
        supervisor: WorkerSupervisor,
        manifest_registry: AdapterManifestRegistry,
        evidence_service: EvidenceService,
        observation_service: ObservationService,
        *,
        host_resource_ceiling: HostResourceCeiling = HostResourceCeiling(),
        actor: str = "nexusai-runtime",
    ) -> None:
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required.")
        if not isinstance(manifest_registry, AdapterManifestRegistry):
            raise TypeError("An administrator-controlled AdapterManifestRegistry is required.")
        if not isinstance(evidence_service, EvidenceService):
            raise TypeError("An encrypted, access-controlled EvidenceService is required.")
        if not isinstance(observation_service, ObservationService):
            raise TypeError("An ObservationService is required for tool-reported result linkage.")
        if observation_service.evidence_service is not evidence_service:
            raise ValueError("Dispatcher and ObservationService must share the exact EvidenceService instance.")
        if not isinstance(host_resource_ceiling, HostResourceCeiling):
            raise TypeError("host_resource_ceiling must be a HostResourceCeiling.")
        self._coordinator = coordinator
        self._supervisor = supervisor
        self._manifests = manifest_registry
        self._evidence = evidence_service
        self._observations = observation_service
        self._host_limits = host_resource_ceiling
        self._actor = actor

    @property
    def actor(self) -> str:
        """Configured runtime service identity used for lifecycle audit events."""
        return self._actor

    def dispatch(self, spec: WorkerLaunchSpec) -> DispatchOutcome:
        """Validate, attest, start, wait, validate and finalize one job.

        The job must already be RUNNING in the durable store. Manifest
        validation and a live durable-authorization check occur before any
        worker is provisioned. The supervisor is a trusted deployment
        dependency; this class does not claim to implement isolation.
        """
        if not isinstance(spec, WorkerLaunchSpec):
            raise TypeError("spec must be a WorkerLaunchSpec.")

        guard: Callable[[], bool] = lambda: self._coordinator.execution_guard(
            spec.job_id, actor=self._actor
        )
        verifier = self._coordinator.verify_dispatch_authorization
        verified: VerifiedWorker | None = None
        start_gate_failed = False
        worker_finished = False
        try:
            if not self._host_limits.permits(spec.limits, spec.budget):
                self._coordinator.record_runtime_event(
                    spec.job_id,
                    "worker.dispatch_denied",
                    actor=self._actor,
                    payload_digest=sha256_digest({
                        "reason": "host_resource_ceiling",
                        "spec_digest": spec.spec_digest,
                    }),
                )
                raise WorkerDispatchError(
                    "Worker resource request exceeds the configured host ceiling."
                )
            if spec.limits.output_bytes > self._evidence.max_bytes:
                self._coordinator.record_runtime_event(
                    spec.job_id,
                    "worker.dispatch_denied",
                    actor=self._actor,
                    payload_digest=sha256_digest({
                        "reason": "evidence_output_ceiling",
                        "spec_digest": spec.spec_digest,
                    }),
                )
                raise WorkerDispatchError(
                    "Worker output ceiling exceeds the configured evidence backend limit."
                )
            authorization = self._coordinator.dispatch_authorization(spec.job_id)
            if self._manifests.validate(spec, authorization) is not True:
                self._coordinator.record_runtime_event(
                    spec.job_id,
                    "worker.dispatch_denied",
                    actor=self._actor,
                    payload_digest=sha256_digest({
                        "reason": "adapter_manifest_rejected",
                        "spec_digest": spec.spec_digest,
                    }),
                )
                raise WorkerDispatchError(
                    "Worker launch specification is not authorized by a trusted adapter manifest."
                )
            verified = prepare_verified_worker(
                self._supervisor,
                spec,
                authorization,
                current_policy_version=authorization.policy_version,
                execution_guard=guard,
                authorization_verifier=verifier,
            )
            self._coordinator.record_runtime_event(
                spec.job_id,
                "worker.attested",
                actor=self._actor,
                payload_digest=sha256_digest({
                    "worker_id": verified.attestation.worker_id,
                    "supervisor_id": verified.attestation.supervisor_id,
                    "spec_digest": verified.spec_digest,
                    "image_digest": verified.attestation.image_digest,
                    "challenge": verified.challenge,
                    "attestation_expires_at": verified.attestation.expires_at.isoformat(),
                }),
            )
            if (
                self._manifests.validate(spec, authorization) is not True
                or verifier(authorization) is not True
                or guard() is not True
            ):
                self._coordinator.record_runtime_event(
                    spec.job_id,
                    "worker.dispatch_denied",
                    actor=self._actor,
                    payload_digest=sha256_digest({
                        "reason": "prestart_recheck_failed",
                        "spec_digest": spec.spec_digest,
                    }),
                )
                raise WorkerDispatchError(
                    "Manifest, durable authorization or execution guard changed before worker start."
                )
            try:
                start_verified_worker(
                    self._supervisor,
                    verified,
                    spec,
                    authorization,
                    current_policy_version=authorization.policy_version,
                    execution_guard=guard,
                    authorization_verifier=verifier,
                )
            except Exception:
                # The start gate owns cleanup for every failure inside its boundary.
                start_gate_failed = True
                raise
            self._coordinator.record_runtime_event(
                spec.job_id,
                "worker.started",
                actor=self._actor,
                payload_digest=sha256_digest({
                    "worker_id": verified.attestation.worker_id,
                    "spec_digest": spec.spec_digest,
                }),
            )
            result = self._supervisor.wait(
                verified.handle,
                timeout_seconds=min(
                    spec.limits.timeout_seconds,
                    spec.budget.timeout_seconds,
                ),
                execution_guard=guard,
            )
            worker_finished = True
            self._validate_result(result, spec, verified.attestation.worker_id)
            self._coordinator.record_runtime_event(
                spec.job_id,
                "worker.completed",
                actor=self._actor,
                payload_digest=sha256_digest({
                    "worker_id": result.worker_id,
                    "job_id": result.job_id,
                    "status": result.status,
                    "output_bytes": result.output_bytes,
                    "exit_code": result.exit_code,
                    "error_code": result.error_code,
                    "started_at": result.started_at.isoformat(),
                    "finished_at": result.finished_at.isoformat(),
                }),
            )
            evidence = self._capture_output(result, spec, verified.handle)
            if evidence is not None:
                self._coordinator.record_runtime_event(
                    spec.job_id,
                    "worker.output_captured",
                    actor=self._actor,
                    payload_digest=evidence.sha256,
                )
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
            observation = None
            observation_error = None
            if evidence is not None:
                try:
                    observation = self._observations.ingest_evidence(
                        evidence_id=evidence.evidence_id,
                        job_id=spec.job_id,
                        adapter_id=spec.adapter_id,
                        adapter_version=spec.adapter_version,
                        kind="scanner_report",
                        actor=self._actor,
                    )
                except Exception as exc:
                    observation_error = type(exc).__name__
                    try:
                        self._coordinator.record_runtime_event(
                            spec.job_id,
                            "worker.observation_link_failed",
                            actor=self._actor,
                            payload_digest=sha256_digest({
                                "error_type": observation_error,
                                "evidence_id": evidence.evidence_id,
                            }),
                        )
                    except Exception:
                        observation_error = "ObservationLinkAndAuditFailed"
                else:
                    try:
                        self._coordinator.record_runtime_event(
                            spec.job_id,
                            "worker.observation_linked",
                            actor=self._actor,
                            payload_digest=observation.payload_digest,
                        )
                    except Exception as exc:
                        observation_error = "ObservationAuditEventFailed"
                        try:
                            self._coordinator.record_runtime_event(
                                spec.job_id,
                                "worker.observation_audit_failed",
                                actor=self._actor,
                                payload_digest=sha256_digest({
                                    "error_type": type(exc).__name__,
                                    "observation_id": observation.observation_id,
                                }),
                            )
                        except Exception:
                            observation_error = "ObservationAuditAndFailureEventFailed"
            return DispatchOutcome(
                result=result,
                job_status=final.status,
                evidence=evidence,
                observation=observation,
                observation_error=observation_error,
            )
        except Exception as exc:
            if isinstance(exc, WorkerTerminationUnconfirmed):
                try:
                    self._coordinator.record_runtime_event(
                        spec.job_id,
                        "worker.termination_failed",
                        actor=self._actor,
                        payload_digest=sha256_digest({
                            "spec_digest": spec.spec_digest,
                            "reason": "supervisor_cleanup_unconfirmed",
                        }),
                    )
                except Exception:
                    pass
                # Keep the job RUNNING: the worker may still be alive.
                raise WorkerDispatchError(
                    "CRITICAL: worker termination is unconfirmed; job remains RUNNING for reconciliation."
                ) from exc
            cleanup_audit_error = None
            if (
                not worker_finished
                and verified is not None
                and not start_gate_failed
            ):
                try:
                    self._stop_or_raise(verified.handle, exc)
                except WorkerTerminationUnconfirmed as cleanup_exc:
                    try:
                        self._coordinator.record_runtime_event(
                            spec.job_id,
                            "worker.termination_failed",
                            actor=self._actor,
                            payload_digest=sha256_digest({
                                "worker_id": verified.attestation.worker_id,
                                "reason": "worker_lifecycle_error",
                            }),
                        )
                    except Exception:
                        pass
                    raise WorkerDispatchError(
                        "CRITICAL: worker termination is unconfirmed; job remains RUNNING for reconciliation."
                    ) from cleanup_exc
                try:
                    self._coordinator.record_runtime_event(
                        spec.job_id,
                        "worker.termination_confirmed",
                        actor=self._actor,
                        payload_digest=sha256_digest({
                            "worker_id": verified.attestation.worker_id,
                            "reason": "worker_lifecycle_error",
                        }),
                    )
                except Exception as audit_exc:
                    cleanup_audit_error = audit_exc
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
            if cleanup_audit_error is not None:
                raise WorkerDispatchError(
                    "Worker stopped, but the cleanup audit event could not be recorded."
                ) from cleanup_audit_error
            if isinstance(exc, WorkerDispatchError):
                raise
            raise WorkerDispatchError("Worker lifecycle failed.") from exc

    def _capture_output(
        self,
        result: WorkerResult,
        spec: WorkerLaunchSpec,
        worker_handle: str,
    ) -> EvidenceRef | None:
        if result.output_bytes == 0:
            return None
        if not isinstance(result.output_ref, str) or not result.output_ref.strip():
            raise WorkerDispatchError("Non-empty worker output requires an opaque output reference.")
        maximum = min(
            spec.limits.output_bytes,
            spec.budget.max_output_bytes,
            self._evidence.max_bytes,
        )
        try:
            content = self._supervisor.read_output(
                worker_handle, result.output_ref, max_bytes=maximum
            )
        except Exception as exc:
            raise WorkerDispatchError("Supervisor could not retrieve bounded worker output.") from exc
        if not isinstance(content, bytes) or len(content) != result.output_bytes or len(content) > maximum:
            raise WorkerDispatchError("Retrieved worker output does not match the declared bounded result.")
        try:
            return self._evidence.capture(
                content,
                engagement_id=spec.engagement_id,
                source_job_id=spec.job_id,
                kind=EvidenceKind.SCANNER_REPORT,
                media_type="application/octet-stream",
                created_by=self._actor,
                redaction_state=RedactionState.NOT_REVIEWED,
            )
        except Exception as exc:
            raise WorkerDispatchError("Worker output could not be committed to the evidence service.") from exc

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
            raise WorkerTerminationUnconfirmed(
                "CRITICAL: worker termination and forced kill were not confirmed."
            ) from kill_error
        raise WorkerTerminationUnconfirmed(
            "CRITICAL: worker termination and forced kill were not confirmed."
        ) from cause
