"""Isolated worker contracts and fail-closed dispatch orchestration.

No concrete process launcher or isolation supervisor is shipped here.
"""
from nexusai.runtime.contracts import (
    EgressDestination, FilesystemMount, IsolationAttestation, NetworkEgressPolicy,
    WorkerLaunchSpec, WorkerLimits, WorkerResult, WorkerSupervisor,
)
from nexusai.runtime.manifest import AdapterManifest, AdapterManifestRegistry
from nexusai.runtime.dispatch_gate import (
    DispatchAuthorization, VerifiedWorker,
    prepare_verified_worker, start_verified_worker,
)
from nexusai.runtime.dispatcher import (
    DispatchOutcome, WorkerDispatcher, WorkerDispatchError,
)

__all__ = [
    "AdapterManifest", "AdapterManifestRegistry", "DispatchAuthorization",
    "DispatchOutcome", "EgressDestination", "FilesystemMount",
    "IsolationAttestation", "NetworkEgressPolicy", "VerifiedWorker",
    "WorkerDispatcher", "WorkerDispatchError", "WorkerLaunchSpec",
    "WorkerLimits", "WorkerResult", "WorkerSupervisor",
    "prepare_verified_worker", "start_verified_worker",
]
