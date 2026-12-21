"""Isolated worker contracts and fail-closed dispatch primitives.

No concrete process launcher or isolation supervisor is shipped here.
"""
from nexusai.runtime.contracts import (
    EgressDestination, FilesystemMount, HostResourceCeiling, IsolationAttestation, NetworkEgressPolicy,
    WorkerLaunchSpec, WorkerLimits, WorkerResult, WorkerSupervisor,
    WorkerTerminationUnconfirmed,
)
from nexusai.runtime.manifest import AdapterManifest, AdapterManifestRegistry
from nexusai.runtime.dispatch_gate import (
    DispatchAuthorization, VerifiedWorker,
    prepare_verified_worker, start_verified_worker,
)

__all__ = [
    "AdapterManifest", "AdapterManifestRegistry", "DispatchAuthorization",
    "EgressDestination", "FilesystemMount", "HostResourceCeiling", "IsolationAttestation",
    "NetworkEgressPolicy", "VerifiedWorker", "WorkerLaunchSpec",
    "WorkerLimits", "WorkerResult", "WorkerSupervisor", "WorkerTerminationUnconfirmed",
    "prepare_verified_worker", "start_verified_worker",
]
