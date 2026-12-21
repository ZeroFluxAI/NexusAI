"""Bridge curated executable argv builders to authorized isolated worker specs."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from nexusai.adapters.executable import (
    EXECUTABLE_ADAPTERS, AdapterCommand, ExecutableAdapterRegistry,
)
from nexusai.core.models import JobStatus
from nexusai.orchestrator.service import JobCoordinator
from nexusai.runtime.contracts import (
    FilesystemMount, NetworkEgressPolicy, WorkerLaunchSpec, WorkerLimits,
)
from nexusai.runtime.dispatch_gate import DispatchAuthorization
from nexusai.runtime.dispatcher import DispatchOutcome, WorkerDispatcher


NetworkPolicyResolver = Callable[
    [DispatchAuthorization, Mapping[str, object]], NetworkEgressPolicy,
]
MountResolver = Callable[
    [DispatchAuthorization, Mapping[str, object]], tuple[FilesystemMount, ...],
]
ParameterBinder = Callable[[Mapping[str, object], tuple[str, ...], tuple[str, ...]], Mapping[str, object]]
TargetExtractor = Callable[[Mapping[str, object]], tuple[str, ...]]
OperationExtractor = Callable[[Mapping[str, object]], tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class WorkerAdapterProfile:
    """Administrator-owned runtime profile for one executable adapter."""

    tool_id: str
    adapter_id: str
    adapter_version: str
    capability_id: str
    capability_version: str
    image_digest: str
    limits: WorkerLimits
    network_policy_resolver: NetworkPolicyResolver
    mount_resolver: MountResolver
    parameter_binder: ParameterBinder
    target_extractor: TargetExtractor
    operation_extractor: OperationExtractor
    environment_names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for field in (
            "tool_id", "adapter_id", "adapter_version",
            "capability_id", "capability_version", "image_digest",
        ):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip() or len(value) > 512:
                raise ValueError(f"{field} must be a bounded non-empty string.")
        if not self.image_digest.startswith("sha256:") or len(self.image_digest) != 71:
            raise ValueError("image_digest must be a pinned sha256 image digest.")
        if not isinstance(self.limits, WorkerLimits):
            raise TypeError("limits must be an administrator-defined WorkerLimits.")
        if (
            not callable(self.network_policy_resolver) or not callable(self.mount_resolver)
            or not callable(self.parameter_binder) or not callable(self.target_extractor)
            or not callable(self.operation_extractor)
        ):
            raise TypeError("Trusted network, mount, target and operation resolvers are required.")
        if not isinstance(self.environment_names, tuple) or len(self.environment_names) > 64:
            raise ValueError("environment_names must be a bounded immutable tuple.")


class WorkerAdapterProfileRegistry:
    """Immutable administrator-owned capability-to-runtime-profile registry."""

    def __init__(self, profiles: Iterable[WorkerAdapterProfile]) -> None:
        items = []
        for profile in profiles:
            if len(items) >= 100:
                raise ValueError("Worker adapter profile registry is limited to 100 profiles.")
            if not isinstance(profile, WorkerAdapterProfile):
                raise TypeError("All worker profiles must be WorkerAdapterProfile instances.")
            items.append(profile)
        mapping = {profile.capability_id: profile for profile in items}
        if len(mapping) != len(items):
            raise ValueError("Worker adapter capability profiles must be unique.")
        self._profiles = MappingProxyType(mapping)

    def get(self, capability_id: str) -> WorkerAdapterProfile:
        if not isinstance(capability_id, str) or not capability_id:
            raise ValueError("capability_id must be a non-empty string.")
        try:
            return self._profiles[capability_id]
        except KeyError:
            raise KeyError("No administrator worker profile is enabled for this capability.") from None

    @property
    def capability_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._profiles))


def build_worker_launch_spec(
    coordinator: JobCoordinator,
    *,
    job_id: str,
    profile: WorkerAdapterProfile,
    adapter_registry: ExecutableAdapterRegistry = EXECUTABLE_ADAPTERS,
) -> WorkerLaunchSpec:
    """Build a worker spec only from durable authorization and admin profiles.

    Request parameters are loaded from the encrypted blob bound to the durable
    job digest; no caller may substitute different target/operation values.
    They cannot select executable, image, mounts, egress,
    environment names, adapter versions, or resource ceilings.
    """
    if not isinstance(coordinator, JobCoordinator):
        raise TypeError("coordinator must be the trusted JobCoordinator.")
    if not isinstance(profile, WorkerAdapterProfile):
        raise TypeError("profile must be an administrator-owned WorkerAdapterProfile.")
    if not isinstance(adapter_registry, ExecutableAdapterRegistry):
        raise TypeError("adapter_registry must be an ExecutableAdapterRegistry.")
    authorization = coordinator.dispatch_authorization(job_id)
    if not isinstance(authorization, DispatchAuthorization):
        raise ValueError("Durable job authorization is missing or invalid.")
    if authorization.request_ref is None:
        raise ValueError("Dispatch authorization has no encrypted request reference.")
    request_payload = coordinator.load_request_payload(job_id)
    raw_parameters = request_payload.get("parameters")
    targets = request_payload.get("targets")
    operations = request_payload.get("operations")
    if (
        not isinstance(raw_parameters, Mapping)
        or not isinstance(targets, list) or not 1 <= len(targets) <= 256
        or not isinstance(operations, list) or not 1 <= len(operations) <= 64
    ):
        raise ValueError("Encrypted request payload is not a valid executable request.")
    if (
        authorization.adapter_id != profile.adapter_id
        or authorization.adapter_version != profile.adapter_version
        or authorization.capability_id != profile.capability_id
        or authorization.capability_version != profile.capability_version
    ):
        raise ValueError("Administrator adapter profile does not match durable job authorization.")

    parameters = profile.parameter_binder(
        raw_parameters, tuple(targets), tuple(operations),
    )
    if not isinstance(parameters, Mapping):
        raise TypeError("Administrator parameter binder must return a mapping.")
    authorized_targets = set(targets)
    authorized_operations = set(operations)
    used_targets = profile.target_extractor(parameters)
    used_operations = profile.operation_extractor(parameters)
    if (
        not isinstance(used_targets, tuple) or not 1 <= len(used_targets) <= 256
        or any(not isinstance(item, str) or not item.strip() for item in used_targets)
        or not set(used_targets).issubset(authorized_targets)
    ):
        raise ValueError("Executable adapter target arguments exceed policy-authorized targets.")
    if (
        not isinstance(used_operations, tuple) or not 1 <= len(used_operations) <= 64
        or any(not isinstance(item, str) or not item.strip() for item in used_operations)
        or not set(used_operations).issubset(authorized_operations)
    ):
        raise ValueError("Executable adapter operations exceed policy-authorized operations.")
    command: AdapterCommand = adapter_registry.build(profile.tool_id, parameters)
    network = profile.network_policy_resolver(authorization, parameters)
    mounts = profile.mount_resolver(authorization, parameters)
    if not isinstance(network, NetworkEgressPolicy):
        raise TypeError("Network resolver must return a validated NetworkEgressPolicy.")
    if not isinstance(mounts, tuple) or any(not isinstance(item, FilesystemMount) for item in mounts):
        raise TypeError("Mount resolver must return a tuple of validated FilesystemMount values.")
    if network.allow_dns:
        raise ValueError("DNS egress is not represented by the durable authorization and is denied.")
    network_addresses = {item.address for item in network.allowed_destinations}
    if not network_addresses.issubset(set(authorization.approved_addresses)):
        raise ValueError("Resolved worker egress exceeds durable policy-approved addresses.")
    if profile.limits.timeout_seconds > authorization.budget.timeout_seconds:
        raise ValueError("Administrator worker timeout exceeds the durable job budget.")
    if profile.limits.output_bytes > authorization.budget.max_output_bytes:
        raise ValueError("Administrator worker output ceiling exceeds the durable job budget.")

    return WorkerLaunchSpec(
        job_id=authorization.job_id,
        engagement_id=authorization.engagement_id,
        request_digest=authorization.request_digest,
        adapter_id=authorization.adapter_id,
        adapter_version=authorization.adapter_version,
        capability_version=authorization.capability_version,
        capability_id=authorization.capability_id,
        risk_level=authorization.risk_level,
        executable=command.executable,
        argv=command.argv,
        image_digest=profile.image_digest,
        limits=profile.limits,
        budget=authorization.budget,
        mounts=mounts,
        network=network,
        environment_names=profile.environment_names,
    )


def dispatch_authorized_job(
    dispatcher: WorkerDispatcher,
    coordinator: JobCoordinator,
    profiles: WorkerAdapterProfileRegistry,
    *,
    job_id: str,
    adapter_registry: ExecutableAdapterRegistry = EXECUTABLE_ADAPTERS,
) -> DispatchOutcome:
    """Select only an admin-registered profile for the durable job capability."""
    if not isinstance(dispatcher, WorkerDispatcher):
        raise TypeError("dispatcher must be the trusted WorkerDispatcher.")
    if not isinstance(coordinator, JobCoordinator):
        raise TypeError("coordinator must be the trusted JobCoordinator.")
    if not isinstance(profiles, WorkerAdapterProfileRegistry):
        raise TypeError("profiles must be a WorkerAdapterProfileRegistry.")
    job = coordinator.get_job(job_id)
    if job.status != JobStatus.AUTHORIZED:
        raise ValueError("Only an authorized, not-yet-started job can enter the worker runner.")
    profile = profiles.get(job.capability_id)
    coordinator.start(job_id, actor=dispatcher.actor)
    try:
        spec = build_worker_launch_spec(
            coordinator, job_id=job_id, profile=profile,
            adapter_registry=adapter_registry,
        )
    except Exception:
        try:
            coordinator.finish(
                job_id, JobStatus.FAILED, actor=dispatcher.actor,
                reason="adapter_spec_build_failed",
            )
        except Exception:
            raise RuntimeError("Worker spec construction and durable failure finalization failed.") from None
        raise ValueError("Authorized worker launch specification could not be built.") from None
    return dispatcher.dispatch(spec)


def dispatch_tool_job(
    dispatcher: WorkerDispatcher,
    coordinator: JobCoordinator,
    *,
    job_id: str,
    profile: WorkerAdapterProfile,
    adapter_registry: ExecutableAdapterRegistry = EXECUTABLE_ADAPTERS,
) -> DispatchOutcome:
    """Build a policy-bound launch spec and hand it to the isolated dispatcher."""
    if not isinstance(dispatcher, WorkerDispatcher):
        raise TypeError("dispatcher must be the trusted WorkerDispatcher.")
    spec = build_worker_launch_spec(
        coordinator, job_id=job_id, profile=profile,
        adapter_registry=adapter_registry,
    )
    return dispatcher.dispatch(spec)
