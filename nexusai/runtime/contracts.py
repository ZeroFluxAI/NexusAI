"""Fail-closed contracts for a future isolated worker supervisor.

This module contains interfaces and validation only. It does not start
processes, create containers, configure firewalls, or claim isolation.
A deployment must supply a trusted supervisor that enforces and attests every
control before a tool adapter can be dispatched.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID
from pathlib import PurePosixPath
from typing import Callable, Literal, Protocol

from nexusai.core.digests import sha256_digest
from nexusai.core.models import ResourceBudget, RiskLevel


class WorkerContractError(ValueError):
    """Raised when a worker contract is incomplete or unsafe."""


class WorkerTerminationUnconfirmed(WorkerContractError):
    """Raised when the supervisor cannot prove that a worker process tree stopped."""


@dataclass(frozen=True, slots=True)
class WorkerLimits:
    timeout_seconds: int
    memory_bytes: int
    cpu_millicores: int
    process_count: int
    file_size_bytes: int
    output_bytes: int

    def __post_init__(self) -> None:
        values = (
            self.timeout_seconds, self.memory_bytes, self.cpu_millicores,
            self.process_count, self.file_size_bytes, self.output_bytes,
        )
        if any(type(value) is not int or value <= 0 for value in values):
            raise WorkerContractError("Worker limits must be positive integers.")
        if self.timeout_seconds > 86_400 or self.memory_bytes > 8 * 1024**3:
            raise WorkerContractError("Worker timeout or memory exceeds the v1 ceiling.")
        if self.cpu_millicores > 16_000 or self.process_count > 256:
            raise WorkerContractError("Worker CPU or process count exceeds the v1 ceiling.")
        if self.file_size_bytes > 1024**3 or self.output_bytes > 1024**3:
            raise WorkerContractError("Worker file/output limit exceeds the v1 ceiling.")


@dataclass(frozen=True, slots=True)
class HostResourceCeiling:
    """Conservative per-worker host ceiling; aggregate concurrency remains supervisor-owned."""

    timeout_seconds: int = 1800
    memory_bytes: int = 2 * 1024**3
    cpu_millicores: int = 2000
    process_count: int = 32
    file_size_bytes: int = 256 * 1024**2
    output_bytes: int = 10 * 1024**2
    max_operations: int = 1000
    max_concurrency: int = 1

    def __post_init__(self) -> None:
        values = (
            self.timeout_seconds, self.memory_bytes, self.cpu_millicores,
            self.process_count, self.file_size_bytes, self.output_bytes,
            self.max_operations, self.max_concurrency,
        )
        if any(type(value) is not int or value <= 0 for value in values):
            raise WorkerContractError("Host resource ceilings must be positive integers.")
        if (
            self.timeout_seconds > 86_400
            or self.memory_bytes > 8 * 1024**3
            or self.cpu_millicores > 16_000
            or self.process_count > 256
            or self.file_size_bytes > 1024**3
            or self.output_bytes > 1024**3
            or self.max_operations > 100_000
            or self.max_concurrency > 64
        ):
            raise WorkerContractError("Host resource ceilings cannot exceed the v1 absolute maxima.")

    def permits(self, limits: WorkerLimits, budget: ResourceBudget) -> bool:
        return (
            isinstance(limits, WorkerLimits)
            and isinstance(budget, ResourceBudget)
            and limits.timeout_seconds <= self.timeout_seconds
            and limits.memory_bytes <= self.memory_bytes
            and limits.cpu_millicores <= self.cpu_millicores
            and limits.process_count <= self.process_count
            and limits.file_size_bytes <= self.file_size_bytes
            and limits.output_bytes <= self.output_bytes
            and budget.max_operations <= self.max_operations
            and budget.max_concurrency <= self.max_concurrency
        )


@dataclass(frozen=True, slots=True)
class FilesystemMount:
    source_ref: str
    destination: str
    access: Literal["read_only", "read_write"]

    def __post_init__(self) -> None:
        if not isinstance(self.destination, str):
            raise WorkerContractError("Mount destination must be a string.")
        path = PurePosixPath(self.destination)
        if not isinstance(self.source_ref, str) or not self.source_ref.strip() or len(self.source_ref) > 512:
            raise WorkerContractError("Mount source_ref must be a bounded opaque reference.")
        if not self.destination.startswith("/") or ".." in path.parts or str(path) != self.destination:
            raise WorkerContractError("Mount destination must be a normalized absolute POSIX path.")
        if self.access not in {"read_only", "read_write"}:
            raise WorkerContractError("Mount access must be read_only or read_write.")
        if path == PurePosixPath("/"):
            raise WorkerContractError("Mounting over the worker root is prohibited.")


@dataclass(frozen=True, slots=True)
class EgressDestination:
    """One resolved address and its narrowly allowed destination ports."""

    address: str
    ports: tuple[int, ...]

    def __post_init__(self) -> None:
        try:
            parsed = ipaddress.ip_address(self.address)
        except ValueError as exc:
            raise WorkerContractError("Egress destination must be an IP address literal.") from exc
        if parsed.compressed != self.address:
            raise WorkerContractError("Egress address must use canonical compressed formatting.")
        blocked_metadata = {
            ipaddress.ip_address("169.254.169.254"),
            ipaddress.ip_address("169.254.170.2"),
            ipaddress.ip_address("100.100.100.200"),
            ipaddress.ip_address("168.63.129.16"),
            ipaddress.ip_address("fd00:ec2::254"),
        }
        if (
            parsed in blocked_metadata
            or (isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None)
            or parsed.is_loopback
            or parsed.is_link_local
            or parsed.is_multicast
            or parsed.is_unspecified
            or parsed.is_reserved
        ):
            raise WorkerContractError("Special-use, mapped, and metadata IP destinations are prohibited.")
        if not isinstance(self.ports, tuple) or not self.ports or len(self.ports) > 32:
            raise WorkerContractError("Each egress destination requires 1-32 explicit ports.")
        if any(type(port) is not int or not 1 <= port <= 65535 for port in self.ports):
            raise WorkerContractError("Egress ports must be integers from 1 through 65535.")
        if len(set(self.ports)) != len(self.ports):
            raise WorkerContractError("Egress ports must be unique.")


@dataclass(frozen=True, slots=True)
class NetworkEgressPolicy:
    allowed_destinations: tuple[EgressDestination, ...] = ()
    allow_dns: bool = False
    allow_control_plane: bool = False
    redirect_revalidation_required: bool = True
    destination_pinning_required: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.allowed_destinations, tuple):
            raise WorkerContractError("allowed_destinations must be an immutable tuple.")
        if any(not isinstance(item, EgressDestination) for item in self.allowed_destinations):
            raise WorkerContractError("Egress destinations must be validated EgressDestination values.")
        addresses = [item.address for item in self.allowed_destinations]
        if len(self.allowed_destinations) > 128 or len(set(addresses)) != len(addresses):
            raise WorkerContractError("Egress destinations must be unique and limited to 128.")
        if any(type(flag) is not bool for flag in (
            self.allow_dns, self.allow_control_plane,
            self.redirect_revalidation_required, self.destination_pinning_required,
        )):
            raise WorkerContractError("Network policy flags must be booleans.")
        if self.allow_dns or self.allow_control_plane:
            raise WorkerContractError("Workers receive resolved IP allowlists only; DNS and control-plane egress stay disabled.")
        if not self.redirect_revalidation_required or not self.destination_pinning_required:
            raise WorkerContractError("Redirect revalidation and destination pinning are mandatory.")


@dataclass(frozen=True, slots=True)
class WorkerLaunchSpec:
    job_id: str
    engagement_id: str
    request_digest: str
    adapter_id: str
    adapter_version: str
    capability_version: str
    capability_id: str
    risk_level: RiskLevel
    executable: str
    argv: tuple[str, ...]
    image_digest: str
    limits: WorkerLimits
    budget: ResourceBudget
    mounts: tuple[FilesystemMount, ...] = ()
    network: NetworkEgressPolicy = NetworkEgressPolicy()
    environment_names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in ("job_id", "engagement_id", "adapter_id", "adapter_version", "capability_version", "capability_id", "executable"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip() or len(value) > 512:
                raise WorkerContractError(f"{name} is required and must be bounded.")
        try:
            UUID(self.job_id)
            UUID(self.engagement_id)
        except ValueError as exc:
            raise WorkerContractError("job_id and engagement_id must be UUIDs.") from exc
        if not isinstance(self.budget, ResourceBudget):
            raise WorkerContractError("budget must be a validated ResourceBudget.")
        if not isinstance(self.risk_level, RiskLevel):
            raise WorkerContractError("risk_level must be a validated RiskLevel.")
        if not re.fullmatch(r"[0-9a-f]{64}", self.request_digest):
            raise WorkerContractError("request_digest must be a lowercase SHA-256 digest.")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", self.image_digest):
            raise WorkerContractError("Worker image must be pinned by sha256 digest.")
        path = PurePosixPath(self.executable)
        if not self.executable.startswith("/") or ".." in path.parts or str(path) != self.executable:
            raise WorkerContractError("Executable must be an absolute normalized worker path.")
        if not isinstance(self.limits, WorkerLimits) or not isinstance(self.network, NetworkEgressPolicy):
            raise WorkerContractError("limits and network must use validated contract types.")
        if not isinstance(self.argv, tuple) or not self.argv or self.argv[0] != self.executable or len(self.argv) > 256:
            raise WorkerContractError("argv must begin with the executable and contain at most 256 items.")
        if any(not isinstance(arg, str) or "\x00" in arg or len(arg) > 4096 for arg in self.argv):
            raise WorkerContractError("argv contains an invalid or oversized argument.")
        if self.limits.timeout_seconds > self.budget.timeout_seconds:
            raise WorkerContractError("Worker timeout exceeds the approved job budget.")
        if self.limits.output_bytes > self.budget.max_output_bytes:
            raise WorkerContractError("Worker output limit exceeds the approved job budget.")
        if not isinstance(self.mounts, tuple) or any(not isinstance(m, FilesystemMount) for m in self.mounts):
            raise WorkerContractError("mounts must be an immutable tuple of FilesystemMount values.")
        if not isinstance(self.environment_names, tuple):
            raise WorkerContractError("environment_names must be an immutable tuple.")
        if len(self.mounts) > 32 or len({m.destination for m in self.mounts}) != len(self.mounts):
            raise WorkerContractError("Mount destinations must be unique and limited to 32.")
        if any(not isinstance(name, str) for name in self.environment_names):
            raise WorkerContractError("Environment names must be strings.")
        if len(self.environment_names) > 64 or len(set(self.environment_names)) != len(self.environment_names):
            raise WorkerContractError("Environment names must be unique and limited to 64.")
        reserved = {"PATH", "PYTHONPATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "HOME", "SHELL"}
        if any(not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", n) or n in reserved for n in self.environment_names):
            raise WorkerContractError("Environment allowlist contains a reserved or invalid name.")

    @property
    def spec_digest(self) -> str:
        return sha256_digest({
            "job_id": self.job_id, "engagement_id": self.engagement_id,
            "request_digest": self.request_digest, "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version, "capability_version": self.capability_version, "capability_id": self.capability_id,
            "risk_level": self.risk_level.value,
            "executable": self.executable, "argv": list(self.argv),
            "image_digest": self.image_digest,
            "budget": {
                "timeout_seconds": self.budget.timeout_seconds,
                "max_operations": self.budget.max_operations,
                "max_output_bytes": self.budget.max_output_bytes,
                "max_concurrency": self.budget.max_concurrency,
            },
            "limits": {
                "timeout_seconds": self.limits.timeout_seconds,
                "memory_bytes": self.limits.memory_bytes,
                "cpu_millicores": self.limits.cpu_millicores,
                "process_count": self.limits.process_count,
                "file_size_bytes": self.limits.file_size_bytes,
                "output_bytes": self.limits.output_bytes,
            },
            "mounts": [{"source_ref": m.source_ref, "destination": m.destination, "access": m.access} for m in self.mounts],
            "network": {
                "allowed_destinations": [
                    {"address": item.address, "ports": list(item.ports)}
                    for item in self.network.allowed_destinations
                ],
                "allow_dns": self.network.allow_dns,
                "allow_control_plane": self.network.allow_control_plane,
                "redirect_revalidation_required": self.network.redirect_revalidation_required,
                "destination_pinning_required": self.network.destination_pinning_required,
            },
            "environment_names": list(self.environment_names),
        })


@dataclass(frozen=True, slots=True)
class IsolationAttestation:
    worker_id: str
    supervisor_id: str
    spec_digest: str
    issued_at: datetime
    expires_at: datetime
    nonce: str
    signature: str
    image_digest: str
    network_isolated: bool
    egress_allowlist_enforced: bool
    filesystem_isolated: bool
    read_only_root: bool
    privilege_escalation_blocked: bool
    capabilities_dropped: bool
    resource_limits_enforced: bool
    process_tree_contained: bool
    secret_isolation_enforced: bool

    def __post_init__(self) -> None:
        for value in (self.worker_id, self.supervisor_id, self.nonce, self.signature):
            if not isinstance(value, str) or not value.strip() or len(value) > 2048:
                raise WorkerContractError("Attestation identity, nonce and signature are required.")
        if not re.fullmatch(r"[0-9a-f]{64}", self.spec_digest) or not re.fullmatch(r"sha256:[0-9a-f]{64}", self.image_digest):
            raise WorkerContractError("Attestation digest is malformed.")
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None or self.expires_at <= self.issued_at:
            raise WorkerContractError("Attestation timestamps must be timezone-aware and ordered.")
        if (self.expires_at - self.issued_at).total_seconds() > 300:
            raise WorkerContractError("Attestation lifetime exceeds five minutes.")
        flags = (
            self.network_isolated, self.egress_allowlist_enforced, self.filesystem_isolated,
            self.read_only_root, self.privilege_escalation_blocked, self.capabilities_dropped,
            self.resource_limits_enforced, self.process_tree_contained, self.secret_isolation_enforced,
        )
        if any(type(flag) is not bool for flag in flags):
            raise WorkerContractError("Attestation controls must be booleans.")

    def satisfies(self, spec: WorkerLaunchSpec, *, now: datetime | None = None) -> bool:
        instant = now or datetime.now(timezone.utc)
        return (
            self.spec_digest == spec.spec_digest and self.image_digest == spec.image_digest
            and self.issued_at <= instant < self.expires_at
            and all((
                self.network_isolated, self.egress_allowlist_enforced, self.filesystem_isolated,
                self.read_only_root, self.privilege_escalation_blocked, self.capabilities_dropped,
                self.resource_limits_enforced, self.process_tree_contained, self.secret_isolation_enforced,
            ))
        )


@dataclass(frozen=True, slots=True)
class WorkerResult:
    worker_id: str
    job_id: str
    status: Literal["succeeded", "failed", "cancelled", "timed_out", "partial"]
    output_ref: str | None
    output_bytes: int
    exit_code: int | None
    started_at: datetime
    finished_at: datetime
    error_code: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.worker_id, str) or not self.worker_id.strip()
            or len(self.worker_id) > 256
            or not isinstance(self.job_id, str) or not self.job_id.strip()
            or len(self.job_id) > 64
        ):
            raise WorkerContractError("Worker and job IDs are required and bounded.")
        if self.status not in {"succeeded", "failed", "cancelled", "timed_out", "partial"}:
            raise WorkerContractError("Invalid worker result status.")
        if type(self.output_bytes) is not int or self.output_bytes < 0:
            raise WorkerContractError("output_bytes must be a non-negative integer.")
        if self.output_bytes and (
            not isinstance(self.output_ref, str)
            or not self.output_ref.strip()
            or len(self.output_ref) > 512
            or "/" in self.output_ref
            or "\\" in self.output_ref
            or any(ord(char) < 33 for char in self.output_ref)
        ):
            raise WorkerContractError("Non-empty output requires a bounded opaque reference.")
        if self.output_ref is not None and (
            not isinstance(self.output_ref, str)
            or not self.output_ref.strip()
            or len(self.output_ref) > 512
            or "/" in self.output_ref
            or "\\" in self.output_ref
            or any(ord(char) < 33 for char in self.output_ref)
        ):
            raise WorkerContractError("output_ref must be an opaque non-path reference.")
        if (
            not isinstance(self.started_at, datetime)
            or not isinstance(self.finished_at, datetime)
            or self.started_at.tzinfo is None
            or self.finished_at.tzinfo is None
            or self.finished_at < self.started_at
        ):
            raise WorkerContractError("Worker result timestamps must be timezone-aware and ordered.")
        if self.exit_code is not None and type(self.exit_code) is not int:
            raise WorkerContractError("exit_code must be an integer or null.")
        if self.error_code is not None and (
            not isinstance(self.error_code, str) or len(self.error_code) > 128
        ):
            raise WorkerContractError("error_code must be a bounded string or null.")


@dataclass(frozen=True, slots=True)
class WorkerRecoverySnapshot:
    """Signed supervisor inventory for one job after a control-plane restart.

    A snapshot is evidence about supervisor-observed state, not permission to
    resume or finalize a job. Unknown state must remain unresolved. A stopped
    worker may be finalized only when a separately authenticated completion
    record is available and validated by the recovery coordinator.
    """

    job_id: str
    supervisor_id: str
    state: Literal["running", "stopped", "unknown"]
    inspected_at: datetime
    worker_id: str | None
    spec_digest: str | None
    signature: str

    def __post_init__(self) -> None:
        try:
            UUID(self.job_id)
        except (TypeError, ValueError) as exc:
            raise WorkerContractError("Recovery snapshot job_id must be a UUID.") from exc
        if (
            not isinstance(self.supervisor_id, str)
            or not self.supervisor_id.strip()
            or len(self.supervisor_id) > 256
            or not isinstance(self.signature, str)
            or not self.signature.strip()
            or len(self.signature) > 4096
        ):
            raise WorkerContractError("Recovery snapshot supervisor identity and signature are required.")
        if self.state not in {"running", "stopped", "unknown"}:
            raise WorkerContractError("Recovery snapshot state is invalid.")
        if not isinstance(self.inspected_at, datetime) or self.inspected_at.tzinfo is None:
            raise WorkerContractError("Recovery snapshot inspection time must be timezone-aware.")
        if self.state == "unknown":
            if self.worker_id is not None or self.spec_digest is not None:
                raise WorkerContractError("Unknown worker state cannot assert worker identity or specification.")
        else:
            if (
                not isinstance(self.worker_id, str)
                or not self.worker_id.strip()
                or len(self.worker_id) > 256
                or not isinstance(self.spec_digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", self.spec_digest)
            ):
                raise WorkerContractError("Known worker state requires a worker ID and specification digest.")


class WorkerSupervisor(Protocol):
    """Trusted deployment boundary; implementations must enforce, not merely report."""

    def inspect_job(self, job_id: str) -> WorkerRecoverySnapshot:
        """Return a signed inventory snapshot for a job after supervisor restart.

        The lookup must use a durable supervisor-side job binding, not a
        process-local handle cache. Return state='unknown' when identity or
        liveness cannot be established; never infer 'stopped' from a missing
        container/process record.
        """

    def verify_recovery_snapshot(self, snapshot: WorkerRecoverySnapshot) -> bool:
        """Verify snapshot signature, supervisor trust, freshness and job binding."""

    def provision(self, spec: WorkerLaunchSpec) -> str:
        """Create a dormant sandbox atomically.

        Return an opaque handle only after provisioning is complete. If
        provisioning fails or no valid handle can be returned, the supervisor
        must clean up any partially created resources before raising.
        Never start the tool process here.
        """

    def start(self, worker_handle: str, spec: WorkerLaunchSpec) -> bool:
        """Start the exact executable/argv only after the runtime verifies attestation."""

    def attest(self, worker_handle: str, *, challenge: str) -> IsolationAttestation:
        """Return a signed attestation containing the caller's one-time challenge."""

    def verify_attestation(
        self,
        attestation: IsolationAttestation,
        *,
        worker_handle: str,
        challenge: str,
    ) -> bool:
        """Verify signature, trusted key, worker binding, challenge and freshness."""

    def wait(
        self,
        worker_handle: str,
        *,
        timeout_seconds: int,
        execution_guard: Callable[[], bool],
    ) -> WorkerResult:
        """Wait within the hard timeout and poll the guard.

        Return only after the worker process tree has exited or its termination
        has been confirmed. On timeout or guard denial, stop the complete
        process tree before returning a timed_out/cancelled result.
        """

    def read_output(
        self,
        worker_handle: str,
        output_ref: str,
        *,
        max_bytes: int,
    ) -> bytes:
        """Retrieve bounded output bytes from this worker's opaque output reference.

        The reference must be bound to this exact worker handle, job and
        completed result. Enforce max_bytes while streaming, before buffering
        the complete payload, and reject expired or cross-worker references.
        """


    def terminate(self, worker_handle: str, *, reason: str) -> bool:
        """Terminate the complete worker process tree and confirm termination."""

    def kill(self, worker_handle: str, *, reason: str) -> bool:
        """Force-stop the complete worker process tree when graceful termination fails."""
