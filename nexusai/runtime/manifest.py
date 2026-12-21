"""Trusted adapter manifest registry for worker launch validation.

Manifests are deployment configuration, not model output. This module does
not load manifests from repositories or verify external signatures; callers
must construct the registry from an administrator-controlled trust source.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable

from nexusai.core.models import RiskLevel
from nexusai.runtime.dispatch_gate import DispatchAuthorization
from nexusai.runtime.contracts import WorkerLaunchSpec


@dataclass(frozen=True, slots=True)
class AdapterManifest:
    adapter_id: str
    adapter_version: str
    capability_id: str
    capability_version: str
    risk_level: RiskLevel
    image_digest: str
    executable: str
    argv_prefix: tuple[str, ...]
    allowed_environment_names: tuple[str, ...] = ()
    allowed_mounts: tuple[tuple[str, str, str], ...] = ()
    allowed_egress_ports: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        for value in (
            self.adapter_id, self.adapter_version, self.capability_id,
            self.capability_version, self.image_digest, self.executable,
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError("Manifest identity and image/executable fields are required.")
        if not isinstance(self.risk_level, RiskLevel):
            raise TypeError("Manifest risk_level must be a RiskLevel.")
        if not self.image_digest.startswith("sha256:") or len(self.image_digest) != 71:
            raise ValueError("Manifest image must use a sha256 digest.")
        if not isinstance(self.argv_prefix, tuple) or not self.argv_prefix:
            raise ValueError("Manifest argv_prefix must be a non-empty immutable tuple.")
        if self.argv_prefix[0] != self.executable:
            raise ValueError("Manifest argv_prefix must begin with the declared executable.")
        if len(self.argv_prefix) > 256 or any(
            not isinstance(arg, str) or not arg or "\x00" in arg or len(arg) > 4096
            for arg in self.argv_prefix
        ):
            raise ValueError("Manifest argv_prefix contains an invalid argument.")
        if not isinstance(self.allowed_environment_names, tuple) or any(
            not isinstance(name, str) or not name for name in self.allowed_environment_names
        ):
            raise TypeError("allowed_environment_names must be a tuple of non-empty strings.")
        if len(self.allowed_environment_names) > 64:
            raise ValueError("At most 64 environment names may be allowlisted.")
        if len(set(self.allowed_environment_names)) != len(self.allowed_environment_names):
            raise ValueError("Allowed environment names must be unique.")
        if not isinstance(self.allowed_mounts, tuple) or any(
            not isinstance(item, tuple) or len(item) != 3
            or not isinstance(item[0], str) or not item[0].strip()
            or len(item[0]) > 512 or "/" in item[0] or "\\" in item[0]
            or any(ord(char) < 33 for char in item[0])
            or not isinstance(item[1], str) or not item[1].startswith("/")
            or item[2] not in {"read_only", "read_write"}
            for item in self.allowed_mounts
        ):
            raise TypeError("allowed_mounts must contain (source_ref, absolute_destination, access) tuples.")
        if len(self.allowed_mounts) > 32:
            raise ValueError("At most 32 filesystem mounts may be allowlisted.")
        if len(set(self.allowed_mounts)) != len(self.allowed_mounts):
            raise ValueError("Allowed mounts must be unique.")
        if not isinstance(self.allowed_egress_ports, tuple):
            raise TypeError("allowed_egress_ports must be a tuple.")
        if len(self.allowed_egress_ports) > 32:
            raise ValueError("At most 32 egress ports may be allowlisted.")
        if len(set(self.allowed_egress_ports)) != len(self.allowed_egress_ports):
            raise ValueError("Allowed egress ports must be unique.")
        if any(type(port) is not int or not 1 <= port <= 65535 for port in self.allowed_egress_ports):
            raise ValueError("Allowed egress ports must be valid TCP/UDP port numbers.")


class AdapterManifestRegistry:
    """Validate launch specs against administrator-supplied immutable manifests."""

    def __init__(
        self,
        manifests: Iterable[AdapterManifest],
        *,
        egress_validator: Callable[[WorkerLaunchSpec, DispatchAuthorization], bool],
        argument_validator: Callable[[WorkerLaunchSpec, AdapterManifest], bool],
    ) -> None:
        if not callable(egress_validator):
            raise TypeError("A trusted egress_validator is required.")
        if not callable(argument_validator):
            raise TypeError("A trusted argument_validator is required.")
        entries: dict[tuple[str, str, str, str], AdapterManifest] = {}
        for manifest in manifests:
            if not isinstance(manifest, AdapterManifest):
                raise TypeError("All entries must be AdapterManifest instances.")
            key = (
                manifest.adapter_id, manifest.adapter_version,
                manifest.capability_id, manifest.capability_version,
            )
            if key in entries:
                raise ValueError("Duplicate adapter/capability manifest identity.")
            entries[key] = manifest
        self._entries = entries
        self._egress_validator = egress_validator
        self._argument_validator = argument_validator

    def validate(
        self,
        spec: WorkerLaunchSpec,
        authorization: DispatchAuthorization,
    ) -> bool:
        """Return true only for an exact manifest match and approved egress."""
        if not isinstance(spec, WorkerLaunchSpec) or not isinstance(
            authorization, DispatchAuthorization
        ):
            return False
        key = (
            authorization.adapter_id, authorization.adapter_version,
            authorization.capability_id, authorization.capability_version,
        )
        manifest = self._entries.get(key)
        if manifest is None:
            return False
        if (
            spec.adapter_id != manifest.adapter_id
            or spec.adapter_version != manifest.adapter_version
            or spec.capability_id != manifest.capability_id
            or spec.capability_version != manifest.capability_version
            or spec.risk_level != manifest.risk_level
            or authorization.risk_level != manifest.risk_level
            or spec.image_digest != manifest.image_digest
            or spec.executable != manifest.executable
            or spec.argv[:len(manifest.argv_prefix)] != manifest.argv_prefix
        ):
            return False
        if not set(spec.environment_names).issubset(manifest.allowed_environment_names):
            return False
        allowed_mounts = set(manifest.allowed_mounts)
        if any(
            (mount.source_ref, mount.destination, mount.access) not in allowed_mounts
            for mount in spec.mounts
        ):
            return False
        requested_addresses = {
            destination.address for destination in spec.network.allowed_destinations
        }
        if not requested_addresses.issubset(set(authorization.approved_addresses)):
            return False
        requested_ports = {
            port for destination in spec.network.allowed_destinations
            for port in destination.ports
        }
        if not requested_ports.issubset(set(manifest.allowed_egress_ports)):
            return False
        try:
            if self._argument_validator(spec, manifest) is not True:
                return False
            return self._egress_validator(spec, authorization) is True
        except Exception:
            return False
