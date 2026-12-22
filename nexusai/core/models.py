"""Small, dependency-free domain types.

These types validate local structure only. Authorization is performed by the
policy service; constructing one of these objects never grants permission.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class RiskLevel(StrEnum):
    READ_ONLY = "read_only"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"


class JobStatus(StrEnum):
    QUEUED = "queued"
    AWAITING_APPROVAL = "awaiting_approval"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    DENIED = "denied"
    TIMED_OUT = "timed_out"


class FindingStatus(StrEnum):
    CANDIDATE = "candidate"
    OBSERVED = "observed"
    VALIDATED = "validated"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class ResourceBudget:
    timeout_seconds: int
    max_operations: int
    max_output_bytes: int
    max_concurrency: int

    def __post_init__(self) -> None:
        limits = (
            self.timeout_seconds,
            self.max_operations,
            self.max_output_bytes,
            self.max_concurrency,
        )
        if any(type(value) is not int for value in limits):
            raise TypeError("Resource budget limits must be integers.")
        if any(value <= 0 for value in limits):
            raise ValueError("All resource budget limits must be positive.")
        if self.timeout_seconds > 86_400:
            raise ValueError("timeout_seconds exceeds the v1 maximum.")
        if self.max_operations > 100_000:
            raise ValueError("max_operations exceeds the v1 maximum.")
        if self.max_output_bytes > 1_073_741_824:
            raise ValueError("max_output_bytes exceeds the v1 maximum.")
        if self.max_concurrency > 64:
            raise ValueError("max_concurrency exceeds the v1 maximum.")


@dataclass(frozen=True, slots=True)
class ScopeRule:
    engagement_id: str = field(repr=False)
    rule_id: str
    effect: str
    target_pattern: str = field(repr=False)
    operations: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.engagement_id.strip():
            raise ValueError("engagement_id must not be empty.")
        if not self.rule_id.strip():
            raise ValueError("rule_id must not be empty.")
        if self.effect not in {"allow", "deny"}:
            raise ValueError("effect must be 'allow' or 'deny'.")
        if not self.target_pattern.strip():
            raise ValueError("target_pattern must not be empty.")
        if not self.operations:
            raise ValueError("A scope rule must name at least one operation.")
        if any(not isinstance(operation, str) or not operation.strip() for operation in self.operations):
            raise ValueError("Scope rule operations must be non-empty strings.")
        if len(set(self.operations)) != len(self.operations):
            raise ValueError("Scope rule operations must be unique.")


@dataclass(frozen=True, slots=True)
class CapabilityDescriptor:
    capability_id: str
    adapter_id: str
    adapter_version: str
    name: str
    version: str
    risk_level: RiskLevel
    side_effects: tuple[str, ...]
    input_schema_id: str
    output_schema_id: str
    enabled: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.risk_level, RiskLevel):
            raise TypeError("risk_level must be a RiskLevel value.")
        if not isinstance(self.enabled, bool):
            raise TypeError("enabled must be a boolean.")
        for field_name in (
            "capability_id",
            "adapter_id",
            "adapter_version",
            "name",
            "version",
            "input_schema_id",
            "output_schema_id",
        ):
            if not getattr(self, field_name).strip():
                raise ValueError(f"{field_name} must not be empty.")
        if any(not effect.strip() for effect in self.side_effects):
            raise ValueError("side_effects cannot contain empty values.")
