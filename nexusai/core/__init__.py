"""Core domain primitives for NexusAI."""

from .findings import (
    Confidence,
    FindingRecord,
    FindingValidation,
    Severity,
    ValidationResult,
    ValidatorKind,
    finding_fingerprint,
    transition_finding,
)
from .models import (
    CapabilityDescriptor,
    FindingStatus,
    JobStatus,
    ResourceBudget,
    RiskLevel,
    ScopeRule,
)

__all__ = [
    "CapabilityDescriptor",
    "Confidence",
    "FindingRecord",
    "FindingStatus",
    "FindingValidation",
    "JobStatus",
    "ResourceBudget",
    "RiskLevel",
    "ScopeRule",
    "Severity",
    "ValidationResult",
    "ValidatorKind",
    "finding_fingerprint",
    "transition_finding",
]
