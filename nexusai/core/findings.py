"""Finding lifecycle primitives with independent-evidence requirements."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum

from nexusai.core.digests import sha256_digest
from nexusai.core.models import FindingStatus
from nexusai.evidence.service import EvidenceCatalog, RedactionState


class Severity(StrEnum):
    UNKNOWN = "unknown"
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ValidatorKind(StrEnum):
    HUMAN = "human"
    INDEPENDENT_TOOL = "independent_tool"


class ValidationResult(StrEnum):
    CONFIRMED = "confirmed"
    NOT_REPRODUCED = "not_reproduced"
    FALSE_POSITIVE = "false_positive"
    OUT_OF_SCOPE = "out_of_scope"


@dataclass(frozen=True, slots=True)
class FindingValidation:
    method: str
    validator: str
    validator_kind: ValidatorKind
    validated_at: str
    result: ValidationResult
    evidence_ids: tuple[str, ...]
    notes: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.method, str) or not self.method.strip():
            raise ValueError("Validation method is required.")
        if not isinstance(self.validator, str) or not self.validator.strip():
            raise ValueError("Validator identity is required.")
        if not isinstance(self.validator_kind, ValidatorKind):
            raise TypeError("validator_kind must be a ValidatorKind.")
        if not isinstance(self.result, ValidationResult):
            raise TypeError("result must be a ValidationResult.")
        timestamp = datetime.fromisoformat(self.validated_at)
        if timestamp.tzinfo is None:
            raise ValueError("validated_at must include a timezone.")
        if not self.evidence_ids:
            raise ValueError("Validation requires at least one evidence reference.")
        normalized = tuple(str(uuid.UUID(item)) for item in self.evidence_ids)
        if normalized != self.evidence_ids:
            raise ValueError("Validation evidence IDs must use canonical UUID formatting.")
        if len(set(normalized)) != len(normalized):
            raise ValueError("Validation evidence references must be unique.")
        if not isinstance(self.notes, str) or len(self.notes) > 4000:
            raise ValueError("Validation notes must be at most 4000 characters.")


@dataclass(frozen=True, slots=True)
class FindingTransitionEvent:
    event_id: str
    finding_id: str
    from_status: FindingStatus
    to_status: FindingStatus
    actor: str
    occurred_at: str
    reason_digest: str
    validation_digest: str | None
    event_digest: str


@dataclass(frozen=True, slots=True)
class FindingRecord:
    finding_id: str
    engagement_id: str
    title: str
    status: FindingStatus
    severity: Severity
    confidence: Confidence
    observation_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    created_at: str
    updated_at: str
    validation: FindingValidation | None = None
    history: tuple[FindingTransitionEvent, ...] = ()

    def __post_init__(self) -> None:
        for field, value in (
            ("finding_id", self.finding_id),
            ("engagement_id", self.engagement_id),
        ):
            if str(uuid.UUID(value)) != value:
                raise ValueError(f"{field} must be a canonical UUID.")
        if not isinstance(self.title, str) or not self.title.strip() or len(self.title) > 300:
            raise ValueError("Finding title must be 1-300 characters.")
        if not isinstance(self.status, FindingStatus):
            raise TypeError("status must be a FindingStatus.")
        if not isinstance(self.severity, Severity) or not isinstance(self.confidence, Confidence):
            raise TypeError("severity and confidence must use their enum types.")
        for value in (self.created_at, self.updated_at):
            if datetime.fromisoformat(value).tzinfo is None:
                raise ValueError("Finding timestamps must include a timezone.")
        normalized_observations = tuple(str(uuid.UUID(item)) for item in self.observation_ids)
        normalized_evidence = tuple(str(uuid.UUID(item)) for item in self.evidence_ids)
        if normalized_observations != self.observation_ids or normalized_evidence != self.evidence_ids:
            raise ValueError("Finding evidence and observation IDs must use canonical UUID formatting.")
        if len(set(normalized_observations)) != len(normalized_observations):
            raise ValueError("Observation IDs must be unique.")
        if len(set(normalized_evidence)) != len(normalized_evidence):
            raise ValueError("Evidence IDs must be unique.")
        if self.status == FindingStatus.OBSERVED and not self.observation_ids:
            raise ValueError("Observed findings require at least one observation.")
        if self.status == FindingStatus.VALIDATED:
            if self.validation is None or self.validation.result != ValidationResult.CONFIRMED:
                raise ValueError("Validated findings require a confirmed validation record.")
            if not self.evidence_ids or not set(self.validation.evidence_ids).issubset(self.evidence_ids):
                raise ValueError("Validated findings require all validation evidence to be linked.")
        if self.status == FindingStatus.REJECTED:
            if self.validation is None or self.validation.result == ValidationResult.CONFIRMED:
                raise ValueError("Rejected findings require a non-confirming validation record.")
        if self.validation is not None and not set(self.validation.evidence_ids).issubset(self.evidence_ids):
            raise ValueError("Validation evidence must remain linked to the finding.")


_ALLOWED_TRANSITIONS = {
    FindingStatus.CANDIDATE: {
        FindingStatus.OBSERVED,
        FindingStatus.VALIDATED,
        FindingStatus.REJECTED,
    },
    FindingStatus.OBSERVED: {
        FindingStatus.VALIDATED,
        FindingStatus.REJECTED,
    },
    FindingStatus.VALIDATED: {FindingStatus.REJECTED},
    FindingStatus.REJECTED: {FindingStatus.CANDIDATE},
}


def _transition_event(
    finding: FindingRecord,
    new_status: FindingStatus,
    *,
    actor: str,
    reason: str,
    occurred_at: str,
    validation: FindingValidation | None,
) -> FindingTransitionEvent:
    validation_digest = None
    if validation is not None:
        validation_digest = sha256_digest({
            "method": validation.method,
            "validator": validation.validator,
            "validator_kind": validation.validator_kind.value,
            "validated_at": validation.validated_at,
            "result": validation.result.value,
            "evidence_ids": list(validation.evidence_ids),
        })
    event_id = str(uuid.uuid4())
    reason_digest = sha256_digest({"reason": reason})
    digest_fields = {
        "event_id": event_id,
        "finding_id": finding.finding_id,
        "from_status": finding.status.value,
        "to_status": new_status.value,
        "actor": actor,
        "occurred_at": occurred_at,
        "reason_digest": reason_digest,
        "validation_digest": validation_digest,
    }
    return FindingTransitionEvent(
        event_id=event_id,
        finding_id=finding.finding_id,
        from_status=finding.status,
        to_status=new_status,
        actor=actor,
        occurred_at=occurred_at,
        reason_digest=reason_digest,
        validation_digest=validation_digest,
        event_digest=sha256_digest(digest_fields),
    )


def transition_finding(
    finding: FindingRecord,
    new_status: FindingStatus,
    *,
    actor: str,
    reason: str,
    validation: FindingValidation | None = None,
    observation_ids: tuple[str, ...] = (),
    evidence_catalog: EvidenceCatalog | None = None,
) -> FindingRecord:
    """Apply a documented transition; model output cannot act as a validator."""
    if not isinstance(new_status, FindingStatus):
        raise TypeError("new_status must be a FindingStatus.")
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("actor is required.")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
        raise ValueError("A transition reason of 1-1000 characters is required.")
    if new_status not in _ALLOWED_TRANSITIONS[finding.status]:
        raise ValueError(
            f"Finding transition {finding.status.value} -> {new_status.value} is not allowed."
        )

    now = datetime.now(timezone.utc).isoformat()
    event = _transition_event(
        finding, new_status, actor=actor, reason=reason,
        occurred_at=now, validation=validation,
    )
    history = finding.history + (event,)

    if new_status == FindingStatus.OBSERVED:
        if not observation_ids:
            raise ValueError("Observed findings require at least one observation.")
        normalized = tuple(str(uuid.UUID(item)) for item in observation_ids)
        merged_observations = tuple(sorted(set(finding.observation_ids) | set(normalized)))
        return FindingRecord(
            finding_id=finding.finding_id,
            engagement_id=finding.engagement_id,
            title=finding.title,
            status=new_status,
            severity=finding.severity,
            confidence=finding.confidence,
            observation_ids=merged_observations,
            evidence_ids=finding.evidence_ids,
            created_at=finding.created_at,
            updated_at=now,
            validation=None,
            history=history,
        )

    if new_status in {FindingStatus.VALIDATED, FindingStatus.REJECTED}:
        if validation is None:
            raise ValueError("Validation record is required for this transition.")
        if validation.validator_kind not in {ValidatorKind.HUMAN, ValidatorKind.INDEPENDENT_TOOL}:
            raise ValueError("AI/model output cannot independently validate a finding.")
        if new_status == FindingStatus.VALIDATED and validation.result != ValidationResult.CONFIRMED:
            raise ValueError("Validated transition requires a confirmed result.")
        if new_status == FindingStatus.REJECTED and validation.result == ValidationResult.CONFIRMED:
            raise ValueError("Rejected transition cannot carry a confirmed result.")
        if evidence_catalog is None:
            raise ValueError("Evidence catalog is required for validation transitions.")
        for evidence_id in validation.evidence_ids:
            evidence = evidence_catalog.get(evidence_id)
            if evidence.engagement_id != finding.engagement_id:
                raise ValueError("Finding evidence must belong to the same engagement.")
            if evidence.redaction_state == RedactionState.NOT_REVIEWED:
                raise ValueError("Unreviewed evidence cannot support a finding transition.")
        evidence_ids = tuple(sorted(set(finding.evidence_ids) | set(validation.evidence_ids)))
        return FindingRecord(
            finding_id=finding.finding_id,
            engagement_id=finding.engagement_id,
            title=finding.title,
            status=new_status,
            severity=finding.severity,
            confidence=finding.confidence,
            observation_ids=finding.observation_ids,
            evidence_ids=evidence_ids,
            created_at=finding.created_at,
            updated_at=now,
            validation=validation,
            history=history,
        )

    if new_status == FindingStatus.CANDIDATE:
        # Reopening a rejected item is explicit; prior evidence remains linked.
        return FindingRecord(
            finding_id=finding.finding_id,
            engagement_id=finding.engagement_id,
            title=finding.title,
            status=FindingStatus.CANDIDATE,
            severity=finding.severity,
            confidence=finding.confidence,
            observation_ids=finding.observation_ids,
            evidence_ids=finding.evidence_ids,
            created_at=finding.created_at,
            updated_at=now,
            validation=None,
            history=history,
        )

    raise ValueError("Unsupported finding transition.")


def finding_fingerprint(
    *,
    weakness_id: str,
    canonical_target: str,
    component: str = "",
    endpoint: str = "",
) -> str:
    """Stable deduplication hint; it is not proof that two findings are identical."""
    if not weakness_id.strip() or not canonical_target.strip():
        raise ValueError("weakness_id and canonical_target are required.")
    return sha256_digest({
        "weakness_id": weakness_id.strip().lower(),
        "canonical_target": canonical_target.strip().lower(),
        "component": component.strip().lower(),
        "endpoint": endpoint.strip().lower(),
    })
