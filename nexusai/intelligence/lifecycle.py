"""Append-only finding lifecycle transition validation.

This module validates caller-supplied workflow events. It does not persist
records, approve actions, or execute remediation.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class FindingStatus(StrEnum):
    OBSERVED = "observed"
    TRIAGED = "triaged"
    VALIDATED = "validated"
    ACCEPTED_RISK = "accepted_risk"
    REMEDIATION_PLANNED = "remediation_planned"
    REMEDIATED = "remediated"
    DISMISSED = "dismissed"
    CLOSED = "closed"
    REOPENED = "reopened"


_ALLOWED_TRANSITIONS = {
    FindingStatus.OBSERVED: {FindingStatus.TRIAGED},
    FindingStatus.TRIAGED: {
        FindingStatus.VALIDATED,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.REMEDIATION_PLANNED,
        FindingStatus.DISMISSED,
    },
    FindingStatus.VALIDATED: {
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.REMEDIATION_PLANNED,
        FindingStatus.DISMISSED,
    },
    FindingStatus.ACCEPTED_RISK: {
        FindingStatus.TRIAGED,
        FindingStatus.REMEDIATION_PLANNED,
        FindingStatus.CLOSED,
    },
    FindingStatus.REMEDIATION_PLANNED: {
        FindingStatus.REMEDIATED,
        FindingStatus.TRIAGED,
    },
    FindingStatus.REMEDIATED: {FindingStatus.CLOSED, FindingStatus.REOPENED},
    FindingStatus.DISMISSED: {FindingStatus.REOPENED},
    FindingStatus.CLOSED: {FindingStatus.REOPENED},
    FindingStatus.REOPENED: {FindingStatus.TRIAGED},
}


def finding_fingerprint(asset_key: str, weakness_key: str) -> str:
    """Create a stable exact-key fingerprint; this does not infer identity."""
    for name, value, limit in (
        ("asset_key", asset_key, 512),
        ("weakness_key", weakness_key, 256),
    ):
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise ValueError(f"{name} must be a non-empty string up to {limit} characters.")
    normalized = f"{asset_key.strip().casefold()}\0{weakness_key.strip().casefold()}"
    return "nexusai-finding-v1:" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _parse_timestamp(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        raise ValueError("occurred_at must be an ISO-8601 timestamp with a timezone.")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("occurred_at must be a valid ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("occurred_at must include a timezone offset.")
    return parsed


@dataclass(frozen=True, slots=True)
class FindingLifecycleEvent:
    event_id: str
    finding_id: str
    from_status: FindingStatus
    to_status: FindingStatus
    actor: str
    reason: str
    occurred_at: str
    evidence_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        for field, limit in (
            ("event_id", 128),
            ("finding_id", 128),
            ("actor", 128),
            ("reason", 500),
        ):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{field} must be a non-empty string up to {limit} characters.")
        if not isinstance(self.from_status, FindingStatus) or not isinstance(self.to_status, FindingStatus):
            raise TypeError("Lifecycle statuses must be FindingStatus values.")
        _parse_timestamp(self.occurred_at)
        if not isinstance(self.evidence_ids, tuple) or not self.evidence_ids:
            raise ValueError("Lifecycle events require an immutable, non-empty evidence_ids tuple.")
        for evidence_id in self.evidence_ids:
            if not isinstance(evidence_id, str) or not evidence_id.strip() or len(evidence_id) > 128:
                raise ValueError("Evidence IDs must be non-empty strings up to 128 characters.")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("Lifecycle evidence IDs must be unique.")


@dataclass(frozen=True, slots=True)
class FindingLifecycleSnapshot:
    finding_id: str
    status: FindingStatus
    event_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    last_occurred_at: str | None


def replay_finding_lifecycle(
    finding_id: str,
    events: tuple[FindingLifecycleEvent, ...],
    *,
    initial_status: FindingStatus = FindingStatus.OBSERVED,
    max_events: int = 10_000,
) -> FindingLifecycleSnapshot:
    """Replay an immutable, ordered event tuple and validate every transition."""
    if not isinstance(finding_id, str) or not finding_id.strip() or len(finding_id) > 128:
        raise ValueError("finding_id must be a non-empty string up to 128 characters.")
    if not isinstance(initial_status, FindingStatus):
        raise TypeError("initial_status must be a FindingStatus.")
    if type(max_events) is not int or not 1 <= max_events <= 100_000:
        raise ValueError("max_events must be an integer from 1 to 100000.")
    if not isinstance(events, tuple):
        raise TypeError("events must be supplied as an immutable tuple.")
    if len(events) > max_events:
        raise ValueError("Lifecycle event batch exceeds max_events.")

    status = initial_status
    seen_ids: set[str] = set()
    evidence: list[str] = []
    seen_evidence: set[str] = set()
    previous_time: datetime | None = None
    last_occurred_at = None

    for event in events:
        if not isinstance(event, FindingLifecycleEvent):
            raise TypeError("All lifecycle events must be FindingLifecycleEvent instances.")
        if event.finding_id != finding_id:
            raise ValueError("Lifecycle event belongs to a different finding.")
        if event.event_id in seen_ids:
            raise ValueError("Duplicate lifecycle event_id.")
        seen_ids.add(event.event_id)
        if event.from_status is not status:
            raise ValueError("Lifecycle event from_status does not match the current status.")
        if event.to_status not in _ALLOWED_TRANSITIONS[status]:
            raise ValueError(f"Invalid finding lifecycle transition: {status.value} -> {event.to_status.value}.")
        event_time = _parse_timestamp(event.occurred_at)
        if previous_time is not None and event_time < previous_time:
            raise ValueError("Lifecycle events must be ordered by non-decreasing occurred_at.")
        previous_time = event_time
        last_occurred_at = event.occurred_at
        status = event.to_status
        for evidence_id in event.evidence_ids:
            if evidence_id not in seen_evidence:
                seen_evidence.add(evidence_id)
                evidence.append(evidence_id)

    return FindingLifecycleSnapshot(
        finding_id=finding_id,
        status=status,
        event_ids=tuple(event.event_id for event in events),
        evidence_ids=tuple(evidence),
        last_occurred_at=last_occurred_at,
    )
