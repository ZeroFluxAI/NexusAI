"""Auditable two-person approval records for finding workflow decisions."""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    approval_id: str
    finding_id: str
    requester: str
    approver: str
    status: ApprovalStatus
    request_reason: str
    requested_at: str
    decided_at: str | None = None
    decision_reason: str = ""


@dataclass(frozen=True, slots=True)
class ApprovalEvent:
    event_id: str
    approval_id: str
    action: ApprovalStatus | str
    actor: str
    reason: str
    occurred_at: str
