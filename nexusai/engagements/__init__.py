"""Engagement authorization and durable two-person approvals."""

from .service import AuthenticatedPrincipal, AuthorizedRequest, EngagementAuthorizationService
from .store import (
    ApprovalRequest,
    EngagementAccessDenied,
    EngagementConflict,
    EngagementNotFound,
    EngagementRecord,
    EngagementStore,
    Membership,
)

__all__ = [
    "ApprovalRequest", "AuthenticatedPrincipal", "AuthorizedRequest",
    "EngagementAccessDenied", "EngagementAuthorizationService",
    "EngagementConflict", "EngagementNotFound", "EngagementRecord",
    "EngagementStore", "Membership",
]
