"""Engagement authorization and durable two-person approvals."""

from .service import AuthenticatedPrincipal, AuthorizedRequest, EngagementAuthorizationService
from .oidc import OIDCAuthenticationError, OIDCAuthenticator
from .oidc_flow import OIDCAuthorizationFlow, OIDCAuthorizationRequest, OIDCFlowError
from .oidc_exchange import OIDCTokenExchange, OIDCTokenExchangeError
from .oidc_transactions import OIDCTransaction, OIDCTransactionStore
from .session_store import OIDCSessionCredentials, OIDCSessionError, OIDCSessionStore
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
    "EngagementStore", "Membership", "OIDCAuthenticationError", "OIDCAuthenticator",
    "OIDCAuthorizationFlow", "OIDCAuthorizationRequest", "OIDCFlowError",
    "OIDCTokenExchange", "OIDCTokenExchangeError", "OIDCTransaction", "OIDCTransactionStore",
    "OIDCSessionCredentials", "OIDCSessionError", "OIDCSessionStore",
]
