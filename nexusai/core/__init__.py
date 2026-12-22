"""Core domain and encrypted metadata primitives."""

from .encrypted_sqlite import (
    CallbackKeyProvider, DatabaseKeyProvider, EncryptedDatabaseError,
    backup_encrypted_database, connect_database, connect_database_with_provider,
    encrypt_plaintext_sqlite_database, restore_encrypted_database,
    rotate_encrypted_database_key,
)
from .key_management import DatabaseKeyLifecycle
from .models import (
    CapabilityDescriptor, FindingStatus, JobStatus, ResourceBudget, RiskLevel, ScopeRule,
)

__all__ = [
    "CallbackKeyProvider", "CapabilityDescriptor", "DatabaseKeyLifecycle", "DatabaseKeyProvider",
    "EncryptedDatabaseError", "FindingStatus", "JobStatus", "ResourceBudget",
    "RiskLevel", "ScopeRule", "backup_encrypted_database", "connect_database", "connect_database_with_provider",
    "encrypt_plaintext_sqlite_database", "restore_encrypted_database",
    "rotate_encrypted_database_key",
]
