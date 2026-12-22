"""Role-gated, bounded access to encrypted worker output.

The application supplies a loader that resolves a durable job ID to output from
its encrypted supervisor store and a redactor that removes secrets before any
bytes leave the trusted process. Callers never supply a container handle or
opaque output reference.
"""
from __future__ import annotations

from collections.abc import Callable

from nexusai.engagements.service import EngagementAuthorizationService
from nexusai.engagements.store import EngagementStore


class WorkerOutputAccessError(PermissionError):
    """Raised when worker output cannot safely be disclosed."""


class WorkerOutputAccessService:
    """Expose only redacted, bounded output for jobs the caller may operate."""

    _ALLOWED_ROLES = frozenset({"owner", "admin", "operator"})

    def __init__(
        self,
        authorization: EngagementAuthorizationService,
        engagements: EngagementStore,
        *,
        output_loader: Callable[[str, int], bytes],
        redactor: Callable[[bytes], bytes],
        max_bytes: int = 1_048_576,
    ) -> None:
        if not callable(output_loader) or not callable(redactor):
            raise TypeError("output_loader and redactor must be callable.")
        if type(max_bytes) is not int or not 1 <= max_bytes <= 4_194_304:
            raise ValueError("max_bytes must be between 1 byte and 4 MiB.")
        self._authorization = authorization
        self._engagements = engagements
        self._load = output_loader
        self._redact = redactor
        self._max_bytes = max_bytes

    def read(self, principal, job_id: str) -> bytes:
        """Return redacted UTF-8 worker output after live membership checks."""
        try:
            job = self._authorization.get_job(principal, job_id)
            membership = self._engagements.membership(job.engagement_id, principal.subject)
            role = membership.role
            durable_job_id = job.job_id
        except Exception:
            # Authorization, membership and malformed-store failures must all
            # deny access without disclosing internal exception details.
            raise WorkerOutputAccessError("Worker output is not available.") from None
        if not isinstance(role, str) or role not in self._ALLOWED_ROLES:
            raise WorkerOutputAccessError("Engagement role cannot read worker output.")
        if not isinstance(durable_job_id, str) or not durable_job_id.strip():
            raise WorkerOutputAccessError("Worker output is not available.")
        try:
            # The storage callback receives the cap so it can enforce the
            # bound while reading/decrypting, before allocating the full blob.
            raw = self._load(durable_job_id, self._max_bytes)
        except Exception:
            raise WorkerOutputAccessError("Worker output is unavailable.") from None
        if not isinstance(raw, bytes) or len(raw) > self._max_bytes:
            raise WorkerOutputAccessError("Worker output exceeds the configured limit.")
        try:
            redacted = self._redact(raw)
        except Exception:
            raise WorkerOutputAccessError("Worker output could not be safely redacted.") from None
        if not isinstance(redacted, bytes) or len(redacted) > self._max_bytes:
            raise WorkerOutputAccessError("Redacted worker output exceeds the configured limit.")
        try:
            redacted.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise WorkerOutputAccessError("Worker output is not valid UTF-8 text.") from None
        # Recheck authorization after retrieval/redaction so a concurrent role
        # change or job revocation does not disclose output after access loss.
        try:
            current_job = self._authorization.get_job(principal, durable_job_id)
            current_job_id = current_job.job_id
            current_engagement_id = current_job.engagement_id
            current_membership = self._engagements.membership(
                current_engagement_id, principal.subject,
            )
            current_role = current_membership.role
        except Exception:
            raise WorkerOutputAccessError("Worker output is not available.") from None
        if (
            current_job_id != durable_job_id
            or current_engagement_id != job.engagement_id
            or not isinstance(current_role, str)
            or current_role not in self._ALLOWED_ROLES
        ):
            raise WorkerOutputAccessError("Engagement role cannot read worker output.")
        return redacted
