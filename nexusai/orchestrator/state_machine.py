"""Explicit job state transition rules."""

from __future__ import annotations

from nexusai.core.models import JobStatus


class InvalidTransition(ValueError):
    """Raised when a job state transition is not permitted."""


_ALLOWED: dict[JobStatus, frozenset[JobStatus]] = {
    JobStatus.QUEUED: frozenset(
        {JobStatus.AWAITING_APPROVAL, JobStatus.AUTHORIZED, JobStatus.DENIED,
         JobStatus.CANCELLED, JobStatus.FAILED}
    ),
    JobStatus.AWAITING_APPROVAL: frozenset(
        {JobStatus.AUTHORIZED, JobStatus.DENIED, JobStatus.CANCELLED,
         JobStatus.TIMED_OUT}
    ),
    JobStatus.AUTHORIZED: frozenset(
        {JobStatus.RUNNING, JobStatus.DENIED, JobStatus.CANCELLED,
         JobStatus.TIMED_OUT, JobStatus.FAILED}
    ),
    JobStatus.RUNNING: frozenset(
        {JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELLED,
         JobStatus.TIMED_OUT}
    ),
    JobStatus.SUCCEEDED: frozenset(),
    JobStatus.FAILED: frozenset(),
    JobStatus.CANCELLED: frozenset(),
    JobStatus.DENIED: frozenset(),
    JobStatus.TIMED_OUT: frozenset(),
}


def validate_transition(current: JobStatus, requested: JobStatus) -> None:
    """Raise InvalidTransition unless the state change is explicitly allowed."""
    if not isinstance(current, JobStatus) or not isinstance(requested, JobStatus):
        raise InvalidTransition("Job states must be JobStatus values.")
    if requested not in _ALLOWED[current]:
        raise InvalidTransition(
            f"Transition from {current.value} to {requested.value} is not allowed."
        )
