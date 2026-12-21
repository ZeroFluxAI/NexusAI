"""Structural adapter interface; implementations are isolated separately."""

from __future__ import annotations

from typing import Any, Protocol

from nexusai.core.models import CapabilityDescriptor


class AdapterProtocol(Protocol):
    def describe(self) -> tuple[CapabilityDescriptor, ...]:
        """Return immutable metadata for supported capabilities."""

    def health(self) -> dict[str, Any]:
        """Return bounded readiness information without secret material."""

    def plan(self, request: dict[str, Any]) -> dict[str, Any]:
        """Return a non-executing plan. Must not contact targets."""

    def execute(
        self, request: dict[str, Any], context: dict[str, Any]
    ) -> dict[str, Any]:
        """Execute only an exactly authorized request envelope."""

    def cancel(self, job_id: str) -> dict[str, Any]:
        """Request cancellation and report whether it was confirmed."""

    def close(self) -> None:
        """Release adapter-owned resources."""
