"""In-memory capability metadata registry.

This registry does not execute tools or authorize capabilities. Execution
eligibility must be decided by the policy engine for each individual request.
"""

from __future__ import annotations

from threading import RLock

from .models import CapabilityDescriptor


class CapabilityRegistry:
    def __init__(self) -> None:
        self._items: dict[str, CapabilityDescriptor] = {}
        self._lock = RLock()

    def register(self, descriptor: CapabilityDescriptor) -> None:
        with self._lock:
            if descriptor.capability_id in self._items:
                raise ValueError(
                    f"Capability already registered: {descriptor.capability_id}"
                )
            self._items[descriptor.capability_id] = descriptor

    def get(self, capability_id: str) -> CapabilityDescriptor:
        with self._lock:
            try:
                return self._items[capability_id]
            except KeyError as exc:
                raise KeyError(f"Unknown capability: {capability_id}") from exc

    def list(self) -> tuple[CapabilityDescriptor, ...]:
        with self._lock:
            return tuple(
                self._items[key] for key in sorted(self._items)
            )
