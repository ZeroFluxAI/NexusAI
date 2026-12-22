"""Adapter interfaces and command builders; importing starts no processes."""

from .executable import (
    AdapterCommand,
    AdapterInputError,
    ExecutableAdapterRegistry,
    EXECUTABLE_ADAPTERS,
)
from .protocol import AdapterProtocol

__all__ = [
    "AdapterCommand",
    "AdapterInputError",
    "AdapterProtocol",
    "ExecutableAdapterRegistry",
    "EXECUTABLE_ADAPTERS",
]
