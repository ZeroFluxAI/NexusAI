"""Orchestration primitives. No adapter is started on import."""

from .state_machine import InvalidTransition, validate_transition

__all__ = ["InvalidTransition", "validate_transition"]
