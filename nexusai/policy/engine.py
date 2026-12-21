"""Default-deny policy evaluation for NexusAI.

This module evaluates one immutable request at a time. It does not launch
security tools. A successful decision is a short-lived authorization input,
not proof that the operator owns a target or that a network connection will
reach the address that was checked.
"""

from __future__ import annotations

import copy
import fnmatch
import ipaddress
import socket
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from typing import Callable, Iterable
from urllib.parse import urlsplit

from nexusai.core.digests import sha256_digest
from nexusai.core.models import CapabilityDescriptor, ResourceBudget, RiskLevel, ScopeRule


Resolver = Callable[[str], Iterable[str]]


class PolicyError(ValueError):
    """Raised for malformed policy inputs; callers must deny on this error."""


@dataclass(frozen=True, slots=True)
class ApprovalGrant:
    approval_id: str
    request_digest: str
    approver: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class PolicyRequest:
    engagement_id: str
    actor: str
    actor_role: str
    actor_authenticated: bool
    capability: CapabilityDescriptor
    targets: tuple[str, ...]
    operations: tuple[str, ...]
    parameters: dict
    budget: ResourceBudget
    engagement_active: bool = True

    def digest_payload(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "actor": self.actor,
            "actor_role": self.actor_role,
            "capability_id": self.capability.capability_id,
            "adapter_id": self.capability.adapter_id,
            "capability_version": self.capability.version,
            "side_effects": list(self.capability.side_effects),
            "risk_level": self.capability.risk_level.value,
            "targets": list(self.targets),
            "operations": list(self.operations),
            "parameters": self.parameters,
            "budget": {
                "timeout_seconds": self.budget.timeout_seconds,
                "max_operations": self.budget.max_operations,
                "max_output_bytes": self.budget.max_output_bytes,
                "max_concurrency": self.budget.max_concurrency,
            },
        }

    @property
    def request_digest(self) -> str:
        return sha256_digest(self.digest_payload())


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    reason_code: str
    request_digest: str
    policy_version: str
    evaluated_at: datetime
    expires_at: datetime
    matched_rules: tuple[str, ...] = ()
    resolved_addresses: tuple[str, ...] = ()


def _system_resolver(host: str) -> tuple[str, ...]:
    answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return tuple(sorted({item[4][0] for item in answers}))


def _canonical_host(value: str) -> str:
    value = value.strip()
    if not value or any(ord(char) < 33 for char in value):
        raise PolicyError("Target is empty or contains whitespace/control characters.")
    if value.endswith("."):
        value = value[:-1]
    try:
        return ipaddress.ip_address(value).compressed.lower()
    except ValueError:
        pass
    try:
        host = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise PolicyError("Target hostname is not valid IDNA.") from exc
    if len(host) > 253 or not host:
        raise PolicyError("Target hostname length is invalid.")
    labels = host.split(".")
    if any(
        not label or len(label) > 63 or label.startswith("-")
        or label.endswith("-")
        or not all(char.isalnum() or char == "-" for char in label)
        for label in labels
    ):
        raise PolicyError("Target hostname is malformed.")
    return host


def canonicalize_target(value: str) -> tuple[str, str]:
    """Return (canonical host/address, kind) for a host, IP, or HTTP(S) URL."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise PolicyError("Target must be a non-empty, trimmed string.")
    if any(ord(char) < 33 for char in value):
        raise PolicyError("Target contains whitespace/control characters.")
    if "://" in value:
        try:
            parsed = urlsplit(value)
            if parsed.scheme.lower() not in {"http", "https"}:
                raise PolicyError("Only HTTP and HTTPS URL targets are supported.")
            if parsed.username is not None or parsed.password is not None:
                raise PolicyError("URL user-info is not permitted.")
            if not parsed.hostname:
                raise PolicyError("URL hostname is missing.")
            _ = parsed.port  # Force invalid-port detection.
            host = _canonical_host(parsed.hostname)
            return host, "url"
        except ValueError as exc:
            if isinstance(exc, PolicyError):
                raise
            raise PolicyError("URL is malformed.") from exc
    if "/" in value:
        try:
            network = ipaddress.ip_network(value, strict=True)
            return network.with_prefixlen.lower(), "cidr"
        except ValueError as exc:
            raise PolicyError("Slash notation is accepted only for strict IP CIDRs.") from exc
    host = _canonical_host(value)
    try:
        ipaddress.ip_address(host)
        return host, "ip"
    except ValueError:
        return host, "hostname"


def _network_for(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(value, strict=True)
    except ValueError:
        return None


def _rule_matches(rule: ScopeRule, target: str, kind: str, operation: str) -> bool:
    if operation not in rule.operations and "*" not in rule.operations:
        return False
    pattern_network = _network_for(rule.target_pattern)
    target_network = _network_for(target) if kind == "cidr" else None
    if pattern_network is not None:
        if kind == "ip":
            return ipaddress.ip_address(target) in pattern_network
        if kind == "cidr" and target_network is not None:
            return target_network.subnet_of(pattern_network)
        return False
    if kind == "cidr":
        return False
    pattern = rule.target_pattern.strip().lower()
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return target != suffix and target.endswith("." + suffix)
    return fnmatch.fnmatchcase(target, pattern)


class PolicyEngine:
    """Thread-safe, in-memory v1 policy evaluator with one-use approvals."""

    def __init__(
        self,
        *,
        policy_version: str = "1",
        resolver: Resolver | None = None,
        permitted_non_global_networks: tuple[str, ...] = (),
        allow_critical_operations: bool = False,
        decision_ttl_seconds: int = 30,
    ) -> None:
        if not policy_version.strip():
            raise ValueError("policy_version must not be empty.")
        if not 1 <= decision_ttl_seconds <= 300:
            raise ValueError("decision_ttl_seconds must be between 1 and 300.")
        self.policy_version = policy_version
        self._resolver = resolver or _system_resolver
        try:
            self._permitted_non_global = tuple(
                ipaddress.ip_network(item, strict=True)
                for item in permitted_non_global_networks
            )
        except ValueError as exc:
            raise ValueError("Invalid explicitly permitted lab network.") from exc
        self._allow_critical = allow_critical_operations
        self._ttl = decision_ttl_seconds
        self._approvals: dict[str, ApprovalGrant] = {}
        self._consumed_approvals: set[str] = set()
        self._lock = RLock()

    def _is_explicitly_permitted(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(
            address.version == network.version and address in network
            for network in self._permitted_non_global
        )

    def register_approval(self, grant: ApprovalGrant) -> None:
        now = datetime.now(timezone.utc)
        if not grant.approval_id.strip() or not grant.approver.strip():
            raise PolicyError("Approval identity and approver are required.")
        if grant.expires_at.tzinfo is None or grant.expires_at <= now:
            raise PolicyError("Approval must have a future timezone-aware expiry.")
        if len(grant.request_digest) != 64:
            raise PolicyError("Approval request digest must be a SHA-256 hex digest.")
        try:
            int(grant.request_digest, 16)
        except ValueError as exc:
            raise PolicyError("Approval request digest is malformed.") from exc
        with self._lock:
            if grant.approval_id in self._approvals:
                raise PolicyError("Approval ID already exists.")
            self._approvals[grant.approval_id] = grant

    def evaluate(
        self,
        request: PolicyRequest,
        rules: Iterable[ScopeRule],
        *,
        approval_id: str | None = None,
    ) -> PolicyDecision:
        now = datetime.now(timezone.utc)
        expiry = now + timedelta(seconds=self._ttl)
        digest = "0" * 64

        def deny(code: str, matches: tuple[str, ...] = (), addresses: tuple[str, ...] = ()) -> PolicyDecision:
            return PolicyDecision(False, code, digest, self.policy_version, now, expiry, matches, addresses)

        try:
            request = copy.deepcopy(request)
            digest = request.request_digest
            if not request.engagement_id.strip() or not request.actor.strip() or not request.actor_role.strip():
                return deny("IDENTITY_REQUIRED")
            if not request.actor_authenticated:
                return deny("ACTOR_NOT_AUTHENTICATED")
            if not request.engagement_active:
                return deny("ENGAGEMENT_NOT_ACTIVE")
            if not request.capability.enabled:
                return deny("CAPABILITY_DISABLED")
            if not request.targets or not request.operations:
                return deny("TARGETS_AND_OPERATIONS_REQUIRED")
            if any(not isinstance(op, str) or not op.strip() for op in request.operations):
                return deny("INVALID_OPERATION")
            if len(set(request.operations)) != len(request.operations):
                return deny("DUPLICATE_OPERATION")
            if request.capability.risk_level == RiskLevel.CRITICAL and not self._allow_critical:
                return deny("CRITICAL_RISK_DISABLED")

            normalized = [canonicalize_target(target) for target in request.targets]
            rule_list = tuple(
                rule for rule in rules if rule.engagement_id == request.engagement_id
            )
            matched: set[str] = set()
            resolved: set[str] = set()

            for target, kind in normalized:
                for operation in request.operations:
                    target_matches = [
                        rule for rule in rule_list
                        if _rule_matches(rule, target, kind, operation)
                    ]
                    denies = [rule for rule in target_matches if rule.effect == "deny"]
                    allows = [rule for rule in target_matches if rule.effect == "allow"]
                    if denies:
                        return deny("EXPLICIT_SCOPE_DENY", tuple(rule.rule_id for rule in denies))
                    if not allows:
                        return deny("TARGET_OR_OPERATION_OUT_OF_SCOPE")
                    matched.update(rule.rule_id for rule in allows)

                if kind == "hostname" or kind == "url":
                    try:
                        addresses = tuple(sorted(set(self._resolver(target))))
                    except Exception:
                        return deny("DNS_RESOLUTION_FAILED", tuple(sorted(matched)))
                    if not addresses:
                        return deny("DNS_NO_ADDRESSES", tuple(sorted(matched)))
                    for address in addresses:
                        try:
                            ip = ipaddress.ip_address(address)
                        except ValueError:
                            return deny("DNS_RETURNED_INVALID_ADDRESS", tuple(sorted(matched)))
                        if not ip.is_global and not self._is_explicitly_permitted(ip):
                            return deny("NON_GLOBAL_ADDRESS_BLOCKED", tuple(sorted(matched)))
                        resolved.add(ip.compressed)
                elif kind == "ip":
                    ip = ipaddress.ip_address(target)
                    if not ip.is_global and not self._is_explicitly_permitted(ip):
                        return deny("NON_GLOBAL_ADDRESS_BLOCKED", tuple(sorted(matched)))
                    resolved.add(ip.compressed)
                elif kind == "cidr":
                    network = ipaddress.ip_network(target, strict=True)
                    if not network.is_global and not any(
                        network.version == allowed.version and network.subnet_of(allowed)
                        for allowed in self._permitted_non_global
                    ):
                        return deny("NON_GLOBAL_NETWORK_BLOCKED", tuple(sorted(matched)))

            approval_required = request.capability.risk_level in {
                RiskLevel.HIGH, RiskLevel.CRITICAL
            }
            if approval_required:
                if not approval_id:
                    return deny("HUMAN_APPROVAL_REQUIRED", tuple(sorted(matched)), tuple(sorted(resolved)))
                with self._lock:
                    grant = self._approvals.get(approval_id)
                    if grant is None:
                        return deny("APPROVAL_NOT_FOUND", tuple(sorted(matched)), tuple(sorted(resolved)))
                    if approval_id in self._consumed_approvals:
                        return deny("APPROVAL_ALREADY_USED", tuple(sorted(matched)), tuple(sorted(resolved)))
                    if grant.expires_at <= now:
                        return deny("APPROVAL_EXPIRED", tuple(sorted(matched)), tuple(sorted(resolved)))
                    if grant.request_digest != digest:
                        return deny("APPROVAL_REQUEST_MISMATCH", tuple(sorted(matched)), tuple(sorted(resolved)))
                    self._consumed_approvals.add(approval_id)

            return PolicyDecision(
                True, "ALLOW", digest, self.policy_version, now, expiry,
                tuple(sorted(matched)), tuple(sorted(resolved)),
            )
        except (PolicyError, TypeError, ValueError, AttributeError):
            return deny("INVALID_POLICY_REQUEST")
