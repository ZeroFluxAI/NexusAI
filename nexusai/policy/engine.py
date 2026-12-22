"""Default-deny policy evaluation for NexusAI.

This module evaluates one immutable request at a time. It does not launch
security tools. A successful decision is a short-lived authorization input,
not proof that the operator owns a target or that a network connection will
reach the address that was checked.
"""

from __future__ import annotations

import copy
import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from itertools import islice
from threading import RLock
from typing import Callable, Iterable
from urllib.parse import urlsplit

from nexusai.core.digests import canonical_json_bytes, sha256_digest
from nexusai.core.models import CapabilityDescriptor, ResourceBudget, RiskLevel, ScopeRule


Resolver = Callable[[str], Iterable[str]]
AuditRecorder = Callable[[str, str, str, str], object]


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
    engagement_id: str = field(repr=False)
    actor: str = field(repr=False)
    actor_role: str
    actor_authenticated: bool
    capability: CapabilityDescriptor
    targets: tuple[str, ...] = field(repr=False)
    operations: tuple[str, ...]
    parameters: dict = field(repr=False)
    budget: ResourceBudget
    engagement_active: bool = True

    def digest_payload(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "actor": self.actor,
            "actor_role": self.actor_role,
            "actor_authenticated": self.actor_authenticated,
            "engagement_active": self.engagement_active,
            "capability_id": self.capability.capability_id,
            "adapter_id": self.capability.adapter_id,
            "adapter_version": self.capability.adapter_version,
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
        payload = canonical_json_bytes(self.digest_payload())
        if len(payload) > 1_048_576:
            raise ValueError("Policy request exceeds the 1 MiB canonical payload limit.")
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
    approval_id: str | None = None


def _canonical_host(value: str) -> str:
    value = value.strip()
    if "%" in value:
        raise PolicyError("Scoped IP literals are not permitted.")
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
    # Numeric final labels and shorthand numeric hosts can be interpreted as
    # alternate IP forms by clients; reject them instead of resolving as DNS.
    if labels[-1].isdigit() or all(label.isdigit() for label in labels) or any(
        label.startswith("0x") and len(label) > 2
        and all(char in "0123456789abcdef" for char in label[2:])
        for label in labels
    ):
        raise PolicyError("Ambiguous numeric hostname forms are not permitted.")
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
            if not parsed.hostname or "\\" in value:
                raise PolicyError("URL hostname is missing or contains ambiguous separators.")
            port = parsed.port  # Force invalid-port detection.
            default_port = 443 if parsed.scheme.lower() == "https" else 80
            if port is not None and port != default_port:
                raise PolicyError("Non-default URL ports require a future explicit port-scope contract.")
            if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
                raise PolicyError("Only origin-root URLs are supported by the v1 host-scope policy.")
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


METADATA_ADDRESSES = frozenset({
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("168.63.129.16"),
    ipaddress.ip_address("fd00:ec2::254"),
})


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
            address = ipaddress.ip_address(target)
            return address.version == pattern_network.version and address in pattern_network
        if kind == "cidr" and target_network is not None:
            return target_network.version == pattern_network.version and target_network.subnet_of(pattern_network)
        return False
    if kind == "cidr":
        return False
    pattern = rule.target_pattern.strip().lower()
    if pattern.startswith("*."):
        try:
            suffix, suffix_kind = canonicalize_target(pattern[2:])
        except PolicyError:
            return False
        return suffix_kind == "hostname" and target != suffix and target.endswith("." + suffix)
    # Host rules are exact; arbitrary glob syntax is intentionally unsupported.
    if any(char in pattern for char in "*?[]"):
        return False
    try:
        canonical_pattern, pattern_kind = canonicalize_target(pattern)
    except PolicyError:
        return False
    return pattern_kind in {"hostname", "ip"} and target == canonical_pattern


class PolicyEngine:
    """Thread-safe, in-memory v1 policy evaluator with one-use approvals."""

    def __init__(
        self,
        *,
        policy_version: str = "1",
        resolver: Resolver | None = None,
        audit_recorder: AuditRecorder | None = None,
        role_capabilities: dict[str, tuple[str, ...]] | None = None,
        permitted_non_global_networks: tuple[str, ...] = (),
        max_timeout_seconds: int = 3600,
        max_operations: int = 1000,
        max_output_bytes: int = 10_485_760,
        max_concurrency: int = 4,
        allow_critical_operations: bool = False,
        decision_ttl_seconds: int = 30,
    ) -> None:
        if not isinstance(policy_version, str) or not policy_version.strip():
            raise ValueError("policy_version must not be empty.")
        if type(decision_ttl_seconds) is not int or not 1 <= decision_ttl_seconds <= 300:
            raise ValueError("decision_ttl_seconds must be between 1 and 300.")
        if resolver is not None and not callable(resolver):
            raise TypeError("resolver must be callable.")
        if audit_recorder is not None and not callable(audit_recorder):
            raise TypeError("audit_recorder must be callable.")
        if type(allow_critical_operations) is not bool:
            raise TypeError("allow_critical_operations must be a boolean.")
        if role_capabilities is not None and not isinstance(role_capabilities, dict):
            raise TypeError("role_capabilities must be a role-to-capability mapping.")
        normalized_roles = {}
        for role, capabilities in (role_capabilities or {}).items():
            if not isinstance(role, str) or not role.strip():
                raise ValueError("Role names must be non-empty strings.")
            if not isinstance(capabilities, (tuple, list, set, frozenset)):
                raise TypeError("Each role capability allowlist must be a collection.")
            if any(not isinstance(item, str) or not item.strip() for item in capabilities):
                raise ValueError("Capability IDs in role allowlists must be non-empty strings.")
            normalized_roles[role] = frozenset(capabilities)
        if not isinstance(permitted_non_global_networks, (tuple, list)):
            raise TypeError("permitted_non_global_networks must be a tuple or list.")
        self.policy_version = policy_version
        self._resolver = resolver
        self._audit_recorder = audit_recorder
        self._role_capabilities = normalized_roles
        self._max_budget = (max_timeout_seconds, max_operations, max_output_bytes, max_concurrency)
        if any(type(value) is not int or value <= 0 for value in self._max_budget):
            raise ValueError("Policy budget ceilings must be positive integers.")
        try:
            networks = tuple(ipaddress.ip_network(item, strict=True) for item in permitted_non_global_networks)
            if any(
                network.prefixlen < (24 if network.version == 4 else 64)
                for network in networks
            ):
                raise ValueError("Lab network is too broad; use IPv4 /24 or narrower, IPv6 /64 or narrower.")
            self._permitted_non_global = networks
        except ValueError as exc:
            raise ValueError("Invalid or overly broad explicitly permitted lab network.") from exc
        self._allow_critical = allow_critical_operations
        self._ttl = decision_ttl_seconds
        self._approvals: dict[str, ApprovalGrant] = {}
        self._consumed_approvals: set[str] = set()
        self._lock = RLock()

    @property
    def role_capabilities(self) -> dict[str, frozenset[str]]:
        return {role: frozenset(values) for role, values in self._role_capabilities.items()}

    @property
    def audit_configured(self) -> bool:
        """Whether policy decisions can be durably/externally recorded by the caller."""
        return self._audit_recorder is not None

    def _is_explicitly_permitted(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if address in METADATA_ADDRESSES or address.is_multicast or address.is_unspecified or address.is_reserved:
            return False
        return any(
            address.version == network.version and address in network
            for network in self._permitted_non_global
        )

    def register_approval(self, grant: ApprovalGrant) -> None:
        now = datetime.now(timezone.utc)
        if not grant.approval_id.strip() or not grant.approver.strip():
            raise PolicyError("Approval identity and approver are required.")
        try:
            normalized_approval_id = str(uuid.UUID(grant.approval_id))
        except ValueError as exc:
            raise PolicyError("approval_id must be a UUID.") from exc
        if normalized_approval_id != grant.approval_id:
            raise PolicyError("approval_id must use canonical UUID formatting.")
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
            decision = PolicyDecision(False, code, digest, self.policy_version, now, expiry, matches, addresses)
            if self._audit_recorder is None:
                reason = code if code == "AUDIT_SINK_NOT_CONFIGURED" else "AUDIT_SINK_NOT_CONFIGURED"
                return PolicyDecision(False, reason, digest, self.policy_version, now, expiry, matches, addresses)
            try:
                engagement_id = getattr(request, "engagement_id", None) or "unknown"
                actor = getattr(request, "actor", None) or "unknown"
                self._audit_recorder(engagement_id, actor, code, digest)
            except Exception:
                return PolicyDecision(False, "AUDIT_UNAVAILABLE", digest, self.policy_version, now, expiry, matches, addresses)
            return decision

        try:
            request = copy.deepcopy(request)
            if self._audit_recorder is None:
                return deny("AUDIT_SINK_NOT_CONFIGURED")
            payload_bytes = canonical_json_bytes(request.digest_payload())
            if len(payload_bytes) > 1_048_576:
                return deny("REQUEST_SIZE_LIMIT_EXCEEDED")
            digest = sha256_digest(request.digest_payload())
            if not request.engagement_id.strip() or not request.actor.strip() or not request.actor_role.strip():
                return deny("IDENTITY_REQUIRED")
            if request.actor_authenticated is not True:
                return deny("ACTOR_NOT_AUTHENTICATED")
            if request.actor_role not in self._role_capabilities:
                return deny("ROLE_NOT_CONFIGURED")
            if request.capability.capability_id not in self._role_capabilities[request.actor_role]:
                return deny("ROLE_NOT_AUTHORIZED_FOR_CAPABILITY")
            if request.engagement_active is not True:
                return deny("ENGAGEMENT_NOT_ACTIVE")
            if not request.capability.enabled:
                return deny("CAPABILITY_DISABLED")
            if not isinstance(request.targets, (tuple, list)) or not isinstance(request.operations, (tuple, list)):
                return deny("INVALID_TARGET_OR_OPERATION_COLLECTION")
            if not request.targets or not request.operations:
                return deny("TARGETS_AND_OPERATIONS_REQUIRED")
            if len(request.targets) > 128 or len(request.operations) > 64:
                return deny("TARGET_OR_OPERATION_COUNT_LIMIT_EXCEEDED")
            if not isinstance(request.parameters, dict):
                return deny("INVALID_PARAMETERS")
            if any(not isinstance(target, str) for target in request.targets):
                return deny("INVALID_TARGET")
            if any(not isinstance(op, str) or not op.strip() for op in request.operations):
                return deny("INVALID_OPERATION")
            if len(set(request.operations)) != len(request.operations):
                return deny("DUPLICATE_OPERATION")
            if request.capability.risk_level == RiskLevel.CRITICAL and not self._allow_critical:
                return deny("CRITICAL_RISK_DISABLED")
            budget_values = (
                request.budget.timeout_seconds,
                request.budget.max_operations,
                request.budget.max_output_bytes,
                request.budget.max_concurrency,
            )
            if any(value > ceiling for value, ceiling in zip(budget_values, self._max_budget)):
                return deny("RESOURCE_BUDGET_EXCEEDS_POLICY")

            normalized = [canonicalize_target(target) for target in request.targets]
            bounded_rules = tuple(islice(rules, 10_001))
            if len(bounded_rules) > 10_000:
                return deny("SCOPE_RULE_COUNT_LIMIT_EXCEEDED")
            rule_list = tuple(
                rule for rule in bounded_rules
                if rule.engagement_id == request.engagement_id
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
                    if self._resolver is None:
                        return deny("DNS_RESOLVER_NOT_CONFIGURED", tuple(sorted(matched)))
                    try:
                        raw_addresses = tuple(islice(self._resolver(target), 65))
                        if len(raw_addresses) > 64:
                            return deny("DNS_ANSWER_LIMIT_EXCEEDED", tuple(sorted(matched)))
                        addresses = tuple(sorted(set(raw_addresses)))
                    except Exception:
                        return deny("DNS_RESOLUTION_FAILED", tuple(sorted(matched)))
                    if not addresses:
                        return deny("DNS_NO_ADDRESSES", tuple(sorted(matched)))
                    for address in addresses:
                        try:
                            ip = ipaddress.ip_address(address)
                        except ValueError:
                            return deny("DNS_RETURNED_INVALID_ADDRESS", tuple(sorted(matched)))
                        if ip in METADATA_ADDRESSES:
                            return deny("CLOUD_METADATA_ADDRESS_BLOCKED", tuple(sorted(matched)))
                        if not ip.is_global and not self._is_explicitly_permitted(ip):
                            return deny("NON_GLOBAL_ADDRESS_BLOCKED", tuple(sorted(matched)))
                        resolved.add(ip.compressed)
                elif kind == "ip":
                    ip = ipaddress.ip_address(target)
                    if ip in METADATA_ADDRESSES:
                        return deny("CLOUD_METADATA_ADDRESS_BLOCKED", tuple(sorted(matched)))
                    if not ip.is_global and not self._is_explicitly_permitted(ip):
                        return deny("NON_GLOBAL_ADDRESS_BLOCKED", tuple(sorted(matched)))
                    resolved.add(ip.compressed)
                elif kind == "cidr":
                    network = ipaddress.ip_network(target, strict=True)
                    if any(
                        address.version == network.version and address in network
                        for address in METADATA_ADDRESSES
                    ):
                        return deny("CLOUD_METADATA_NETWORK_BLOCKED", tuple(sorted(matched)))
                    if (
                        network.is_multicast
                        or network.is_reserved
                        or network.network_address.is_unspecified
                    ):
                        return deny("SPECIAL_USE_NETWORK_BLOCKED", tuple(sorted(matched)))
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
                    if grant.approver == request.actor:
                        return deny("APPROVER_MUST_DIFFER_FROM_REQUESTER", tuple(sorted(matched)), tuple(sorted(resolved)))
                    if grant.request_digest != digest:
                        return deny("APPROVAL_REQUEST_MISMATCH", tuple(sorted(matched)), tuple(sorted(resolved)))
                    self._consumed_approvals.add(approval_id)

            decision = PolicyDecision(
                True, "ALLOW", digest, self.policy_version, now, expiry,
                tuple(sorted(matched)), tuple(sorted(resolved)), approval_id,
            )
            try:
                self._audit_recorder(request.engagement_id, request.actor, "ALLOW", digest)
            except Exception:
                return PolicyDecision(
                    False, "AUDIT_UNAVAILABLE", digest, self.policy_version, now, expiry,
                    tuple(sorted(matched)), tuple(sorted(resolved)),
                )
            return decision
        except Exception:
            return deny("INVALID_POLICY_REQUEST")
