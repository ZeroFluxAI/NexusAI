"""Authenticated engagement/job HTTP API and OIDC browser callback routes.

Bind this handler only to a trusted HTTPS listener. It intentionally does not
provide a scanner execution endpoint; job submission remains policy-service
driven and requires an application-specific PolicyRequest builder.
"""
from __future__ import annotations

import json
import ipaddress
import secrets
import ssl
import uuid
from pathlib import Path
from dataclasses import asdict, is_dataclass
from http.server import BaseHTTPRequestHandler

from nexusai.web.dashboard import BoundedThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from nexusai.core.models import ResourceBudget, ScopeRule
from nexusai.core.registry import CapabilityRegistry
from nexusai.policy.engine import PolicyRequest
from nexusai.engagements.service import (
    EngagementAccessDenied, EngagementAuthorizationService,
)
from nexusai.engagements.store import EngagementStore
from nexusai.engagements.oidc_flow import OIDCAuthorizationFlow, OIDCFlowError
from nexusai.engagements.session_store import OIDCSessionError, OIDCSessionStore
from nexusai.web.oidc_middleware import OIDCBrowserSessionMiddleware
from nexusai.runtime.output_access import WorkerOutputAccessError, WorkerOutputAccessService


MAX_API_BODY_BYTES = 256 * 1024


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_object_key")
        result[key] = value
    return result


def _reject_json_constant(_value):
    raise ValueError("non_standard_json_constant")


def _json_value(value):
    if is_dataclass(value):
        data = asdict(value)
        # Opaque encrypted request-blob references are internal-only and must
        # never be returned to browser clients.
        if {"job_id", "request_digest", "request_ref"}.issubset(data):
            data.pop("request_ref", None)
        return _json_value(data)
    if isinstance(value, tuple):
        return [_json_value(item) for item in value]
    if isinstance(value, list):
        return [_json_value(item) for item in value]
    if isinstance(value, dict):
        if {"job_id", "request_digest", "request_ref"}.issubset(value):
            value = {key: item for key, item in value.items() if key != "request_ref"}
        return {key: _json_value(item) for key, item in value.items()}
    if hasattr(value, "value") and isinstance(value.value, str):
        return value.value
    return value


def authenticated_api_handler(
    *,
    authorization_flow: OIDCAuthorizationFlow,
    session_store: OIDCSessionStore,
    sessions: OIDCBrowserSessionMiddleware,
    authorization: EngagementAuthorizationService,
    engagements: EngagementStore,
    capabilities: CapabilityRegistry | None = None,
    worker_output_access: WorkerOutputAccessService | None = None,
):
    """Build a bounded handler with explicit session/CSRF checks on mutations."""
    if worker_output_access is not None and not isinstance(worker_output_access, WorkerOutputAccessService):
        raise TypeError("worker_output_access must be a WorkerOutputAccessService when supplied.")
    for name, value in (
        ("authorization_flow", authorization_flow),
        ("session_store", session_store),
        ("sessions", sessions),
        ("authorization", authorization),
        ("engagements", engagements),
    ):
        if value is None:
            raise TypeError(f"{name} is required.")

    class Handler(BaseHTTPRequestHandler):
        server_version = "NexusAI/0.1"
        sys_version = ""

        def _send(self, status: int, value=None, *, headers=(), location=None):
            body = b"" if value is None else json.dumps(
                _json_value(value), ensure_ascii=False, separators=(",", ":"),
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("X-Frame-Options", "DENY")
            if location is not None:
                self.send_header("Location", location)
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _send_text(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _send_static(self, name: str, content_type: str) -> None:
            assets = {
                "dashboard.html": "text/html; charset=utf-8",
                "dashboard.css": "text/css; charset=utf-8",
                "dashboard.js": "text/javascript; charset=utf-8",
            }
            if name not in assets or assets[name] != content_type:
                self._send(404, {"error": "not_found"})
                return
            asset_path = Path(__file__).with_name("static") / name
            try:
                body = asset_path.read_bytes()
            except OSError:
                self._send(503, {"error": "dashboard_asset_unavailable"})
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            if self.headers.get_all("Transfer-Encoding", []):
                raise ValueError("transfer_encoding_not_supported")
            lengths = self.headers.get_all("Content-Length", [])
            content_types = self.headers.get_all("Content-Type", [])
            if len(lengths) != 1:
                raise ValueError("exactly_one_content_length_required")
            if len(content_types) != 1:
                raise ValueError("exactly_one_content_type_required")
            if content_types[0].split(";", 1)[0].strip().lower() != "application/json":
                raise ValueError("application_json_required")
            raw = lengths[0]
            if not raw.isascii() or not raw.isdecimal() or len(raw) > 6:
                raise ValueError("content_length_must_be_decimal")
            length = int(raw)
            if not 1 <= length <= MAX_API_BODY_BYTES:
                raise ValueError("request_body_size_out_of_range")
            data = self.rfile.read(length)
            if len(data) != length:
                raise ValueError("incomplete_request_body")
            try:
                payload = json.loads(
                    data.decode("utf-8"), object_pairs_hook=_strict_object,
                    parse_constant=_reject_json_constant,
                )
            except (UnicodeError, json.JSONDecodeError):
                raise ValueError("invalid_json") from None
            if not isinstance(payload, dict):
                raise ValueError("json_object_required")
            return payload

        def _single_header(self, name, *, required=False):
            values = self.headers.get_all(name, [])
            if len(values) > 1 or (required and len(values) != 1):
                raise ValueError("ambiguous_or_missing_" + name.lower().replace("-", "_"))
            return values[0] if values else None

        def _principal(self):
            return sessions.authenticate(self._single_header("Cookie"))

        def _csrf(self):
            principal = self._principal()
            sessions.authorize_mutation(
                method=self.command,
                origin=self._single_header("Origin", required=True),
                host=self._single_header("Host", required=True),
                cookie_header=self._single_header("Cookie", required=True),
                csrf_header=self._single_header("X-CSRF-Token", required=True),
            )
            return principal

        def _policy_request(self, payload, principal, *, extra_fields=frozenset()):
            if not isinstance(capabilities, CapabilityRegistry):
                raise RuntimeError("capability_registry_unavailable")
            required = {"engagement_id", "capability_id", "targets", "operations", "parameters", "budget"}
            if not required.issubset(payload) or set(payload) - required - set(extra_fields):
                raise ValueError("invalid_policy_request_fields")
            targets, operations, parameters, budget_data = (
                payload["targets"], payload["operations"],
                payload["parameters"], payload["budget"],
            )
            if (
                not isinstance(targets, list) or not 1 <= len(targets) <= 256
                or not isinstance(operations, list) or not 1 <= len(operations) <= 64
                or not isinstance(parameters, dict) or len(parameters) > 128
                or not isinstance(budget_data, dict)
                or set(budget_data) != {
                    "timeout_seconds", "max_operations", "max_output_bytes", "max_concurrency",
                }
            ):
                raise ValueError("invalid_policy_request_shape")
            capability_id = payload["capability_id"]
            if not isinstance(capability_id, str) or not capability_id:
                raise ValueError("invalid_capability_id")
            capability = capabilities.get(capability_id)
            membership = engagements.membership(payload["engagement_id"], principal.subject)
            return PolicyRequest(
                engagement_id=payload["engagement_id"],
                actor=principal.subject, actor_role=membership.role,
                actor_authenticated=True, capability=capability,
                targets=tuple(targets), operations=tuple(operations),
                parameters=parameters, budget=ResourceBudget(**budget_data),
            )

        def do_GET(self):
            parsed = urlsplit(self.path)
            if parsed.path == "/":
                self._send_static("dashboard.html", "text/html; charset=utf-8")
                return
            if parsed.path == "/assets/dashboard.css":
                self._send_static("dashboard.css", "text/css; charset=utf-8")
                return
            if parsed.path == "/assets/dashboard.js":
                self._send_static("dashboard.js", "text/javascript; charset=utf-8")
                return
            if parsed.path == "/auth/login":
                try:
                    binding = secrets.token_urlsafe(32)
                    request = authorization_flow.begin(browser_binding=binding)
                    self._send(302, location=request.authorization_url, headers=(
                        ("Set-Cookie", sessions.transaction_cookie_header(binding)),
                    ))
                except OIDCFlowError:
                    self._send(503, {"error": "oidc_unavailable"})
                return
            if parsed.path == "/auth/callback":
                try:
                    params = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
                except ValueError:
                    self._send(400, {"error": "invalid_oidc_callback"})
                    return
                if set(params) != {"state", "code"} or any(len(v) != 1 for v in params.values()):
                    self._send(400, {"error": "invalid_oidc_callback"})
                    return
                try:
                    binding = sessions.transaction_binding(self._single_header("Cookie"))
                    principal = authorization_flow.complete(
                        state=params["state"][0], code=params["code"][0],
                        browser_binding=binding,
                    )
                    credentials = session_store.create_session(principal)
                    cookie_headers = sessions.issue_cookie_headers(credentials)
                    self._send(303, None, headers=(
                        ("Set-Cookie", cookie_headers[0]),
                        ("Set-Cookie", cookie_headers[1]),
                        ("Set-Cookie", sessions.clear_transaction_cookie_header()),
                    ), location="/")
                except (OIDCFlowError, OIDCSessionError, ValueError):
                    self._send(401, {"error": "oidc_authentication_failed"}, headers=(
                        ("Set-Cookie", sessions.clear_transaction_cookie_header()),
                    ))
                except Exception:
                    self._send(503, {"error": "oidc_unavailable"}, headers=(
                        ("Set-Cookie", sessions.clear_transaction_cookie_header()),
                    ))
                return

            try:
                principal = self._principal()
                if parsed.path == "/api/me":
                    self._send(200, {
                        "subject": principal.subject,
                        "issuer": principal.issuer,
                        "authentication_context": principal.authentication_context,
                    })
                    return
                parts = [part for part in parsed.path.split("/") if part]
                if len(parts) == 3 and parts[:2] == ["api", "approvals"]:
                    self._send(200, authorization.get_approval(principal, parts[2]))
                    return
                if parsed.path == "/api/approvals":
                    params = parse_qs(parsed.query)
                    limits = params.get("limit", ["100"])
                    if len(limits) != 1 or not limits[0].isascii() or not limits[0].isdecimal() or len(limits[0]) > 3:
                        raise ValueError("invalid_limit")
                    self._send(200, authorization.list_pending_approvals(
                        principal, limit=int(limits[0]),
                    ))
                    return
                if parsed.path == "/api/engagements":
                    self._send(200, authorization.list_engagements(principal))
                    return
                if len(parts) == 4 and parts[:2] == ["api", "engagements"] and parts[3] == "scope":
                    self._send(200, authorization.get_scope_rules(principal, parts[2]))
                    return
                if len(parts) == 4 and parts[:2] == ["api", "engagements"] and parts[3] == "members":
                    params = parse_qs(parsed.query)
                    limits = params.get("limit", ["100"])
                    if len(limits) != 1 or not limits[0].isascii() or not limits[0].isdecimal() or len(limits[0]) > 3:
                        raise ValueError("invalid_limit")
                    self._send(200, authorization.list_members(principal, parts[2], limit=int(limits[0])))
                    return
                if len(parts) == 3 and parts[:2] == ["api", "engagements"]:
                    engagement = engagements.get(parts[2])
                    engagements.membership(parts[2], principal.subject)
                    self._send(200, engagement)
                    return
                if len(parts) == 4 and parts[:2] == ["api", "engagements"] and parts[3] == "jobs":
                    params = parse_qs(parsed.query)
                    limit_values = params.get("limit", ["100"])
                    if (
                        len(limit_values) != 1 or not limit_values[0].isascii()
                        or not limit_values[0].isdecimal() or len(limit_values[0]) > 3
                    ):
                        raise ValueError("invalid_limit")
                    jobs = authorization.list_jobs(principal, parts[2], limit=int(limit_values[0]))
                    self._send(200, jobs)
                    return
                if len(parts) == 3 and parts[:2] == ["api", "jobs"]:
                    self._send(200, authorization.get_job(principal, parts[2]))
                    return
                if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "output":
                    if worker_output_access is None:
                        self._send(404, {"error": "not_found"})
                        return
                    output = worker_output_access.read(principal, parts[2])
                    self._send_text(200, output, "text/plain; charset=utf-8")
                    return
                if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "events":
                    params = parse_qs(parsed.query)
                    limits = params.get("limit", ["100"])
                    if len(limits) != 1 or not limits[0].isascii() or not limits[0].isdecimal() or len(limits[0]) > 3:
                        raise ValueError("invalid_limit")
                    self._send(200, authorization.list_job_events(
                        principal, parts[2], limit=int(limits[0]),
                    ))
                    return
                self._send(404, {"error": "not_found"})
            except OIDCSessionError:
                self._send(401, {"error": "authentication_required"})
            except (EngagementAccessDenied, WorkerOutputAccessError):
                # Hide job/output existence and authorization details.
                self._send(404, {"error": "not_found"})
            except (KeyError, ValueError):
                self._send(404, {"error": "not_found"})
            except Exception:
                self._send(500, {"error": "internal_error"})

        def do_POST(self):
            parsed = urlsplit(self.path)
            if parsed.path == "/auth/logout":
                try:
                    self._csrf()
                    cleared = sessions.logout(self.headers.get("Cookie"))
                    self._send(200, {"status": "logged_out"}, headers=(
                        ("Set-Cookie", cleared[0]), ("Set-Cookie", cleared[1]),
                    ))
                except OIDCSessionError:
                    self._send(403, {"error": "csrf_or_session_rejected"})
                return
            try:
                principal = self._csrf()
                payload = self._read_json() if parsed.path != "/auth/logout" else {}
                parts = [part for part in parsed.path.split("/") if part]
                if parsed.path == "/api/jobs":
                    if not isinstance(capabilities, CapabilityRegistry):
                        self._send(503, {"error": "capability_registry_unavailable"})
                        return
                    if not authorization.request_storage_ready:
                        self._send(503, {"error": "encrypted_request_storage_unavailable"})
                        return
                    request = self._policy_request(
                        payload, principal, extra_fields={"approval_id", "idempotency_key"},
                    )
                    submission = authorization.submit(
                        principal, request,
                        approval_id=payload.get("approval_id"),
                        idempotency_key=payload.get("idempotency_key"),
                    )
                    decision = submission.decision
                    self._send(202, {
                        "job": submission.job,
                        "decision": None if decision is None else {
                            "allowed": decision.allowed,
                            "reason_code": decision.reason_code,
                            "policy_version": decision.policy_version,
                            "expires_at": decision.expires_at.isoformat(),
                        },
                    })
                    return
                if parsed.path == "/api/approvals":
                    if not authorization.request_storage_ready:
                        self._send(503, {"error": "encrypted_request_storage_unavailable"})
                        return
                    if not isinstance(capabilities, CapabilityRegistry):
                        self._send(503, {"error": "capability_registry_unavailable"})
                        return
                    request = self._policy_request(
                        payload, principal,
                        extra_fields={"designated_approver", "reason", "ttl_seconds"},
                    )
                    approval = authorization.request_approval(
                        principal, request,
                        designated_approver=payload.get("designated_approver"),
                        reason=payload.get("reason"),
                        ttl_seconds=payload.get("ttl_seconds", 900),
                    )
                    self._send(201, approval)
                    return
                if parsed.path == "/api/engagements":
                    if set(payload) - {"name", "status", "scope"}:
                        raise ValueError("invalid_engagement_fields")
                    name = payload.get("name")
                    status = payload.get("status", "draft")
                    raw_scope = payload.get("scope")
                    if not isinstance(name, str) or not isinstance(raw_scope, list) or not 1 <= len(raw_scope) <= 256:
                        raise ValueError("name_and_bounded_scope_required")
                    engagement_id = str(uuid.uuid4())
                    scope = []
                    for item in raw_scope:
                        if not isinstance(item, dict) or set(item) != {"rule_id", "effect", "target_pattern", "operations"}:
                            raise ValueError("invalid_scope_rule")
                        operations = item["operations"]
                        if not isinstance(operations, list) or not 1 <= len(operations) <= 64:
                            raise ValueError("invalid_scope_operations")
                        scope.append(ScopeRule(
                            engagement_id=engagement_id, rule_id=item["rule_id"],
                            effect=item["effect"], target_pattern=item["target_pattern"],
                            operations=tuple(operations),
                        ))
                    record = engagements.create(
                        engagement_id=engagement_id, name=name, owner=principal.subject,
                        scope=tuple(scope), status=status,
                    )
                    self._send(201, record)
                    return
                if len(parts) == 4 and parts[:2] == ["api", "approvals"] and parts[3] == "decision":
                    if set(payload) - {"approve", "reason"} or "approve" not in payload:
                        raise ValueError("invalid_approval_decision")
                    approval = authorization.decide_approval(
                        principal, parts[2], approve=payload["approve"],
                        reason=payload.get("reason", ""),
                    )
                    self._send(200, approval)
                    return
                if len(parts) == 5 and parts[:2] == ["api", "engagements"] and parts[3:] == ["members", "role"]:
                    if set(payload) != {"subject", "role"}:
                        raise ValueError("invalid_member_role_change")
                    membership = authorization.change_member_role(
                        principal, parts[2], payload["subject"], payload["role"],
                    )
                    self._send(200, membership)
                    return
                if len(parts) == 5 and parts[:2] == ["api", "engagements"] and parts[3:] == ["members", "remove"]:
                    if set(payload) != {"subject"}:
                        raise ValueError("invalid_member_removal")
                    authorization.remove_member(principal, parts[2], payload["subject"])
                    self._send(204, None)
                    return
                if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "cancel":
                    job = authorization.cancel_job(principal, parts[2])
                    self._send(202, job)
                    return
                if len(parts) == 4 and parts[:2] == ["api", "engagements"] and parts[3] == "scope":
                    if set(payload) != {"rules"} or not isinstance(payload["rules"], list) or not 1 <= len(payload["rules"]) <= 10_000:
                        raise ValueError("invalid_scope_rules")
                    rules = []
                    for item in payload["rules"]:
                        if (
                            not isinstance(item, dict)
                            or set(item) != {"rule_id", "effect", "target_pattern", "operations"}
                            or not isinstance(item["operations"], list)
                            or not 1 <= len(item["operations"]) <= 64
                        ):
                            raise ValueError("invalid_scope_rule")
                        rules.append(ScopeRule(
                            engagement_id=parts[2], rule_id=item["rule_id"],
                            effect=item["effect"], target_pattern=item["target_pattern"],
                            operations=tuple(item["operations"]),
                        ))
                    authorization.replace_scope(principal, parts[2], tuple(rules))
                    self._send(204, None)
                    return
                if len(parts) == 4 and parts[:2] == ["api", "engagements"] and parts[3] == "status":
                    if set(payload) != {"status"}:
                        raise ValueError("invalid_engagement_status")
                    status = payload["status"]
                    record = engagements.set_status(parts[2], status, actor=principal.subject)
                    self._send(200, record)
                    return
                if len(parts) == 4 and parts[:2] == ["api", "engagements"] and parts[3] == "members":
                    if set(payload) != {"subject", "role"}:
                        raise ValueError("invalid_member_request")
                    subject, role = payload["subject"], payload["role"]
                    member = engagements.add_member(parts[2], subject, role, actor=principal.subject)
                    self._send(201, member)
                    return
                self._send(404, {"error": "not_found"})
            except OIDCSessionError:
                self._send(403, {"error": "csrf_or_session_rejected"})
            except EngagementAccessDenied:
                self._send(403, {"error": "forbidden"})
            except (KeyError, ValueError, TypeError):
                self._send(400, {"error": "invalid_request"})
            except Exception:
                self._send(500, {"error": "internal_error"})

        def log_message(self, format, *args):
            # Never log callback codes, cookie headers, bearer tokens or payloads.
            return

    return Handler


def serve_authenticated_api(
    handler,
    *,
    certfile: str | Path,
    keyfile: str | Path,
    host: str = "127.0.0.1",
    port: int = 8767,
) -> None:
    """Serve the authenticated API over TLS 1.2+ with bounded concurrency.

    For internet-facing deployments, bind to loopback behind a correctly
    configured TLS reverse proxy, or provide a dedicated certificate/key.
    Forwarded headers are not trusted by this application.
    """
    if not isinstance(handler, type) or not issubclass(handler, BaseHTTPRequestHandler):
        raise TypeError("handler must be a BaseHTTPRequestHandler subclass.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("API host must be an IP address literal.") from exc
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535.")
    certificate, private_key = Path(certfile), Path(keyfile)
    for path in (certificate, private_key):
        if path.is_symlink() or not path.is_file():
            raise ValueError("TLS certificate and private key must be existing regular non-symlink files.")
    if private_key.stat().st_mode & 0o077:
        raise ValueError("TLS private key permissions must exclude group and other access.")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options |= ssl.OP_NO_COMPRESSION
    context.set_alpn_protocols(["http/1.1"])
    context.load_cert_chain(certfile=str(certificate), keyfile=str(private_key))
    server = BoundedThreadingHTTPServer((str(address), port), handler)
    try:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        print(f"NexusAI authenticated API listening on https://{address}:{port}")
        server.serve_forever()
    finally:
        server.server_close()
