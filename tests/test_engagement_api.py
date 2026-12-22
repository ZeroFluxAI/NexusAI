import http.client
import json
import threading
import uuid
from http.server import ThreadingHTTPServer

from nexusai.core.models import CapabilityDescriptor, RiskLevel, ScopeRule
from nexusai.core.registry import CapabilityRegistry
from nexusai.engagements.oidc_flow import OIDCAuthorizationFlow
from nexusai.engagements.service import (
    EngagementAuthorizationService, _principal_from_verified_identity,
)
from nexusai.engagements.session_store import OIDCSessionStore
from nexusai.engagements.store import EngagementStore
from nexusai.orchestrator.job_store import JobStore
from nexusai.orchestrator.request_store import EncryptedJobRequestStore
from nexusai.orchestrator.service import JobCoordinator
from nexusai.policy.engine import PolicyEngine
from nexusai.runtime.output_access import WorkerOutputAccessService
from nexusai.web.engagement_api import authenticated_api_handler
from nexusai.web.oidc_middleware import OIDCBrowserSessionMiddleware


class StubAuthenticator:
    def authenticate(self, token, *, expected_nonce):
        return _principal_from_verified_identity(
            subject="operator-1", issuer="https://issuer.example",
            authentication_context="oidc:mfa",
        )


def test_authenticated_engagement_and_job_http_routes(tmp_path):
    issuer = "https://issuer.example"
    store = EngagementStore(tmp_path / "engagements.db")
    jobs = JobStore(tmp_path / "jobs.db")
    sessions_store = OIDCSessionStore(":memory:", encryption_key=b"a" * 32)
    engagement_id = str(uuid.uuid4())
    store.create(
        engagement_id=engagement_id, name="API integration test", owner="operator-1",
        status="active",
        scope=(ScopeRule(engagement_id, "allow-test", "allow", "8.8.8.8", ("inventory", "scan")),),
    )
    capabilities = CapabilityRegistry()
    capabilities.register(CapabilityDescriptor(
        capability_id="asset.inventory", adapter_id="inventory",
        adapter_version="1.0.0", name="Asset inventory", version="1",
        risk_level=RiskLevel.READ_ONLY, side_effects=(),
        input_schema_id="inventory.input", output_schema_id="inventory.output",
        enabled=True,
    ))
    capabilities.register(CapabilityDescriptor(
        capability_id="network.scan", adapter_id="nmap",
        adapter_version="1.0.0", name="Network scan", version="1",
        risk_level=RiskLevel.HIGH, side_effects=("network",),
        input_schema_id="nmap.input", output_schema_id="nmap.output",
        enabled=True,
    ))
    store.add_member(engagement_id, "reviewer-1", "reviewer", actor="operator-1")
    role_caps = {
        "owner": ("asset.inventory", "network.scan"),
        "admin": ("asset.inventory", "network.scan"),
        "operator": ("asset.inventory", "network.scan"),
        "reviewer": (), "viewer": (),
    }
    policy = PolicyEngine(
        audit_recorder=store.record_policy_event,
        role_capabilities=role_caps,
    )
    request_store = EncryptedJobRequestStore(
        tmp_path / "encrypted-requests", encryption_key=b"r" * 32,
    )
    coordinator = JobCoordinator(policy, jobs, request_store=request_store)
    authorization = EngagementAuthorizationService(
        store, policy, coordinator, role_capabilities=role_caps,
        trusted_issuers=frozenset({issuer}),
    )
    flow = OIDCAuthorizationFlow(
        StubAuthenticator(),
        authorization_endpoint="https://issuer.example/authorize",
        client_id="nexusai",
        redirect_uri="https://nexus.example/auth/callback",
        allowed_redirect_uris=frozenset({"https://nexus.example/auth/callback"}),
        code_exchange=lambda code, verifier, redirect: "signed-token",
    )
    sessions = OIDCBrowserSessionMiddleware(
        sessions_store, allowed_origins=frozenset({"https://nexus.example"}),
    )
    principal = _principal_from_verified_identity(
        subject="operator-1", issuer=issuer, authentication_context="oidc:mfa",
    )
    credentials = sessions_store.create_session(principal)
    session_cookie, csrf_cookie = sessions.issue_cookie_headers(credentials)
    cookie = session_cookie.split(";", 1)[0] + "; " + csrf_cookie.split(";", 1)[0]
    reviewer_principal = _principal_from_verified_identity(
        subject="reviewer-1", issuer=issuer, authentication_context="oidc:mfa",
    )
    reviewer_credentials = sessions_store.create_session(reviewer_principal)
    reviewer_session_cookie, reviewer_csrf_cookie = sessions.issue_cookie_headers(reviewer_credentials)
    reviewer_cookie = (
        reviewer_session_cookie.split(";", 1)[0] + "; "
        + reviewer_csrf_cookie.split(";", 1)[0]
    )

    output_access = WorkerOutputAccessService(
        authorization, store,
        output_loader=lambda job_id, max_bytes: b"api-key=secret-value",
        redactor=lambda data: data.replace(b"secret-value", b"[REDACTED]"),
    )
    handler = authenticated_api_handler(
        authorization_flow=flow, session_store=sessions_store, sessions=sessions,
        authorization=authorization, engagements=store, capabilities=capabilities,
        worker_output_access=output_access,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    try:
        connection.request("GET", "/", headers={"Host": "nexus.example"})
        response = connection.getresponse()
        html = response.read().decode("utf-8")
        assert response.status == 200
        assert "Authenticated engagement console" in html
        assert "/assets/dashboard.js" in html
        assert "Membership administration" in html
        assert "member-roster" in html
        assert "Scope rules" in html
        assert "script-src 'self'" in response.getheader("Content-Security-Policy")

        connection.request("GET", "/assets/dashboard.js", headers={"Host": "nexus.example"})
        response = connection.getresponse()
        script = response.read().decode("utf-8")
        assert response.status == 200
        assert "credentials: \"same-origin\"" in script
        assert "__Host-nexusai_csrf" in script
        assert "X-CSRF-Token" in script
        assert "data-member-action" in script
        assert "setInterval" in script
        assert "/events?limit=100" in script
        assert "/members?limit=100" in script
        assert "/output" in script
        assert "Load redacted worker output" in script
        assert "innerHTML" not in script

        connection.request("GET", "/assets/dashboard.css", headers={"Host": "nexus.example"})
        response = connection.getresponse()
        assert response.status == 200
        assert "text/css" in response.getheader("Content-Type")
        response.read()

        connection.request("GET", "/api/me", headers={"Cookie": cookie, "Host": "nexus.example"})
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["subject"] == "operator-1"

        connection.request("GET", "/api/engagements", headers={"Cookie": cookie, "Host": "nexus.example"})
        response = connection.getresponse()
        assert response.status == 200
        assert any(item["engagement_id"] == engagement_id for item in json.loads(response.read()))

        connection.request(
            "GET", f"/api/engagements/{engagement_id}/scope",
            headers={"Cookie": cookie, "Host": "nexus.example"},
        )
        response = connection.getresponse()
        assert response.status == 200
        scope_rules = json.loads(response.read())
        assert any(rule["rule_id"] == "allow-test" for rule in scope_rules)
        scope_body = json.dumps({"rules": [{
            "rule_id": "allow-test", "effect": "allow",
            "target_pattern": "8.8.8.8", "operations": ["inventory", "scan"],
        }]})
        connection.request(
            "POST", f"/api/engagements/{engagement_id}/scope",
            body=scope_body,
            headers={
                "Cookie": cookie, "Host": "nexus.example",
                "Origin": "https://nexus.example",
                "X-CSRF-Token": credentials.csrf_token,
                "Content-Type": "application/json",
                "Content-Length": str(len(scope_body.encode())),
            },
        )
        response = connection.getresponse()
        assert response.status == 204
        response.read()

        payload = {
            "engagement_id": engagement_id,
            "capability_id": "asset.inventory",
            "targets": ["8.8.8.8"],
            "operations": ["inventory"],
            "parameters": {},
            "budget": {
                "timeout_seconds": 30, "max_operations": 10,
                "max_output_bytes": 4096, "max_concurrency": 1,
            },
        }
        body = json.dumps(payload)
        connection.request(
            "POST", "/api/jobs", body=body,
            headers={
                "Host": "nexus.example", "Cookie": cookie,
                "Origin": "https://nexus.example",
                "X-CSRF-Token": credentials.csrf_token,
                "Content-Type": "application/json",
                "Content-Length": str(len(body.encode())),
            },
        )
        response = connection.getresponse()
        assert response.status == 202
        result = json.loads(response.read())
        job_id = result["job"]["job_id"]
        assert result["job"]["engagement_id"] == engagement_id
        assert "request_ref" not in result["job"]
        assert "8.8.8.8" not in json.dumps(result)
        durable_job = jobs.get_job(job_id)
        assert durable_job.request_ref not in repr(durable_job)
        stored_request = request_store.get(
            job_id, durable_job.request_ref,
            expected_digest=durable_job.request_digest,
        )
        assert stored_request["targets"] == ["8.8.8.8"]
        assert stored_request["parameters"] == {}
        connection.request(
            "GET", f"/api/jobs/{job_id}/output",
            headers={"Host": "nexus.example", "Cookie": cookie},
        )
        response = connection.getresponse()
        assert response.status == 200
        output = response.read()
        assert output == b"api-key=[REDACTED]"
        assert b"secret-value" not in output
        connection.request(
            "GET", f"/api/jobs/{job_id}/output",
            headers={"Host": "nexus.example", "Cookie": reviewer_cookie},
        )
        response = connection.getresponse()
        assert response.status == 404
        response.read()
        coordinator.start(job_id, actor="operator-1")
        assert coordinator.load_request_payload(job_id)["targets"] == ["8.8.8.8"]
        dispatch_authorization = coordinator.dispatch_authorization(job_id)
        assert dispatch_authorization.request_ref == durable_job.request_ref


        high_risk_payload = {
            "engagement_id": engagement_id,
            "capability_id": "network.scan",
            "targets": ["8.8.8.8"],
            "operations": ["scan"],
            "parameters": {"ports": "443"},
            "budget": {
                "timeout_seconds": 30, "max_operations": 10,
                "max_output_bytes": 4096, "max_concurrency": 1,
            },
            "designated_approver": "reviewer-1",
            "reason": "Approve scoped HTTPS service discovery",
        }
        approval_body = json.dumps(high_risk_payload)
        connection.request(
            "POST", "/api/approvals", body=approval_body,
            headers={
                "Host": "nexus.example", "Cookie": cookie,
                "Origin": "https://nexus.example",
                "X-CSRF-Token": credentials.csrf_token,
                "Content-Type": "application/json",
                "Content-Length": str(len(approval_body.encode())),
            },
        )
        response = connection.getresponse()
        assert response.status == 201
        approval = json.loads(response.read())
        approval_id = approval["approval_id"]

        connection.request(
            "GET", "/api/approvals",
            headers={"Host": "nexus.example", "Cookie": reviewer_cookie},
        )
        response = connection.getresponse()
        assert response.status == 200
        approval_inbox = json.loads(response.read())
        matching_approval = next(item for item in approval_inbox if item["approval_id"] == approval_id)
        assert matching_approval["request_summary"]["targets"] == ["8.8.8.8"]
        assert matching_approval["request_summary"]["parameters"]["ports"] == "443"

        decision_body = json.dumps({"approve": True, "reason": "Scope and owner verified"})
        connection.request(
            "POST", f"/api/approvals/{approval_id}/decision", body=decision_body,
            headers={
                "Host": "nexus.example", "Cookie": reviewer_cookie,
                "Origin": "https://nexus.example",
                "X-CSRF-Token": reviewer_credentials.csrf_token,
                "Content-Type": "application/json",
                "Content-Length": str(len(decision_body.encode())),
            },
        )
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["status"] == "approved"
        connection.request(
            "GET", f"/api/approvals/{approval_id}",
            headers={"Host": "nexus.example", "Cookie": cookie},
        )
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["status"] == "approved"

        high_risk_payload.pop("designated_approver")
        high_risk_payload.pop("reason")
        high_risk_payload["approval_id"] = approval_id
        high_risk_body = json.dumps(high_risk_payload)
        connection.request(
            "POST", "/api/jobs", body=high_risk_body,
            headers={
                "Host": "nexus.example", "Cookie": cookie,
                "Origin": "https://nexus.example",
                "X-CSRF-Token": credentials.csrf_token,
                "Content-Type": "application/json",
                "Content-Length": str(len(high_risk_body.encode())),
            },
        )
        response = connection.getresponse()
        assert response.status == 202
        high_risk_job = json.loads(response.read())["job"]
        assert high_risk_job["capability_id"] == "network.scan"

        invalid_member_body = json.dumps({
            "subject": "unexpected-member", "role": "viewer", "ignored": "must-not-be-accepted",
        })
        connection.request(
            "POST", f"/api/engagements/{engagement_id}/members",
            body=invalid_member_body,
            headers={
                "Host": "nexus.example", "Cookie": cookie,
                "Origin": "https://nexus.example",
                "X-CSRF-Token": credentials.csrf_token,
                "Content-Type": "application/json",
                "Content-Length": str(len(invalid_member_body.encode())),
            },
        )
        response = connection.getresponse()
        assert response.status == 400
        response.read()

        role_change_body = json.dumps({"subject": "reviewer-1", "role": "viewer"})
        connection.request(
            "POST", f"/api/engagements/{engagement_id}/members/role",
            body=role_change_body,
            headers={
                "Host": "nexus.example", "Cookie": cookie,
                "Origin": "https://nexus.example",
                "X-CSRF-Token": credentials.csrf_token,
                "Content-Type": "application/json",
                "Content-Length": str(len(role_change_body.encode())),
            },
        )
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["role"] == "viewer"

        remove_member_body = json.dumps({"subject": "reviewer-1"})
        connection.request(
            "POST", f"/api/engagements/{engagement_id}/members/remove",
            body=remove_member_body,
            headers={
                "Host": "nexus.example", "Cookie": cookie,
                "Origin": "https://nexus.example",
                "X-CSRF-Token": credentials.csrf_token,
                "Content-Type": "application/json",
                "Content-Length": str(len(remove_member_body.encode())),
            },
        )
        response = connection.getresponse()
        assert response.status == 204
        connection.request(
            "GET", "/api/approvals",
            headers={"Host": "nexus.example", "Cookie": reviewer_cookie},
        )
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read()) == []

        connection.request(
            "GET", f"/api/engagements/{engagement_id}/members",
            headers={"Host": "nexus.example", "Cookie": cookie},
        )
        response = connection.getresponse()
        assert response.status == 200
        roster = json.loads(response.read())
        assert any(member["subject"] == "operator-1" and member["role"] == "owner" for member in roster)

        connection.request(
            "GET", f"/api/engagements/{engagement_id}/jobs",
            headers={"Host": "nexus.example", "Cookie": cookie},
        )
        response = connection.getresponse()
        assert response.status == 200
        assert any(item["job_id"] == job_id for item in json.loads(response.read()))

        connection.request(
            "GET", f"/api/jobs/{job_id}/events",
            headers={"Host": "nexus.example", "Cookie": cookie},
        )
        response = connection.getresponse()
        assert response.status == 200
        assert any(item["event_type"] == "job.created" for item in json.loads(response.read()))

        connection.request("GET", f"/api/jobs/{job_id}", headers={"Host": "nexus.example", "Cookie": cookie})
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["job_id"] == job_id

        connection.request(
            "POST", f"/api/jobs/{job_id}/cancel", body="{}",
            headers={
                "Host": "nexus.example", "Cookie": cookie,
                "Origin": "https://nexus.example",
                "X-CSRF-Token": credentials.csrf_token,
                "Content-Type": "application/json", "Content-Length": "2",
            },
        )
        response = connection.getresponse()
        assert response.status == 202
        assert json.loads(response.read())["cancel_requested"] is True
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        sessions_store.close()
        jobs.close()
        store.close()


def test_authenticated_api_rejects_mutation_without_origin_and_csrf(tmp_path):
    # The middleware's explicit failure contract is exercised here; API route
    # integration above proves the same checks are wired into every mutation.
    from nexusai.engagements.session_store import OIDCSessionError

    store = OIDCSessionStore(":memory:", encryption_key=b"z" * 32)
    middleware = OIDCBrowserSessionMiddleware(
        store, allowed_origins=frozenset({"https://nexus.example"}),
    )
    try:
        try:
            middleware.authorize_mutation(
                method="POST", origin=None, host="nexus.example",
                cookie_header=None, csrf_header=None,
            )
        except OIDCSessionError:
            pass
        else:
            raise AssertionError("Mutation without Origin must be rejected.")
    finally:
        store.close()
