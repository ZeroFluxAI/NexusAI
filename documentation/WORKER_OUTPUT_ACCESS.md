# Worker output access

The `nexusai.runtime.output_access.WorkerOutputAccessService` provides a
fail-closed authorization boundary for worker output. It accepts a durable job
ID only; clients cannot submit a container name, filesystem path, or opaque
encrypted-output reference. The service verifies the principal and current job
membership through `EngagementAuthorizationService`, checks the current
engagement role, loads output through a server-owned callback, applies a
server-owned redactor, enforces byte limits before and after redaction, and
requires valid UTF-8 text. The loader receives the configured byte limit and
must enforce it during storage retrieval/decryption, not only after returning
the bytes to the service.

The authenticated API can expose this service at
`GET /api/jobs/{job_id}/output` when a deployment supplies it to
`authenticated_api_handler(worker_output_access=...)`. The browser console
offers a button to request the output for the selected job. The route uses the
existing authenticated browser session, returns non-cacheable plain text, and
maps authorization/output denial to a generic 404 to avoid disclosing job or
output existence. When no service is configured, the route is unavailable.

Only owner, admin, and operator memberships can read output. Reviewer and
viewer roles are denied. Loader or redactor failures return a generic access
error and never disclose exception text. A production composition must use the
supervisor's encrypted output store and a reviewed redaction implementation;
a no-op redactor is suitable only for tests. The HTTP integration test verifies
that an authorized operator receives redacted output and a reviewer is denied.

This service does not claim to solve semantic secret detection. Redaction
quality depends on the configured implementation and must be validated with
representative secrets and adversarial output in the deployment environment.
Production loader/redactor wiring, independent review, and live output-store
verification remain deployment gates.

The rootless Podman supervisor now provides
`read_output_for_job(job_id, max_bytes=...)`, which resolves the opaque
encrypted-output reference internally and enforces the size cap before
returning decrypted bytes. A deployment can bind this method as the service's
loader, for example with a small server-owned callback that forwards the
`job_id` and `max_bytes` arguments. The bound method can be passed directly as the service's `output_loader`
callback. The deployment must still provide and review its redactor and
compose the API handler with the service.

Authorization and membership are checked again after output retrieval and
redaction, immediately before returning bytes. This narrows the role-revocation
race window; it does not provide a distributed transaction across the identity,
engagement, and encrypted-output stores.

Example composition (the redactor is deployment-owned and must be reviewed):

```python
output_access = WorkerOutputAccessService(
    authorization,
    engagements,
    output_loader=supervisor.read_output_for_job,
    redactor=reviewed_redactor,
)
handler = authenticated_api_handler(
    authorization_flow=authorization_flow,
    session_store=session_store,
    sessions=sessions,
    authorization=authorization,
    engagements=engagements,
    capabilities=capabilities,
    worker_output_access=output_access,
)
```
