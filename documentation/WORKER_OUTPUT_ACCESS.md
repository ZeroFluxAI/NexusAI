# Worker output access service

The nexusai.runtime.output_access.WorkerOutputAccessService is a fail-closed
authorization primitive for a future HTTP worker-output route. It accepts a
job ID only; clients cannot submit a container name, filesystem path, or
opaque encrypted-output reference. The service verifies the principal and
job membership through EngagementAuthorizationService, checks the current
engagement role, loads output through a server-owned callback, applies a
server-owned redactor, enforces byte limits before and after redaction, and
requires valid UTF-8 text.

Only owner, admin, and operator memberships can read output. Reviewer and
viewer roles are denied. Loader or redactor failures return a generic access
error and never disclose exception text. A production composition must use
the supervisor's encrypted output store and a reviewed redaction implementation;
a no-op redactor is suitable only for tests. The HTTP handler must not expose
this service until those deployment callbacks are configured and independently
reviewed.

This service does not claim to solve semantic secret detection. Redaction
quality depends on the configured implementation and must be validated with
representative secrets and adversarial output in the deployment environment.
