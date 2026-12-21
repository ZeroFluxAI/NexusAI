# NexusAI Phase 2 — Authorized Lab Validation Plan

## Current validation boundary

The Phase 2 implementation has automated unit, parser, migration, mocked-HTTP,
and loopback-only integration tests. These tests do not establish that the
platform interoperates with a real deployment of every external product.

No external target has been scanned and no live cloud, Kubernetes, BloodHound,
DefectDojo, or Faraday environment has been contacted as part of this work.

## Preconditions for live validation

Before any live validation, the operator must provide and confirm:

- Written authorization for the exact lab environment and systems.
- Exact hostnames/IP ranges and service URLs in scope.
- The approved test window and any rate/volume restrictions.
- Test-only, least-privilege credentials for read-only API access.
- Confirmation that the environment is isolated from production and that
  imported evidence may be stored in the configured local database.

Do not place credentials in repository files, issue comments, logs, or test
fixtures. Supply secrets at runtime through a secure local mechanism.

## Read-only integration checklist

1. **Kubescape:** Export a posture report from the authorized test cluster;
   compare the imported failed controls, resource identifiers, status details,
   and evidence digest against the original report.
2. **BloodHound / SharpHound:** Import authorized user/group/computer/domain
   collection files or OpenGraph export. Manually verify selected membership,
   session, local-admin, ACL, containment, and trust relationships against the
   source collection.
3. **OWASP Threat Dragon:** Export a test model and compare model/diagram,
   element, threat severity, treatment status, and mitigation fields.
4. **DefectDojo:** Use a dedicated test instance and a read-only API token;
   validate pagination, product scoping, severity, active/verified state, and
   source evidence. Confirm no write methods are called.
5. **Faraday:** Use a dedicated test workspace and a read-only token or session;
   validate workspace scoping, vulnerability parent identity, severity,
   references, and source evidence. Confirm no write methods are called.
6. **Finding store and approvals:** Use a disposable local database; verify
   append-only evidence, lifecycle replay, four-eyes approval, cancellation,
   and migration/backup/restore behavior.
7. **Attack paths:** Have an analyst verify every edge and evidence reference
   in selected candidate paths. Treat all paths as hypotheses, never as proof
   of exploitability.

## Acceptance criteria

- Every imported signal links to a reproducible source artifact or report hash.
- Resource and identity keys match the source system without fuzzy joins.
- Missing endpoints remain unresolved; no relationships are inferred.
- API reads are scoped, bounded, TLS-verified, and read-only.
- No finding, asset, identity, or configuration is changed in an external
  system.
- All automated CI checks pass on the exact commit tested.
- Any discrepancy is recorded with product/version, sanitized fixture,
  expected result, actual result, and a regression test.

## Outstanding external gates

Live lab validation and risk-score calibration against a representative,
reviewed labeled benchmark dataset remain uncompleted until those authorized
environments and benchmark labels are supplied. Synthetic test data must not
be represented as real-world calibration evidence.
