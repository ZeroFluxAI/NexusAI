# Phase 2 — Security intelligence foundation

## Implemented in this branch

### Exact-key cross-domain correlation
- Groups observations only when the normalized asset key and weakness key match.
- Preserves observation IDs, source names, domain labels, and evidence IDs.
- Marks a group independently sourced only when more than one distinct source
  contributed observations.
- Rejects duplicate observation IDs and untyped input.
- Does not merge findings or validate tool output. The separate relationship module enumerates only explicit evidence-backed edges.

### Explainable prioritization
The `nexusai-priority-v1` score is a NexusAI triage heuristic, not CVSS and
not a probability of exploitation.

Raw score:
- Severity: informational 2, low 10, medium 25, high 40, critical 50,
  unknown 0.
- Internet exposure: +20 when explicitly true.
- Asset criticality: 0-5, two points per level.
- Exploitability: 0-5, two points per level.
- Confidence multiplier: unknown 0.50, low 0.60, medium 0.80, high 1.00.
- Final score is rounded and capped at 100.

Bands: informational (0), low (1-34), moderate (35-59), high (60-79),
critical (80-100).

Every result includes factor strings and the methodology version. Inputs must
come from explicit assessment context; the scorer does not discover exposure,
asset criticality, or exploitability. Missing/unknown confidence reduces the
score rather than increasing it.

### Evidence quality scoring

- Add a separate deterministic 0–100 evidence-quality rubric for source identity,
  collection timestamp, integrity digest, raw artifact reference, asset identity,
  reproduction steps, independent verification, and distinct-source count.
- Evidence quantity alone earns no points; repeated evidence from one source
  does not earn the independent-source bonus.
- Every score includes factor-level explanations and the methodology version
  `nexusai-evidence-quality-v1`.
- This score is separate from severity, exploitability, and the existing
  prioritization score. It does not validate evidence or infer missing facts.

### Typed domain ingestion contracts
- Define bounded, immutable signal records for network, cloud, Kubernetes, identity, and general security domains.
- Require source identity and evidence references for every normalized signal.
- Bound attribute count and size; reject duplicate IDs, duplicate evidence, and duplicate attribute keys.
- Explicit identity-edge and network-edge signals can be converted into graph edges only when both target and relationship type are supplied.
- Explicitly mapped domain signals can be converted to correlation observations only when the caller supplies a weakness key for every signal. Confidence remains caller-supplied; no weakness or confidence is inferred.
- This is an ingestion contract only; it does not claim a live integration with any platform.

### Explicit relationship graph
- Accepts only caller-supplied directed asset relationships with evidence IDs.
- Enumerates simple paths with strict depth (maximum 8) and result (maximum
  100) limits.
- Carries relationship types, observation IDs, and evidence references into
  each path.
- Does not infer edges, claim exploitability, or execute any action.

### Cross-domain signal correlation bridge
- Convert normalized domain signals into correlation observations only through an explicit signal-ID to weakness-key mapping.
- Require complete mapping coverage; reject missing/extra IDs and invalid confidence values.
- Preserve signal source, domain, asset key, and evidence IDs. Independent sourcing still requires distinct source labels.
- This bridge does not infer weakness identity from vendor rule text.

### Network telemetry importers
- Add strict, bounded JSONL importers for Zeek `conn.log` records and Suricata EVE `flow`/`alert` records.
- Validate IP addresses, ports, event types, stable source identifiers, and record sizes before normalization.
- Zeek connections and Suricata flow events become explicitly observed network edges with source/evidence provenance. Suricata alerts become detection signals, not vulnerability claims or graph edges.
- Importers parse caller-supplied text only; they do not launch sensors, capture traffic, or contact remote systems.

### Asset identity resolution
- Accept explicit, evidence-backed claims mapping a source-specific identifier to a canonical asset identifier within a declared namespace.
- Resolve only exact namespace/identifier matches; preserve source names, claim IDs, and evidence references.
- Conflicting canonical targets remain unresolved and are marked conflicted; confidence is downgraded to unknown.
- Agreement never raises confidence above the weakest contributing claim, and repeated claims from one source do not count as independent sourcing.

### Cloud posture report importer
- Add a bounded parser for Prowler JSON-OCSF Detection Finding exports (class UID 2004).
- Preserve provider/account/region/resource identity, check ID, status, severity, finding UID, and evidence provenance. Multi-resource findings expand to one signal per resource while retaining the original finding evidence ID.
- Prowler Kubernetes provider records are mapped to the Kubernetes domain; other providers map to cloud. The parser imports exported JSON only and does not authenticate or call cloud APIs.

### Runtime detection importer — Tetragon
- Parse caller-supplied Tetragon `GetEventsResponse` JSONL records for supported process event variants.
- Preserve node/cluster/workload identity, event type, process binary/PID/exec ID, parent binary when supplied, timestamp, and report evidence provenance.
- Normalize events as Kubernetes detection telemetry only; no exploitability or compromise conclusion is inferred.
- Reject duplicate JSON keys, malformed event envelopes, invalid process structures, malformed timestamps, and unbounded batches.
- Offline import only; does not start Tetragon or connect to a cluster.

### Runtime detection importer — Falco
- Parse caller-supplied Falco JSON alert output (one JSON object per line) with bounded record sizes and counts.
- Preserve rule, priority, timestamp, event source, tags, host identity, selected scalar output fields, and report evidence provenance.
- Normalize alerts as detection signals only; Falco priority is not reinterpreted as vulnerability severity or proof of compromise.
- Reject duplicate JSON keys, malformed timestamps, unsupported priorities, invalid field structures, and duplicate signal identities.
- Offline import only; does not start Falco, collect events, or access a cluster.

### Kubernetes posture report importer
- Parse kube-bench JSON exports using the upstream Controls → tests/groups → results/checks structure.
- Require an explicit cluster ID to keep otherwise identical node-type results from different clusters separate.
- Preserve benchmark version, control/group/check IDs, node type, status, scored flag, actual/expected values, remediation, reason, and report evidence provenance.
- Accept only documented PASS/FAIL/WARN/INFO states; status values are not reinterpreted as exploitability or vulnerability severity.
- Parse exported JSON only; no kube-bench execution, Kubernetes API access, or remediation is performed.

### ScoutSuite report importer
- Parse exported ScoutSuite JSON or its documented `scoutsuite_results =` JavaScript-assignment wrapper without executing JavaScript.
- Normalize finding rule items into configuration signals while retaining provider, account, service, rule key, severity level, resource path, and report-level evidence provenance.
- Prefer ScoutSuite `display_path` templates to produce stable resource locators across rules. These are report-path locators, not provider-native canonical IDs; cross-provider joins still require explicit identity claims.
- Require provider identity from the caller because it is not reliably present in every report version. Kubernetes domain mapping occurs only when the caller explicitly supplies `provider='kubernetes'`.
- Reject duplicate JSON keys, executable JavaScript, malformed paths, oversized reports, and unbounded finding batches.
- Importer parses offline exports only; no credentials or cloud APIs are used.

### SharpHound Active Directory collection importer

- Parse bounded SharpHound v3-v6 JSON collection files supplied together or a
  bounded ZIP archive (without extracting files), preserving object IDs,
  object types, display metadata, and report-level integrity evidence.
- Normalize group/primary-group membership, object containment/child-object
  links, active computer sessions (`HasSession`), local Administrators
  membership (`AdminTo`), directed domain trusts (`Trusts`), and ACEs as
  principal-to-object edges carrying the reported right name and inherited
  flag. Other local groups remain generic `LocalGroupMember` edges.
- Resolve relationship endpoints only against exact object identifiers in the
  supplied file set. Unresolved principals are skipped rather than invented.
- Supports a documented subset of the SharpHound collection format; it does
  not yet normalize every session, delegation, trust, certificate, GPO, or
  local-group relationship type. No AD collection or BloodHound API call occurs.

### OWASP Threat Dragon threat-model importer

- Parse offline Threat Dragon JSON exports and preserve model/diagram context,
  element identity, threat category, severity, status, description, mitigation,
  and report-level integrity evidence.
- Accept the documented v1 nested `diagramJson.cells` structure and v2 direct
  cell structure where present; validate common threat fields and enforce
  report, diagram, cell, and threat-count limits.
- Preserve all supported treatment outcomes (Open, Mitigated, Accepted, Transferred,
  Avoided, Eliminated, and N/A) as inactive unless status is Open; map `TBD`/`TBA`
  severity to informational.
- This is a threat-model import, not proof that a threat is exploitable or a
  vulnerability has been observed. No Threat Dragon server connection occurs.

### BloodHound OpenGraph identity importer

- Parse the documented OpenGraph JSON envelope into identity asset signals and
  explicit identity-edge signals, preserving node IDs, kinds, relationship
  kinds, source identity, and report-level evidence digest.
- Resolve edge endpoints only through declared node IDs and require
  `match_by="id"`; name/property matching is rejected to avoid ambiguous joins.
- Edges become graph relationships only through the existing explicit
  `relationship_from_signal` conversion path. No missing edge is inferred.
- Import is offline and bounded. This supports the documented OpenGraph
  interchange shape, not every native BloodHound/SharpHound collection export
  or a live BloodHound API connection.

### Kubescape posture report importer

- Parse the upstream posture report shape emitted by `kubescape scan --format json`,
  including resource-scoped `results[].controls[]` and report metadata.
- Normalize only explicit `failed` controls as Kubernetes configuration signals;
  passed, skipped, and excluded controls are not converted into vulnerabilities.
- Preserve cluster/report identity, the result resource ID and raw-resource
  ID separately, control ID, nested status/substatus/info, Kubescape/format
  versions, and a SHA-256 report evidence reference.
- Bound report bytes, result counts, controls per resource, and normalized
  signal counts; reject duplicate JSON keys and unknown control states.
- Offline report ingestion only; no Kubernetes API or Kubescape scanner is called.

### DefectDojo findings importer

- Parse offline DefectDojo API v2 findings JSON exports (paginated `results`
  envelope or direct list).
- Preserve finding ID, product identity, severity, active/verified flags, CWE,
  status, and report-level SHA-256 evidence reference.
- Use a neutral general domain because DefectDojo may aggregate findings from
  multiple security domains. This is an export importer, not a live API client
  or a write-back connector.

### Faraday vulnerability importer
- Read-only API clients are also available: DefectDojo uses its API v2 token
  and follows only same-origin findings pagination; Faraday reads a workspace's
  API v3 vulnerability endpoint using a caller-supplied session cookie or API
  token (token auth is supported by Faraday v3.9+).
- Clients use TLS verification defaults, reject unencrypted non-loopback HTTP,
  block redirects, bound response sizes/timeouts/page counts, and perform GET
  requests only. They do not create/update/delete findings or auto-remediate.
- API clients are not invoked by default; the caller must explicitly construct
  them with their own endpoint and credentials. Credentials are not persisted.


- Parse offline Faraday Server API v3 vulnerability JSON exports (paginated
  `results`/ `vulnerabilities` envelope or direct list).
- Preserve workspace and parent asset identity, vulnerability ID, severity,
  status, confirmation state, references, and report evidence digest.
- Require explicit workspace and parent identifiers; do not invent an asset
  identity when the export omits scope.
- This is a read-only export importer, not a live Faraday API client or
  vulnerability creation/update integration.

### Evidence-backed attack-path candidates

- Enumerate bounded paths only through caller-supplied explicit relationships.
- Require a source label for every relationship observation ID; reject missing,
  extra, or invalid source mappings.
- Preserve path assets, relationship types, observation IDs, evidence IDs,
  source names, and deterministic path identity.
- Distinguish single-source from multi-source evidence; never infer that
  multi-source evidence proves exploitability.
- Every result is explicitly marked as a candidate, not exploitability proof.

### Risk benchmark evaluation and quality-aware triage

- Accept bounded offline JSON benchmark datasets and evaluate ordinal
  priority bands against caller-labeled cases using band accuracy, mean
  absolute band error, signed band bias, and a confusion matrix.
  Duplicate/empty datasets and malformed labels are rejected.
- Benchmark labels use the same five score bands as the priority heuristic: informational (0), low (1–34), moderate (35–59), high (60–79), and critical (80–100). Mean absolute/signed errors are measured in ordinal band steps.
After splitting a reviewed dataset into training and holdout partitions:

```python
from nexusai.intelligence import (
    calibrate_risk_thresholds,
    evaluate_risk_calibration,
    parse_risk_benchmark_json,
)

training = parse_risk_benchmark_json(training_json)
holdout = parse_risk_benchmark_json(holdout_json)
proposal = calibrate_risk_thresholds(training)
holdout_report = evaluate_risk_calibration(
    holdout,
    thresholds=(
        proposal.low_to_moderate,
        proposal.moderate_to_high,
        proposal.high_to_critical,
    ),
)
```

Example benchmark input (labels must come from a reviewed dataset, not be
generated from the same model):

```json
{
  "cases": [
    {"case_id": "case-001", "predicted_score": 72, "observed_band": "high"},
    {"case_id": "case-002", "predicted_score": 18, "observed_band": "low"}
  ]
}
```

- Provide an offline threshold-calibration proposal from at least 20 reviewed
  labeled cases covering all five bands. It minimizes ordinal band error and
  reports baseline versus proposed metrics. Proposed boundaries can be evaluated
  on a separate holdout set; they are never applied automatically.
- Do not interpret the priority score as a probability; benchmark evaluation
  does not auto-tune weights or claim statistical calibration without a
  representative labeled dataset.
- Keep risk score and evidence-quality score separate. Route high-priority,
  weakly evidenced findings to urgent validation; stronger evidence can route
  high-priority findings to human remediation review.
- This routing is advisory and does not approve or execute remediation.

### Persistent finding store

- Add a standard-library SQLite store for finding identity, append-only evidence
  references, current lifecycle state, and append-only lifecycle events.
- Use parameterized SQL, foreign keys, WAL for file databases, full synchronous
  commits, transactional event append, a schema version, and indexed lookups.
- Enforce unique finding IDs/fingerprints, idempotent evidence accumulation, and
  full lifecycle-history replay before committing transitions; invalid events
  roll back atomically.
- Persistence is local to the configured database file. There is no hosted
  database, multi-user authorization layer, workflow approval UI, or automatic
  remediation executor in this milestone.

### Two-person approval workflow

- Add schema-v2 SQLite approval requests with a four-eyes rule: requester and
  approver must be different identities, only the designated approver can
  approve/reject, and only the requester can cancel a pending request.
- Every request, decision, and cancellation appends an audit event in the same
  transaction as its state change. Decisions are single-use and timestamps
  must be timezone-aware and monotonic relative to the request.
- Existing schema-v1 finding databases migrate additively to schema v2.
- Approval decisions do not automatically change finding lifecycle state or
  execute remediation. The embedding application must authenticate actor
  identities; these records do not provide an authentication/authorization
  system by themselves.

### Example imports and offline analysis

```python
from nexusai.intelligence import (
    analyze_evidence_backed_attack_paths,
    parse_bloodhound_opengraph_json,
    parse_sharphound_json,
    DefectDojoReadOnlyClient,
    FaradayReadOnlyClient,
    parse_defectdojo_findings_json,
    parse_faraday_vulnerabilities_json,
    parse_kubescape_json,
    parse_threat_dragon_json,
)

kubescape_signals = parse_kubescape_json(kubescape_report_json)
bloodhound_signals = parse_bloodhound_opengraph_json(bloodhound_export_json)
sharphound_signals = parse_sharphound_json((users_json, groups_json, computers_json))
defectdojo_signals = parse_defectdojo_findings_json(defectdojo_findings_json)
faraday_signals = parse_faraday_vulnerabilities_json(faraday_vulnerabilities_json)
threat_model = parse_threat_dragon_json(threat_dragon_export_json)

# Optional live read-only pulls (credentials supplied by the operator):
# dojo_signals = DefectDojoReadOnlyClient(base_url, api_token).fetch_findings()
# faraday_signals = FaradayReadOnlyClient(base_url, workspace, session_cookie).fetch_vulnerabilities()

# Convert only explicit BloodHound edge signals to relationships, then pass
# those relationships and an exact observation-ID -> source map to the
# evidence-backed path analyzer. Never infer missing graph edges.
```

The importers consume saved exports. DefectDojo and Faraday live API access,
write-back, and automatic synchronization are not included. The read-only
SQLite store and event workflow are local-library primitives, not a deployed
multi-user case-management service.

### Finding lifecycle foundation
- Generate a deterministic exact-key finding fingerprint from normalized asset and weakness identifiers; this does not perform fuzzy matching.
- Validate append-only lifecycle events across observed, triaged, validated, accepted-risk, remediation-planned, remediated, dismissed, closed, and reopened states.
- Require actor, reason, timezone-aware timestamp, and evidence references for each transition.
- Replay immutable ordered event batches, rejecting stale states, invalid transitions, duplicate event IDs, cross-finding events, and out-of-order timestamps.
- This is a pure validation/replay primitive, not persistent storage, an approval system, or a remediation executor.

### Format references
- Zeek `conn.log`: https://docs.zeek.org/en/current/reference/logs/conn.html
- Suricata EVE JSON: https://docs.suricata.io/en/latest/output/eve/eve-json-format.html
- Prowler JSON-OCSF example: https://github.com/prowler-cloud/prowler/blob/master/examples/output/example_output_aws.ocsf.json
- OCSF Detection Finding class: https://github.com/ocsf/ocsf-schema/blob/main/events/findings/detection_finding.json
- ScoutSuite report export format: https://github.com/nccgroup/ScoutSuite/wiki/Exporting-and-Programmatically-Accessing-the-Report
- ScoutSuite rule processing and finding-item paths: https://github.com/nccgroup/ScoutSuite/blob/master/ScoutSuite/core/processingengine.py
- kube-bench JSON output structs: https://github.com/aquasecurity/kube-bench/blob/main/check/controls.go
- kube-bench check result fields and states: https://github.com/aquasecurity/kube-bench/blob/main/check/check.go
- Kubescape posture JSON fixture (resource-scoped controls/status objects): https://github.com/kubescape/kubescape/blob/master/core/cautils/getter/testdata/mock_posture_report.json
- Kubescape status/substatus constants: https://pkg.go.dev/github.com/kubescape/opa-utils/reporthandling/apis
- BloodHound OpenGraph graph/node/edge JSON contract: https://bloodhound.specterops.io/opengraph/developer/graph-data
- SharpHound collector and JSON output implementation: https://github.com/SpecterOps/SharpHound
- OWASP Threat Dragon v1/v2 model format and schemas: https://www.threatdragon.com/docs/development/schema.html
- DefectDojo API v2 findings and import/export API: https://docs.defectdojo.com/en/api/api-v2-docs/
- Faraday Server API v3 vulnerability endpoint and cookie authentication: https://docs.faradaysec.com/API-Server/
- Faraday API token authentication (v3.9+): https://docs.faradaysec.com/API-Token/
- Tetragon JSON event examples: https://github.com/cilium/tetragon/blob/main/testdata/events.json
- Tetragon event envelope and supported event types: https://github.com/cilium/tetragon/blob/main/api/v1/tetragon/events.proto

## Example API usage

```python
from nexusai.intelligence import (
    correlate_domain_signals,
    parse_falco_jsonl,
    parse_tetragon_jsonl,
    parse_kube_bench_json,
    parse_prowler_ocsf_json,
    parse_scoutsuite_report,
)

prowler_signals = parse_prowler_ocsf_json(prowler_json_text)
scout_signals = parse_scoutsuite_report(scoutsuite_export_text, provider="aws")
falco_signals = parse_falco_jsonl(falco_jsonl_lines)
tetragon_signals = parse_tetragon_jsonl(tetragon_jsonl_lines)
kube_signals = parse_kube_bench_json(kube_bench_json_text, cluster_id="cluster-prod")

# A caller must map each signal to a known weakness explicitly before correlation.
signals = tuple(prowler_signals + scout_signals + kube_signals + falco_signals + tetragon_signals)
weakness_by_signal_id = {
    signal.signal_id: explicit_weakness_mapping[signal.signal_id]
    for signal in signals
}
groups = correlate_domain_signals(
    signals,
    weakness_keys=weakness_by_signal_id,
)
```

These functions parse caller-supplied exports and return immutable typed signals.
The example does not launch scanners, collect cloud data, access Kubernetes,
or remediate resources.

## Automated security checks

- CI runs the Python test matrix on 3.11, 3.12, and 3.13.
- Ruff checks intelligence modules, intelligence tests, and offline integration tests.
- Bandit runs high-severity static security checks over the intelligence package.
- API client tests use mocked HTTP and a loopback-only local server, including
  redirect blocking; no live API credentials or external services are required.

## Security and trust boundaries
- Correlation is a prioritization aid, not proof of a vulnerability.
- Multiple observations from one source do not count as independent sourcing.
- Tool-reported observations remain tool-reported.
- No scanner execution, live network integration, cloud connector, Kubernetes component,
  identity engine, or threat-modeling engine is installed or executed here.
- The graph enumerator reports candidate paths through explicitly supplied relationships; it does not infer missing edges or prove exploitability.
- Human or independent-tool validation requirements in the finding lifecycle
  remain unchanged.

## Planned Phase 2 increments
1. Domain-specific ingestion contracts for network telemetry, cloud posture,
   Kubernetes/runtime, and identity relationship data.
2. Asset identity resolution with explicit confidence and collision handling.
3. Evidence-backed relationship graph and attack-path candidates with
   provenance and uncertainty.
4. Risk model calibration, explainable remediation prioritization, and
   lifecycle integration.
5. Cross-domain fixtures, migration/security tests, and authorized lab
   validation once an isolated execution environment is available.
