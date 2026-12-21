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

### Typed domain ingestion contracts
- Define bounded, immutable signal records for network, cloud, Kubernetes, and identity domains.
- Require source identity and evidence references for every normalized signal.
- Bound attribute count and size; reject duplicate IDs, duplicate evidence, and duplicate attribute keys.
- Explicit identity-edge and network-edge signals can be converted into graph edges only when both target and relationship type are supplied.
- This is an ingestion contract only; it does not claim a live integration with any platform.

### Explicit relationship graph
- Accepts only caller-supplied directed asset relationships with evidence IDs.
- Enumerates simple paths with strict depth (maximum 8) and result (maximum
  100) limits.
- Carries relationship types, observation IDs, and evidence references into
  each path.
- Does not infer edges, claim exploitability, or execute any action.

### Network telemetry importers\n- Add strict, bounded JSONL importers for Zeek `conn.log` records and Suricata EVE `flow`/`alert` records.\n- Validate IP addresses, ports, event types, stable source identifiers, and record sizes before normalization.\n- Zeek connections and Suricata flow events become explicitly observed network edges with source/evidence provenance. Suricata alerts become detection signals, not vulnerability claims or graph edges.\n- Importers parse caller-supplied text only; they do not launch sensors, capture traffic, or contact remote systems.\n\n### Asset identity resolution\n- Accept explicit, evidence-backed claims mapping a source-specific identifier to a canonical asset identifier within a declared namespace.\n- Resolve only exact namespace/identifier matches; preserve source names, claim IDs, and evidence references.\n- Conflicting canonical targets remain unresolved and are marked conflicted; confidence is downgraded to unknown.\n- Agreement never raises confidence above the weakest contributing claim, and repeated claims from one source do not count as independent sourcing.\n\n### Cloud posture report importer\n- Add a bounded parser for Prowler JSON-OCSF Detection Finding exports (class UID 2004).\n- Preserve provider/account/region/resource identity, check ID, status, severity, finding UID, and evidence provenance. Multi-resource findings expand to one signal per resource while retaining the original finding evidence ID.\n- Prowler Kubernetes provider records are mapped to the Kubernetes domain; other providers map to cloud. The parser imports exported JSON only and does not authenticate or call cloud APIs.\n\n### Format references\n- Zeek `conn.log`: https://docs.zeek.org/en/current/reference/logs/conn.html\n- Suricata EVE JSON: https://docs.suricata.io/en/latest/output/eve/eve-json-format.html\n- Prowler JSON-OCSF example: https://github.com/prowler-cloud/prowler/blob/master/examples/output/example_output_aws.ocsf.json\n- OCSF Detection Finding class: https://github.com/ocsf/ocsf-schema/blob/main/events/findings/detection_finding.json\n\n## Security and trust boundaries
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
