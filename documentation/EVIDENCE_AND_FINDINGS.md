# Evidence and Finding Lifecycle

Status: Proposed contract, version 1.

All imported tool output, scanner alerts, model summaries, and user artifacts are untrusted until validated. Preserve provenance and distinguish observations from conclusions.

## Evidence capture

Preserve immutable artifact ID and SHA-256, byte size, media type, collection time, source adapter/tool/version, job and engagement IDs, policy-evaluated target, collection method, redaction state, and parent artifact for derivatives.

Store raw evidence outside ordinary logs in access-controlled storage. Storage references are opaque and reveal no filesystem paths or credentials. Hashes detect content changes; they do not prove source truthfulness.

Minimize collection and retain only authorized data. Exclude or redact secrets and unrelated personal data. Audit evidence access and export.

## Observation ingestion

1. Verify job, engagement, adapter identity, and capability version.
2. Enforce response schema and strict size/depth limits.
3. Sanitize strings; never render scanner HTML as trusted markup.
4. Preserve raw bytes when permitted and compute a digest.
5. Normalize observations while retaining bounded source-specific fields.
6. Record ingestion actor/time and link evidence.
7. Mark provenance gaps explicitly; never infer missing metadata.

Malformed output is never silently converted into a valid observation.

## Finding states

- candidate: a hypothesis from a model, rule, or heuristic.
- observed: attributable observations support that a tool reported the condition.
- validated: independent verification supports the condition within the recorded scope and method.
- rejected: checked and found unsupported, irreproducible, or out of scope.

Allowed transitions: candidate to observed, validated, or rejected; observed to validated or rejected; validated to rejected only through a new review event with reason/evidence; rejected to candidate only through an explicit reopen event.

A model may propose a transition but cannot authorize validation. Validation requires validator, timestamp, method, target, evidence, and result. Record reproducibility limits and environmental constraints.

## Deduplication and scoring

A fingerprint may combine normalized weakness class, canonical target, affected component/endpoint, and stable evidence attributes. It is an aid, not proof of equivalence. Preserve source IDs and permit multiple observations per normalized finding. Do not merge across engagements without explicit policy.

Severity describes impact under a documented method; confidence describes evidence strength. They are separate. AI-generated values are advisory and labeled as such. Unknown stays unknown.

## Reporting

Separate candidate hypotheses, tool-reported observations, independently validated findings, rejected findings, and coverage gaps. State tested scope, time window, adapter versions, exclusions, and limitations. No findings does not mean a target is secure.