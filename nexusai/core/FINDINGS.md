# Finding lifecycle

The finding primitives enforce explicit status transitions and keep severity separate from confidence.

- Candidate and observed records are not claims of verified vulnerability.
- Moving to observed requires at least one attributable observation ID.
- Validated requires a confirmed validation record, an independent human or deterministic-tool validator, and reviewed evidence from the same engagement.
- Rejected requires a recorded non-confirming result and reviewed evidence.
- Model/AI output is not an accepted validator kind.
- Reopening a rejected finding is an explicit transition back to candidate; prior evidence remains linked.
- Fingerprints are deduplication hints only, not proof of equivalence.

The primitives are in-memory domain logic. Persistence, observation storage, authorization of validators, audit events, and end-to-end validation remain future service responsibilities.
