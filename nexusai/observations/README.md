# Observation ingestion

Observation ingestion accepts bounded output only from a completed job whose capability metadata matches the reported adapter identity and version.

- Raw bytes are stored through the protected EvidenceService; no raw scanner output is copied into job metadata.
- Each observation references its raw evidence artifact and carries a SHA-256 digest.
- Imported observations are always labelled `tool_reported`; they are not validated findings.
- Ingestion is limited to terminal job states and exact adapter/capability identity.
- `ingest_evidence()` can link an existing unreviewed scanner-report EvidenceRef after job completion; it rechecks job, adapter, capability, engagement and evidence provenance without copying the raw bytes again.
- Audit records are required for observation metadata registration.
- If observation registration fails after evidence capture, the raw artifact remains independently catalogued and auditable.

The service does not parse arbitrary scanner HTML, execute tools, interpret findings, or allow AI to validate observations. Parsing/normalization, durable observation-event history, and full transactional coordination with evidence storage remain future work.
