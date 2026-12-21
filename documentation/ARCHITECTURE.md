# NexusAI Architecture

## 1. Design goals

NexusAI is designed as a modular, local-first cybersecurity platform. Its components must remain independently understandable, replaceable, and auditable.

## 2. Proposed layers

### Core
Shared data models, configuration, logging, errors, and lifecycle management.

### Orchestrator
Coordinates user requests, plans approved workflows, delegates tasks, and tracks execution state. It must not bypass policy enforcement.

### Policy and authorization
Defines target scope, permitted operations, exclusions, approval requirements, timeouts, and execution limits.

### Integrations
Adapters for independently maintained security tools. Integrations must use documented interfaces and normalized results.

### Evidence
Stores raw tool outputs, timestamps, target context, provenance, and validation status. Findings must retain links to supporting evidence.

### AI providers
A provider abstraction with local inference as the default design target. Optional remote providers may be added later. Provider availability must never be required for deterministic scanning.

### API and CLI
Stable interfaces for user interaction and future dashboard development.

## 3. Initial integrations

- ARTEX
- Pentest-AI
- Deep Eye
- HexStrike AI

Each integration must be assessed for capabilities, dependencies, safety, licence obligations, and resource requirements before activation.

## 4. Execution lifecycle

1. Receive a user request.
2. Resolve and validate authorized targets.
3. Build a policy-constrained plan.
4. Obtain required human approvals.
5. Execute approved tools through adapters.
6. Preserve raw outputs and provenance.
7. Normalize and validate findings.
8. Correlate evidence and identify uncertainty.
9. Produce an explainable report.

## 5. AI trust boundary

AI-generated plans and explanations are untrusted proposals. They cannot independently authorize targets, override policy, fabricate findings, or mark unverified results as confirmed.

## 6. Resource strategy

The initial implementation must be compatible with modest consumer hardware. Heavy services, large models, and unnecessary background processes are not architectural requirements.
