# HexStrike AI Integration Review

Status: Preliminary source-level review of the exact pinned submodule revision. No HexStrike code was executed.

## Reviewed source revision

- Repository: `ZeroFluxAI/hexstrike-ai`
- Pinned submodule commit: `d689933ff579d839c676c82b231f8e98326c5f04`
- Reviewed files: `hexstrike_server.py`, `hexstrike_mcp.py`, `requirements.txt`, and the repository README.

This is a focused review of the API/MCP boundary and command-execution surface, not a complete audit of every tool wrapper or dependency.

## Critical integration findings

### 1. The HTTP API has no authentication boundary

The inspected server source contains no API-key middleware, `before_request` authentication hook, or required Authorization header. The MCP client sends requests to the HTTP API without an authentication token.

The server starts Flask with `host="0.0.0.0"`, making the API listen on all interfaces by default. A network-reachable unauthenticated API that can launch security tools and manage processes is not acceptable as a NexusAI integration boundary.

### 2. The API exposes generic command execution

The server exposes `POST /api/command` and many individual tool routes. The source contains shell-enabled subprocess execution paths. This creates a broad command-execution surface rather than a typed, capability-specific adapter contract.

NexusAI must not call or expose the generic command endpoint. Replacing the client with an MCP wrapper does not reduce the underlying server authority.

### 3. File and process management are exposed remotely

The server exposes file create, modify, delete, and list endpoints; process list/status/terminate/pause/resume endpoints; and Python package install/execute endpoints. These are powerful host-level operations, not ordinary read-only security observations.

The MCP wrapper exposes corresponding capabilities. They must not be registered in NexusAI's capability registry.

### 4. The tool catalogue includes high-impact capabilities

The server registers routes for broad reconnaissance, scanners, brute-force tools, exploitation frameworks, password tools, cloud/Kubernetes tools, binary analysis, Python execution, and AI-generated payload workflows. The current server interface does not bind each request to a NexusAI engagement, request digest, approval, or scope decision.

A route allowlist alone is insufficient while generic command execution and unauthenticated process/file endpoints remain reachable.

### 5. No NexusAI scope or network-egress enforcement exists at this boundary

The reviewed HTTP API accepts tool-specific request data and dispatches commands. It does not receive a signed NexusAI policy decision or enforce NexusAI target scope, DNS/IP restrictions, engagement budgets, or approval leases.

Any future wrapper would need to enforce those controls before dispatch and run in a sandbox whose network egress is independently restricted.

## Decision

HexStrike AI is not suitable for direct integration in its current pinned state. The unauthenticated all-interface HTTP server, generic command execution, shell-enabled subprocess paths, remote file/process management, and broad tool catalogue exceed the trust boundary NexusAI can safely delegate to it.

Do not start the HexStrike HTTP server. Do not connect the MCP client. Do not expose generic command execution, Python execution, package installation, file mutation, process control, exploitation, or brute-force routes through NexusAI.

A future reconsideration requires:
1. Authentication and authorization on every server route, bound to a local authenticated principal.
2. Loopback-only binding by default and network isolation.
3. Removal or hard disablement of generic shell/command and Python execution endpoints.
4. A small typed capability allowlist with argument schemas and no shell-string interpolation.
5. NexusAI policy checks, request-digest binding, approval enforcement, and scope checks before every dispatch.
6. OS/container isolation, filesystem allowlists, process/resource limits, and restricted egress.
7. Full review of each retained tool wrapper and its dependency/licence footprint.

No upstream source, fork, or submodule was modified during this review.
