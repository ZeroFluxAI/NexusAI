"""SQLite-backed job metadata and transactional job-event ledger.

No target requests, credentials, or raw tool output are persisted here. The
caller stores sensitive request material in a separate protected store and
retains only an opaque reference outside this initial metadata layer.
"""

from __future__ import annotations

import ipaddress
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

from nexusai.core.digests import sha256_digest
from nexusai.core.encrypted_sqlite import backup_encrypted_database, connect_database
from nexusai.core.sqlite_security import backup_sqlite_connection, prepare_private_sqlite_path
from nexusai.core.models import JobStatus, ResourceBudget, RiskLevel
from nexusai.orchestrator.state_machine import InvalidTransition, validate_transition
from nexusai.policy.engine import PolicyDecision
from nexusai.runtime.dispatch_gate import DispatchAuthorization


class JobNotFound(KeyError):
    """Raised when a requested job does not exist."""


class IdempotencyConflict(ValueError):
    """Raised when an idempotency key is reused for a different request."""


@dataclass(frozen=True, slots=True)
class JobRecord:
    job_id: str
    engagement_id: str
    capability_id: str
    adapter_id: str
    adapter_version: str
    capability_version: str
    capability_risk_level: RiskLevel
    requested_by: str
    requested_by_role: str
    status: JobStatus
    request_digest: str
    request_ref: str | None = field(repr=False)
    scope_digest: str
    budget: ResourceBudget
    cancel_requested: bool
    policy_decision_id: str | None
    approval_id: str | None
    policy_version: str | None
    policy_expires_at: str | None
    created_at: str
    updated_at: str
    finished_at: str | None
    idempotency_key: str | None


@dataclass(frozen=True, slots=True)
class JobEvent:
    sequence: int
    event_id: str
    engagement_id: str
    job_id: str
    event_type: str
    actor: str
    occurred_at: str
    correlation_id: str
    payload_digest: str
    previous_event_digest: str | None
    event_digest: str


_TERMINAL = {
    JobStatus.SUCCEEDED,
    JobStatus.FAILED,
    JobStatus.CANCELLED,
    JobStatus.DENIED,
    JobStatus.TIMED_OUT,
}


class JobStore:
    """Thread-safe SQLite job store with transactional status audit events."""

    def __init__(self, database_path: str | Path, *, encryption_key: bytes | None = None) -> None:
        path = str(database_path)
        if not path:
            raise ValueError("database_path must not be empty.")
        if path != ":memory:":
            expanded = Path(path).expanduser()
            expanded.parent.mkdir(parents=True, exist_ok=True)
            path = prepare_private_sqlite_path(expanded, encrypted=encryption_key is not None)
        self._database_path = path
        self._encryption_key = encryption_key
        self._connection = connect_database(
            path, timeout=5.0, encryption_key=encryption_key, check_same_thread=False
        )
        self._lock = RLock()
        self._audit_cache_sequence = -1
        self._audit_cache_digest = None
        self._audit_cache_data_version = None
        with self._lock:
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA busy_timeout = 5000")
            self._connection.execute("PRAGMA synchronous = FULL")
            if path != ":memory:":
                self._connection.execute("PRAGMA journal_mode = WAL")
            self._initialize()

    def _initialize(self) -> None:
        version = self._connection.execute("PRAGMA user_version").fetchone()[0]
        if version > 7:
            raise RuntimeError(f"Job database schema version {version} is newer than this application.")
        self._connection.executescript("""
            CREATE TABLE IF NOT EXISTS jobs (
                job_id TEXT PRIMARY KEY,
                engagement_id TEXT NOT NULL,
                capability_id TEXT NOT NULL,
                adapter_id TEXT NOT NULL,
                adapter_version TEXT NOT NULL,
                capability_version TEXT NOT NULL,
                capability_risk_level TEXT NOT NULL CHECK (capability_risk_level IN ('read_only','low','moderate','high','critical')),
                requested_by TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN (
                    'queued','awaiting_approval','authorized','running',
                    'succeeded','failed','cancelled','denied','timed_out'
                )),
                request_digest TEXT NOT NULL CHECK (length(request_digest) = 64),
                request_ref TEXT,
                timeout_seconds INTEGER NOT NULL CHECK (timeout_seconds > 0),
                max_operations INTEGER NOT NULL CHECK (max_operations > 0),
                max_output_bytes INTEGER NOT NULL CHECK (max_output_bytes > 0),
                max_concurrency INTEGER NOT NULL CHECK (max_concurrency > 0),
                cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK (cancel_requested IN (0,1)),
                policy_decision_id TEXT,
                approval_id TEXT,
                policy_version TEXT,
                policy_expires_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                finished_at TEXT,
                idempotency_key TEXT
            );

            CREATE UNIQUE INDEX IF NOT EXISTS uq_jobs_idempotency
            ON jobs(engagement_id, idempotency_key)
            WHERE idempotency_key IS NOT NULL;

            CREATE TABLE IF NOT EXISTS job_egress_addresses (
                job_id TEXT NOT NULL,
                address TEXT NOT NULL,
                PRIMARY KEY(job_id, address),
                FOREIGN KEY(job_id) REFERENCES jobs(job_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS job_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                engagement_id TEXT NOT NULL,
                job_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                correlation_id TEXT NOT NULL,
                payload_digest TEXT NOT NULL CHECK (length(payload_digest) = 64),
                previous_event_digest TEXT,
                event_digest TEXT NOT NULL CHECK (length(event_digest) = 64),
                FOREIGN KEY(job_id) REFERENCES jobs(job_id)
            );
        """)
        if version == 1:
            columns = {
                row["name"] for row in self._connection.execute("PRAGMA table_info(jobs)")
            }
            for name, definition in (
                ("policy_decision_id", "TEXT"),
                ("approval_id", "TEXT"),
                ("policy_version", "TEXT"),
                ("policy_expires_at", "TEXT"),
            ):
                if name not in columns:
                    self._connection.execute(f"ALTER TABLE jobs ADD COLUMN {name} {definition}")
        if version in {1, 2}:
            columns = {row["name"] for row in self._connection.execute("PRAGMA table_info(jobs)")}
            for name, definition in (
                ("adapter_id", "TEXT NOT NULL DEFAULT 'legacy-unbound'"),
                ("adapter_version", "TEXT NOT NULL DEFAULT 'legacy-unbound'"),
                ("capability_version", "TEXT NOT NULL DEFAULT 'legacy-unbound'"),
                ("capability_risk_level", "TEXT NOT NULL DEFAULT 'critical'"),
            ):
                if name not in columns:
                    self._connection.execute(f"ALTER TABLE jobs ADD COLUMN {name} {definition}")
        columns = {row["name"] for row in self._connection.execute("PRAGMA table_info(jobs)")}
        if "request_ref" not in columns:
            self._connection.execute("ALTER TABLE jobs ADD COLUMN request_ref TEXT")
        if "requested_by_role" not in columns:
            self._connection.execute(
                "ALTER TABLE jobs ADD COLUMN requested_by_role TEXT NOT NULL DEFAULT 'operator'"
            )
        if "scope_digest" not in columns:
            self._connection.execute(
                "ALTER TABLE jobs ADD COLUMN scope_digest TEXT NOT NULL DEFAULT ''"
            )
        self._connection.execute("PRAGMA user_version = 7")

    @staticmethod
    def _validate_uuid(value: str, field: str) -> str:
        try:
            return str(uuid.UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError(f"{field} must be a valid UUID.") from exc

    @staticmethod
    def _validate_digest(value: str) -> None:
        if not isinstance(value, str) or len(value) != 64:
            raise ValueError("request_digest must be a SHA-256 hex digest.")
        try:
            int(value, 16)
        except ValueError as exc:
            raise ValueError("request_digest is malformed.") from exc

    def _append_event(
        self,
        *,
        engagement_id: str,
        job_id: str,
        event_type: str,
        actor: str,
        correlation_id: str,
        payload_digest: str,
        occurred_at: str,
    ) -> None:
        # Enforce the ledger invariant at the single append boundary. This
        # covers every caller (including cancellation, guard-driven lease
        # expiry, and ordinary state transitions), so no mutation can extend
        # an already-corrupt chain and make the corruption harder to diagnose.
        # Callers invoke _append_event inside their write transaction; raising
        # here rolls their preceding state update back atomically.
        if not self._audit_chain_valid_for_write():
            raise InvalidTransition(
                "Job-event audit chain is invalid; refusing to append an event."
            )
        previous_row = self._connection.execute(
            "SELECT event_digest FROM job_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous = previous_row["event_digest"] if previous_row else None
        fields = {
            "event_id": str(uuid.uuid4()),
            "engagement_id": engagement_id,
            "job_id": job_id,
            "event_type": event_type,
            "actor": actor,
            "occurred_at": occurred_at,
            "correlation_id": correlation_id,
            "payload_digest": payload_digest,
            "previous_event_digest": previous,
        }
        event_digest = sha256_digest(fields)
        self._connection.execute(
            """INSERT INTO job_events (
                event_id, engagement_id, job_id, event_type, actor,
                occurred_at, correlation_id, payload_digest,
                previous_event_digest, event_digest
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                fields["event_id"], engagement_id, job_id, event_type, actor,
                occurred_at, correlation_id, payload_digest, previous, event_digest,
            ),
        )

    @staticmethod
    def _record(row: sqlite3.Row) -> JobRecord:
        return JobRecord(
            job_id=row["job_id"],
            engagement_id=row["engagement_id"],
            capability_id=row["capability_id"],
            adapter_id=row["adapter_id"],
            adapter_version=row["adapter_version"],
            capability_version=row["capability_version"],
            capability_risk_level=RiskLevel(row["capability_risk_level"]),
            requested_by=row["requested_by"],
            requested_by_role=row["requested_by_role"],
            status=JobStatus(row["status"]),
            request_digest=row["request_digest"],
            request_ref=row["request_ref"],
            scope_digest=row["scope_digest"],
            budget=ResourceBudget(
                timeout_seconds=row["timeout_seconds"],
                max_operations=row["max_operations"],
                max_output_bytes=row["max_output_bytes"],
                max_concurrency=row["max_concurrency"],
            ),
            cancel_requested=bool(row["cancel_requested"]),
            policy_decision_id=row["policy_decision_id"],
            approval_id=row["approval_id"],
            policy_version=row["policy_version"],
            policy_expires_at=row["policy_expires_at"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            finished_at=row["finished_at"],
            idempotency_key=row["idempotency_key"],
        )

    def create_job(
        self,
        *,
        engagement_id: str,
        capability_id: str,
        adapter_id: str,
        adapter_version: str,
        capability_version: str,
        capability_risk_level: RiskLevel,
        requested_by: str,
        request_digest: str,
        requested_by_role: str = "operator",
        scope_digest: str = "",
        budget: ResourceBudget,
        idempotency_key: str | None = None,
        job_id: str | None = None,
        request_ref: str | None = None,
    ) -> JobRecord:
        engagement_id = self._validate_uuid(engagement_id, "engagement_id")
        job_id = self._validate_uuid(job_id or str(uuid.uuid4()), "job_id")
        self._validate_digest(request_digest)
        request_digest = request_digest.lower()
        if not isinstance(budget, ResourceBudget):
            raise TypeError("budget must be a ResourceBudget.")
        if any(not isinstance(value, str) or not value.strip() for value in (capability_id, adapter_id, adapter_version, capability_version, requested_by)):
            raise ValueError("Capability, adapter, version and actor identifiers are required.")
        if not isinstance(capability_risk_level, RiskLevel):
            raise TypeError("capability_risk_level must be a RiskLevel.")
        if (
            not isinstance(requested_by_role, str)
            or requested_by_role not in {"owner", "admin", "operator", "reviewer", "viewer"}
        ):
            raise ValueError("requested_by_role is not a supported engagement role.")
        if (
            not isinstance(scope_digest, str)
            or (scope_digest and (
                len(scope_digest) != 64
                or any(char not in "0123456789abcdef" for char in scope_digest)
            ))
        ):
            raise ValueError("scope_digest must be an empty value or a lowercase SHA-256 digest.")
        if request_ref is not None:
            try:
                parsed_ref = uuid.UUID(hex=request_ref)
            except (ValueError, TypeError, AttributeError) as exc:
                raise ValueError("request_ref must be an opaque UUID-hex reference.") from exc
            if parsed_ref.hex != request_ref:
                raise ValueError("request_ref must be canonical lowercase UUID hex.")
        if idempotency_key is not None and (
            not isinstance(idempotency_key, str)
            or not idempotency_key.strip()
            or len(idempotency_key) > 128
        ):
            raise ValueError("idempotency_key must be 1-128 non-whitespace characters.")

        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                if idempotency_key is not None:
                    existing = self._connection.execute(
                        "SELECT * FROM jobs WHERE engagement_id=? AND idempotency_key=?",
                        (engagement_id, idempotency_key),
                    ).fetchone()
                    if existing:
                        if request_ref is not None and not existing["request_ref"]:
                            raise IdempotencyConflict(
                                "Existing idempotent job has no encrypted request payload."
                            )
                        if (
                            existing["request_digest"] != request_digest
                            or existing["capability_id"] != capability_id
                            or existing["adapter_id"] != adapter_id
                            or existing["adapter_version"] != adapter_version
                            or existing["capability_version"] != capability_version
                            or existing["capability_risk_level"] != capability_risk_level.value
                            or existing["requested_by"] != requested_by
                            or existing["requested_by_role"] != requested_by_role
                            or existing["scope_digest"] != scope_digest
                            or existing["timeout_seconds"] != budget.timeout_seconds
                            or existing["max_operations"] != budget.max_operations
                            or existing["max_output_bytes"] != budget.max_output_bytes
                            or existing["max_concurrency"] != budget.max_concurrency
                        ):
                            raise IdempotencyConflict(
                                "Idempotency key already belongs to a different request."
                            )
                        self._connection.execute("COMMIT")
                        return self._record(existing)

                self._connection.execute(
                    """INSERT INTO jobs (
                        job_id, engagement_id, capability_id, adapter_id, adapter_version,
                        capability_version, capability_risk_level, requested_by, requested_by_role, status,
                        request_digest, request_ref, scope_digest, timeout_seconds, max_operations,
                        max_output_bytes, max_concurrency, cancel_requested,
                        policy_decision_id, approval_id, policy_version, policy_expires_at,
                        created_at, updated_at, finished_at, idempotency_key
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, NULL, NULL, ?, ?, NULL, ?)""",
                    (
                        job_id, engagement_id, capability_id, adapter_id, adapter_version,
                        capability_version, capability_risk_level.value, requested_by, requested_by_role,
                        request_digest, request_ref, scope_digest, budget.timeout_seconds, budget.max_operations,
                        budget.max_output_bytes, budget.max_concurrency, now, now,
                        idempotency_key,
                    ),
                )
                self._append_event(
                    engagement_id=engagement_id,
                    job_id=job_id,
                    event_type="job.created",
                    actor=requested_by,
                    correlation_id=job_id,
                    payload_digest=sha256_digest({
                        "request_digest": request_digest,
                        "request_ref": request_ref,
                        "scope_digest": scope_digest,
                    }),
                    occurred_at=now,
                )
                row = self._connection.execute(
                    "SELECT * FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                self._connection.execute("COMMIT")
                return self._record(row)
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def get_job(self, job_id: str) -> JobRecord:
        job_id = self._validate_uuid(job_id, "job_id")
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM jobs WHERE job_id=?", (job_id,)
            ).fetchone()
        if row is None:
            raise JobNotFound(job_id)
        return self._record(row)

    def list_jobs_for_engagement(
        self, engagement_id: str, *, limit: int = 100,
    ) -> tuple[JobRecord, ...]:
        """Return a bounded newest-first job page for one engagement."""
        engagement_id = self._validate_uuid(engagement_id, "engagement_id")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100.")
        with self._lock:
            rows = self._connection.execute(
                """SELECT * FROM jobs WHERE engagement_id=?
                   ORDER BY created_at DESC, job_id DESC LIMIT ?""",
                (engagement_id, limit),
            ).fetchall()
        return tuple(self._record(row) for row in rows)

    def list_running_jobs(self) -> tuple[JobRecord, ...]:
        """List non-terminal jobs requiring supervisor ownership or recovery."""
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM jobs WHERE status=? ORDER BY created_at, job_id",
                (JobStatus.RUNNING.value,),
            ).fetchall()
        return tuple(self._record(row) for row in rows)

    def get_dispatch_authorization(
        self, job_id: str, *, policy_version: str
    ) -> DispatchAuthorization:
        """Build dispatch authorization only from a live, running durable job.

        Callers cannot construct authority from model output: this method reads
        the persisted decision, approval reference, request digest and lease
        under the store lock and rejects cancelled, terminal, stale or expired
        jobs. The returned value is a snapshot; the execution guard must still
        be polled by the worker supervisor throughout the run.
        """
        job_id = self._validate_uuid(job_id, "job_id")
        if not isinstance(policy_version, str) or not policy_version.strip():
            raise ValueError("policy_version is required.")
        now = datetime.now(timezone.utc)
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM jobs WHERE job_id=?", (job_id,)
            ).fetchone()
            approved_addresses = (
                tuple(
                    item["address"] for item in self._connection.execute(
                        "SELECT address FROM job_egress_addresses WHERE job_id=? ORDER BY address",
                        (job_id,),
                    ).fetchall()
                )
                if row is not None else ()
            )
            authorized_event = (
                self._connection.execute(
                    """SELECT payload_digest FROM job_events
                    WHERE job_id=? AND event_type='job.authorized'
                    ORDER BY sequence DESC LIMIT 1""",
                    (job_id,),
                ).fetchone()
                if row is not None else None
            )
        if row is None:
            raise JobNotFound(job_id)
        if row["status"] != JobStatus.RUNNING.value or row["cancel_requested"]:
            raise InvalidTransition("Only a non-cancelled running job can be dispatched.")
        if not row["request_ref"]:
            raise InvalidTransition("Job has no encrypted immutable request payload.")
        if not row["policy_decision_id"] or not row["policy_version"] or not row["policy_expires_at"]:
            raise InvalidTransition("Job has no persisted policy authorization.")
        if row["policy_version"] != policy_version:
            raise InvalidTransition("Persisted policy version is stale.")
        try:
            expires_at = datetime.fromisoformat(row["policy_expires_at"])
        except (TypeError, ValueError) as exc:
            raise InvalidTransition("Persisted policy expiry is malformed.") from exc
        if expires_at.tzinfo is None or expires_at <= now:
            raise InvalidTransition("Persisted policy authorization has expired.")
        authorization = DispatchAuthorization(
            job_id=row["job_id"],
            engagement_id=row["engagement_id"],
            capability_id=row["capability_id"],
            adapter_id=row["adapter_id"],
            adapter_version=row["adapter_version"],
            capability_version=row["capability_version"],
            risk_level=RiskLevel(row["capability_risk_level"]),
            approved_addresses=approved_addresses,
            request_digest=row["request_digest"],
            budget=ResourceBudget(
                timeout_seconds=row["timeout_seconds"],
                max_operations=row["max_operations"],
                max_output_bytes=row["max_output_bytes"],
                max_concurrency=row["max_concurrency"],
            ),
            policy_decision_id=row["policy_decision_id"],
            policy_version=row["policy_version"],
            policy_expires_at=expires_at,
            approval_id=row["approval_id"],
            request_ref=row["request_ref"],
            scope_digest=row["scope_digest"],
        )
        expected_digest = sha256_digest({
            "decision_id": authorization.policy_decision_id,
            "request_digest": authorization.request_digest,
            "policy_version": authorization.policy_version,
            "expires_at": authorization.policy_expires_at.astimezone(timezone.utc).isoformat(),
            "resolved_addresses": list(authorization.approved_addresses),
            "request_ref": authorization.request_ref,
            "scope_digest": authorization.scope_digest,
        })
        if authorized_event is None or authorized_event["payload_digest"] != expected_digest:
            raise InvalidTransition(
                "Persisted egress allowlist does not match the authorization audit record."
            )
        return authorization

    def verify_dispatch_authorization(
        self,
        authorization: DispatchAuthorization,
        *,
        policy_version: str,
    ) -> bool:
        """Re-read durable state and compare every field before worker gates."""
        if not isinstance(authorization, DispatchAuthorization):
            return False
        if not self.verify_audit_chain():
            return False
        try:
            current = self.get_dispatch_authorization(
                authorization.job_id, policy_version=policy_version
            )
        except (JobNotFound, InvalidTransition, ValueError):
            return False
        return current == authorization

    def record_runtime_event(
        self,
        job_id: str,
        event_type: str,
        *,
        actor: str,
        payload_digest: str,
    ) -> JobEvent:
        """Append an allowlisted worker lifecycle event to the durable hash chain."""
        job_id = self._validate_uuid(job_id, "job_id")
        allowed_events = {
            "worker.dispatch_denied",
            "worker.attested",
            "worker.started",
            "worker.completed",
            "worker.output_captured",
            "worker.observation_linked",
            "worker.observation_link_failed",
            "worker.observation_audit_failed",
            "worker.termination_confirmed",
            "worker.termination_failed",
        }
        if event_type not in allowed_events:
            raise ValueError("Runtime event type is not allowlisted.")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required.")
        self._validate_digest(payload_digest)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                if not self.verify_audit_chain():
                    raise InvalidTransition(
                        "Job-event audit chain is invalid; refusing to append runtime events."
                    )
                row = self._connection.execute(
                    "SELECT * FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                if row is None:
                    raise JobNotFound(job_id)
                status = JobStatus(row["status"])
                if event_type in {
                    "worker.observation_linked",
                    "worker.observation_link_failed",
                    "worker.observation_audit_failed",
                }:
                    if status not in _TERMINAL:
                        raise InvalidTransition("Observation linkage requires a terminal job.")
                elif status != JobStatus.RUNNING:
                    raise InvalidTransition("Worker lifecycle events require a running job.")
                self._append_event(
                    engagement_id=row["engagement_id"],
                    job_id=job_id,
                    event_type=event_type,
                    actor=actor,
                    correlation_id=job_id,
                    payload_digest=payload_digest.lower(),
                    occurred_at=now,
                )
                event = self._connection.execute(
                    "SELECT * FROM job_events WHERE sequence=last_insert_rowid()"
                ).fetchone()
                self._connection.execute("COMMIT")
                return JobEvent(
                    sequence=event["sequence"],
                    event_id=event["event_id"],
                    engagement_id=event["engagement_id"],
                    job_id=event["job_id"],
                    event_type=event["event_type"],
                    actor=event["actor"],
                    occurred_at=event["occurred_at"],
                    correlation_id=event["correlation_id"],
                    payload_digest=event["payload_digest"],
                    previous_event_digest=event["previous_event_digest"],
                    event_digest=event["event_digest"],
                )
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def authorize_job(
        self,
        job_id: str,
        decision: PolicyDecision,
        *,
        actor: str,
    ) -> JobRecord:
        """Bind a queued job to a fresh, matching allow decision."""
        job_id = self._validate_uuid(job_id, "job_id")
        if (
            not isinstance(decision, PolicyDecision)
            or decision.allowed is not True
            or decision.reason_code != "ALLOW"
            or not isinstance(decision.policy_version, str)
            or not decision.policy_version.strip()
        ):
            raise ValueError("A successful, versioned PolicyDecision is required.")
        if decision.approval_id is not None:
            self._validate_uuid(decision.approval_id, "approval_id")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required.")
        now = datetime.now(timezone.utc)
        if decision.expires_at.tzinfo is None or decision.expires_at <= now:
            raise InvalidTransition("Policy decision has expired.")
        addresses = tuple(sorted(decision.resolved_addresses))
        if len(addresses) > 8192 or len(set(addresses)) != len(addresses):
            raise ValueError("Policy decision contains too many or duplicate resolved addresses.")
        for address in addresses:
            try:
                parsed = ipaddress.ip_address(address)
            except (ValueError, TypeError) as exc:
                raise ValueError("Policy decision contains an invalid resolved IP address.") from exc
            if parsed.compressed != address:
                raise ValueError("Resolved IP addresses must use canonical formatting.")
        decision_id = str(uuid.uuid4())
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                if not self.verify_audit_chain():
                    raise InvalidTransition("Job-event audit chain is invalid; refusing authorization.")
                row = self._connection.execute(
                    "SELECT * FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                if row is None:
                    raise JobNotFound(job_id)
                current = JobStatus(row["status"])
                validate_transition(current, JobStatus.AUTHORIZED)
                if decision.request_digest != row["request_digest"]:
                    raise InvalidTransition("Policy decision request digest does not match the job.")
                now_text = now.isoformat()
                expires_text = decision.expires_at.astimezone(timezone.utc).isoformat()
                payload_digest = sha256_digest({
                    "decision_id": decision_id,
                    "request_digest": decision.request_digest,
                    "policy_version": decision.policy_version,
                    "expires_at": expires_text,
                    "resolved_addresses": list(addresses),
                    "request_ref": row["request_ref"],
                    "scope_digest": row["scope_digest"],
                })
                self._connection.execute(
                    """UPDATE jobs SET status=?, policy_decision_id=?, approval_id=?,
                    policy_version=?, policy_expires_at=?, updated_at=?
                    WHERE job_id=? AND status=?""",
                    (JobStatus.AUTHORIZED.value, decision_id, decision.approval_id,
                     decision.policy_version, expires_text, now_text, job_id, current.value),
                )
                self._connection.executemany(
                    "INSERT INTO job_egress_addresses(job_id, address) VALUES (?, ?)",
                    ((job_id, address) for address in addresses),
                )
                self._append_event(
                    engagement_id=row["engagement_id"],
                    job_id=job_id,
                    event_type="job.authorized",
                    actor=actor,
                    correlation_id=job_id,
                    payload_digest=payload_digest,
                    occurred_at=now_text,
                )
                updated = self._connection.execute(
                    "SELECT * FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                self._connection.execute("COMMIT")
                return self._record(updated)
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def start_job(self, job_id: str, *, actor: str, policy_version: str) -> JobRecord:
        """Start only while the job's bound policy decision remains fresh."""
        job_id = self._validate_uuid(job_id, "job_id")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required.")
        if not isinstance(policy_version, str) or not policy_version.strip():
            raise ValueError("current policy_version is required.")
        now = datetime.now(timezone.utc)
        now_text = now.isoformat()
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                if not self.verify_audit_chain():
                    raise InvalidTransition("Job-event audit chain is invalid; refusing to start a worker.")
                row = self._connection.execute(
                    "SELECT * FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                if row is None:
                    raise JobNotFound(job_id)
                current = JobStatus(row["status"])
                validate_transition(current, JobStatus.RUNNING)
                expiry_value = row["policy_expires_at"]
                if not row["policy_decision_id"] or not expiry_value or not row["policy_version"]:
                    raise InvalidTransition("Job has no complete bound policy decision.")
                expiry = datetime.fromisoformat(expiry_value)
                stale_policy = row["policy_version"] != policy_version
                expired_policy = expiry.tzinfo is None or expiry <= now
                if stale_policy or expired_policy:
                    reason = "policy_version_changed" if stale_policy else "policy_decision_expired"
                    payload_digest = sha256_digest({
                        "reason": reason,
                        "policy_decision_id": row["policy_decision_id"],
                        "stored_policy_version": row["policy_version"],
                        "current_policy_version": policy_version,
                    })
                    self._connection.execute(
                        """UPDATE jobs SET status=?, updated_at=?, finished_at=?
                        WHERE job_id=? AND status=?""",
                        (JobStatus.DENIED.value, now_text, now_text, job_id, current.value),
                    )
                    self._append_event(
                        engagement_id=row["engagement_id"],
                        job_id=job_id,
                        event_type=f"job.denied.{reason}",
                        actor=actor,
                        correlation_id=job_id,
                        payload_digest=payload_digest,
                        occurred_at=now_text,
                    )
                else:
                    payload_digest = sha256_digest({
                        "policy_decision_id": row["policy_decision_id"],
                        "policy_expires_at": expiry_value,
                    })
                    self._connection.execute(
                        """UPDATE jobs SET status=?, updated_at=?
                        WHERE job_id=? AND status=?""",
                        (JobStatus.RUNNING.value, now_text, job_id, current.value),
                    )
                    self._append_event(
                        engagement_id=row["engagement_id"],
                        job_id=job_id,
                        event_type="job.started",
                        actor=actor,
                        correlation_id=job_id,
                        payload_digest=payload_digest,
                        occurred_at=now_text,
                    )
                updated = self._connection.execute(
                    "SELECT * FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                self._connection.execute("COMMIT")
                return self._record(updated)
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def transition(
        self,
        job_id: str,
        new_status: JobStatus,
        *,
        actor: str,
        reason: str,
        policy_version: str | None = None,
    ) -> JobRecord:
        job_id = self._validate_uuid(job_id, "job_id")
        if not isinstance(new_status, JobStatus):
            raise TypeError("new_status must be a JobStatus.")
        if new_status in {JobStatus.AUTHORIZED, JobStatus.RUNNING}:
            raise InvalidTransition("Use authorize_job() or start_job() for protected execution states.")
        if not isinstance(actor, str) or not actor.strip() or not isinstance(reason, str) or not reason.strip() or len(reason) > 256:
            raise ValueError("actor is required and reason must be at most 256 characters.")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT * FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                if row is None:
                    raise JobNotFound(job_id)
                current = JobStatus(row["status"])
                validate_transition(current, new_status)
                if current == JobStatus.RUNNING and new_status == JobStatus.SUCCEEDED:
                    if row["cancel_requested"]:
                        raise InvalidTransition("A cancellation request is pending.")
                    if not isinstance(policy_version, str) or policy_version != row["policy_version"]:
                        raise InvalidTransition("Policy version changed; job cannot be marked successful.")
                    if not row["policy_expires_at"] or datetime.fromisoformat(row["policy_expires_at"]) <= datetime.now(timezone.utc):
                        raise InvalidTransition("Policy execution lease expired; job cannot succeed.")
                payload_digest = sha256_digest({
                    "from": current.value,
                    "to": new_status.value,
                    "reason": reason,
                })
                finished_at = now if new_status in _TERMINAL else None
                self._connection.execute(
                    """UPDATE jobs SET status=?, updated_at=?, finished_at=?
                    WHERE job_id=? AND status=?""",
                    (new_status.value, now, finished_at, job_id, current.value),
                )
                self._append_event(
                    engagement_id=row["engagement_id"],
                    job_id=job_id,
                    event_type=f"job.status.{new_status.value}",
                    actor=actor,
                    correlation_id=job_id,
                    payload_digest=payload_digest,
                    occurred_at=now,
                )
                updated = self._connection.execute(
                    "SELECT * FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                self._connection.execute("COMMIT")
                return self._record(updated)
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def check_execution_guard(
        self,
        job_id: str,
        *,
        actor: str,
        policy_version: str,
    ) -> bool:
        """Return whether execution may continue; request cancellation on stale lease."""
        job_id = self._validate_uuid(job_id, "job_id")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required.")
        if not isinstance(policy_version, str) or not policy_version.strip():
            raise ValueError("current policy_version is required.")
        now = datetime.now(timezone.utc)
        now_text = now.isoformat()
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    "SELECT * FROM jobs WHERE job_id=?", (job_id,)
                ).fetchone()
                if row is None:
                    raise JobNotFound(job_id)
                if row["status"] != JobStatus.RUNNING.value:
                    self._connection.execute("COMMIT")
                    return False
                if row["cancel_requested"]:
                    self._connection.execute("COMMIT")
                    return False
                expiry_value = row["policy_expires_at"]
                try:
                    expired = not expiry_value or datetime.fromisoformat(expiry_value) <= now
                except ValueError:
                    expired = True
                stale = row["policy_version"] != policy_version
                if expired or stale:
                    reason = "policy_lease_expired" if expired else "policy_version_changed"
                    payload_digest = sha256_digest({
                        "reason": reason,
                        "policy_decision_id": row["policy_decision_id"],
                        "stored_policy_version": row["policy_version"],
                        "current_policy_version": policy_version,
                    })
                    self._connection.execute(
                        "UPDATE jobs SET cancel_requested=1, updated_at=? WHERE job_id=?",
                        (now_text, job_id),
                    )
                    self._append_event(
                        engagement_id=row["engagement_id"],
                        job_id=job_id,
                        event_type=f"job.cancel_requested.{reason}",
                        actor=actor,
                        correlation_id=job_id,
                        payload_digest=payload_digest,
                        occurred_at=now_text,
                    )
                    self._connection.execute("COMMIT")
                    return False
                self._connection.execute("COMMIT")
                return True
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def request_cancel(self, job_id: str, *, actor: str) -> JobRecord:
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required.")
        job = self.get_job(job_id)
        if job.status in _TERMINAL:
            raise InvalidTransition(f"Cannot cancel terminal job state {job.status.value}.")
        if job.status == JobStatus.RUNNING:
            now = datetime.now(timezone.utc).isoformat()
            with self._lock:
                self._connection.execute("BEGIN IMMEDIATE")
                try:
                    row = self._connection.execute(
                        "SELECT * FROM jobs WHERE job_id=?", (job.job_id,)
                    ).fetchone()
                    if row is None:
                        raise JobNotFound(job.job_id)
                    if row["status"] != JobStatus.RUNNING.value:
                        raise InvalidTransition("Job state changed while cancellation was requested.")
                    if row["cancel_requested"]:
                        self._connection.execute("COMMIT")
                        return self._record(row)
                    self._connection.execute(
                        "UPDATE jobs SET cancel_requested=1, updated_at=? WHERE job_id=?",
                        (now, job.job_id),
                    )
                    payload = sha256_digest({"cancel_requested": True})
                    self._append_event(
                        engagement_id=row["engagement_id"],
                        job_id=job.job_id,
                        event_type="job.cancel_requested",
                        actor=actor,
                        correlation_id=job.job_id,
                        payload_digest=payload,
                        occurred_at=now,
                    )
                    updated = self._connection.execute(
                        "SELECT * FROM jobs WHERE job_id=?", (job.job_id,)
                    ).fetchone()
                    self._connection.execute("COMMIT")
                    return self._record(updated)
                except Exception:
                    self._connection.execute("ROLLBACK")
                    raise
        return self.transition(
            job.job_id, JobStatus.CANCELLED, actor=actor, reason="Cancellation requested before execution."
        )

    def list_events_for_job(self, job_id: str, *, limit: int = 100) -> tuple[JobEvent, ...]:
        job_id = self._validate_uuid(job_id, "job_id")
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500.")
        with self._lock:
            rows = self._connection.execute(
                """SELECT * FROM job_events WHERE job_id=?
                   ORDER BY sequence DESC LIMIT ?""",
                (job_id, limit),
            ).fetchall()
        return tuple(JobEvent(
            sequence=row["sequence"], event_id=row["event_id"],
            engagement_id=row["engagement_id"], job_id=row["job_id"],
            event_type=row["event_type"], actor=row["actor"],
            occurred_at=row["occurred_at"], correlation_id=row["correlation_id"],
            payload_digest=row["payload_digest"],
            previous_event_digest=row["previous_event_digest"],
            event_digest=row["event_digest"],
        ) for row in rows)

    def list_events(self, job_id: str | None = None) -> tuple[JobEvent, ...]:
        query = "SELECT * FROM job_events"
        args: tuple[str, ...] = ()
        if job_id is not None:
            query += " WHERE job_id=?"
            args = (self._validate_uuid(job_id, "job_id"),)
        query += " ORDER BY sequence"
        with self._lock:
            rows = self._connection.execute(query, args).fetchall()
        return tuple(
            JobEvent(
                sequence=row["sequence"],
                event_id=row["event_id"],
                engagement_id=row["engagement_id"],
                job_id=row["job_id"],
                event_type=row["event_type"],
                actor=row["actor"],
                occurred_at=row["occurred_at"],
                correlation_id=row["correlation_id"],
                payload_digest=row["payload_digest"],
                previous_event_digest=row["previous_event_digest"],
                event_digest=row["event_digest"],
            )
            for row in rows
        )

    def _audit_chain_valid_for_write(self) -> bool:
        with self._lock:
            data_version = self._connection.execute("PRAGMA data_version").fetchone()[0]
            latest = self._connection.execute(
                "SELECT sequence,event_digest FROM job_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            sequence = int(latest["sequence"]) if latest else 0
            digest = latest["event_digest"] if latest else None
            if data_version == self._audit_cache_data_version:
                if sequence == self._audit_cache_sequence and digest == self._audit_cache_digest:
                    return True
                if sequence == self._audit_cache_sequence + 1:
                    row = self._connection.execute(
                        "SELECT * FROM job_events WHERE sequence=?", (sequence,)
                    ).fetchone()
                    fields = {
                        "event_id": row["event_id"], "engagement_id": row["engagement_id"],
                        "job_id": row["job_id"], "event_type": row["event_type"],
                        "actor": row["actor"], "occurred_at": row["occurred_at"],
                        "correlation_id": row["correlation_id"],
                        "payload_digest": row["payload_digest"],
                        "previous_event_digest": self._audit_cache_digest,
                    }
                    if (
                        row["previous_event_digest"] == self._audit_cache_digest
                        and sha256_digest(fields) == row["event_digest"]
                    ):
                        self._audit_cache_sequence = sequence
                        self._audit_cache_digest = row["event_digest"]
                        return True
            return self.verify_audit_chain()

    def verify_audit_chain(self) -> bool:
        previous = None
        sequence = 0
        for event in self.list_events():
            fields = {
                "event_id": event.event_id,
                "engagement_id": event.engagement_id,
                "job_id": event.job_id,
                "event_type": event.event_type,
                "actor": event.actor,
                "occurred_at": event.occurred_at,
                "correlation_id": event.correlation_id,
                "payload_digest": event.payload_digest,
                "previous_event_digest": previous,
            }
            if event.previous_event_digest != previous or sha256_digest(fields) != event.event_digest:
                self._audit_cache_sequence = -1
                self._audit_cache_digest = None
                self._audit_cache_data_version = None
                return False
            previous = event.event_digest
            sequence = event.sequence
        with self._lock:
            self._audit_cache_sequence = sequence
            self._audit_cache_digest = previous
            self._audit_cache_data_version = self._connection.execute("PRAGMA data_version").fetchone()[0]
        return True

    def backup_to(self, destination: str | Path) -> str:
        with self._lock:
            if self._encryption_key is not None:
                return backup_encrypted_database(
                    self._database_path, destination, source_key=self._encryption_key
                )
            return backup_sqlite_connection(
                self._connection, destination, source_path=self._database_path
            )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "JobStore":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
