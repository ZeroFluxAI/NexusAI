import sqlite3
from pathlib import Path

import pytest

from nexusai.intelligence.approvals import ApprovalStatus
from nexusai.intelligence.lifecycle import finding_fingerprint
from nexusai.intelligence.store import SQLiteFindingStore


def create_finding(store):
    return store.create_finding(
        finding_id="approval-finding", asset_key="asset:approval",
        weakness_key="CWE-89", title="SQL injection",
        occurred_at="2026-12-21T10:00:00Z", evidence_ids=("report:1",),
    )


def test_four_eyes_approval_is_audited_and_decision_is_single_use(tmp_path: Path):
    with SQLiteFindingStore(tmp_path / "approval.sqlite") as store:
        create_finding(store)
        request = store.create_approval_request(
            approval_id="approval-1", event_id="approval-event-1",
            finding_id="approval-finding", requester="analyst",
            approver="security-lead", reason="Approve remediation plan",
            requested_at="2026-12-21T11:00:00Z",
        )
        assert request.status is ApprovalStatus.PENDING
        assert request.requester != request.approver
        assert store.list_approval_events("approval-1")[0].action == "requested"

        with pytest.raises(ValueError, match="designated approver"):
            store.decide_approval(
                approval_id="approval-1", event_id="approval-event-2",
                actor="analyst", decision=ApprovalStatus.APPROVED,
                reason="Not authorized", occurred_at="2026-12-21T11:01:00Z",
            )
        decided = store.decide_approval(
            approval_id="approval-1", event_id="approval-event-2",
            actor="SECURITY-LEAD", decision=ApprovalStatus.APPROVED,
            reason="Reviewed and approved", occurred_at="2026-12-21T11:02:00Z",
        )
        assert decided.status is ApprovalStatus.APPROVED
        assert decided.decision_reason == "Reviewed and approved"
        assert [event.action for event in store.list_approval_events("approval-1")] == [
            "requested", "approved"
        ]
        with pytest.raises(ValueError, match="Only pending"):
            store.decide_approval(
                approval_id="approval-1", event_id="approval-event-3",
                actor="security-lead", decision=ApprovalStatus.REJECTED,
                reason="Second decision", occurred_at="2026-12-21T11:03:00Z",
            )


def test_requester_can_cancel_but_approver_cannot_and_history_is_preserved(tmp_path: Path):
    with SQLiteFindingStore(tmp_path / "cancel.sqlite") as store:
        create_finding(store)
        store.create_approval_request(
            approval_id="approval-2", event_id="approval-event-4",
            finding_id="approval-finding", requester="analyst",
            approver="lead", reason="Request review",
            requested_at="2026-12-21T11:00:00Z",
        )
        with pytest.raises(ValueError, match="Only the requester"):
            store.cancel_approval_request(
                approval_id="approval-2", event_id="approval-event-5",
                actor="lead", reason="Cancel", occurred_at="2026-12-21T11:01:00Z",
            )
        result = store.cancel_approval_request(
            approval_id="approval-2", event_id="approval-event-5",
            actor="analyst", reason="Withdrawn", occurred_at="2026-12-21T11:02:00Z",
        )
        assert result.status is ApprovalStatus.CANCELLED
        assert len(store.list_approval_events("approval-2")) == 2


def test_approval_rejects_self_approval_bad_timestamps_and_invalid_decision(tmp_path: Path):
    with SQLiteFindingStore(tmp_path / "invalid-approval.sqlite") as store:
        create_finding(store)
        with pytest.raises(ValueError, match="different people"):
            store.create_approval_request(
                approval_id="self", event_id="self-event", finding_id="approval-finding",
                requester="Alice", approver=" alice ", reason="Self approve",
                requested_at="2026-12-21T11:00:00Z",
            )
        store.create_approval_request(
            approval_id="approval-3", event_id="approval-event-6",
            finding_id="approval-finding", requester="analyst",
            approver="lead", reason="Request", requested_at="2026-12-21T11:00:00Z",
        )
        with pytest.raises(ValueError, match="cannot precede"):
            store.decide_approval(
                approval_id="approval-3", event_id="approval-event-7",
                actor="lead", decision=ApprovalStatus.APPROVED,
                reason="Too early", occurred_at="2026-12-21T10:59:00Z",
            )
        with pytest.raises(ValueError, match="Decision must be"):
            store.decide_approval(
                approval_id="approval-3", event_id="approval-event-7",
                actor="lead", decision="pending",
                reason="Invalid", occurred_at="2026-12-21T11:01:00Z",
            )


def test_schema_v1_migrates_to_v2_with_approval_tables(tmp_path: Path):
    database = tmp_path / "legacy.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("CREATE TABLE schema_meta (version INTEGER NOT NULL)")
    connection.execute("INSERT INTO schema_meta(version) VALUES (1)")
    connection.execute("""CREATE TABLE findings (
        finding_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE,
        asset_key TEXT NOT NULL, weakness_key TEXT NOT NULL, title TEXT NOT NULL,
        status TEXT NOT NULL, evidence_json TEXT NOT NULL,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    )""")
    connection.execute("""CREATE TABLE lifecycle_events (
        event_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES findings(finding_id),
        from_status TEXT NOT NULL, to_status TEXT NOT NULL, actor TEXT NOT NULL,
        reason TEXT NOT NULL, occurred_at TEXT NOT NULL, evidence_json TEXT NOT NULL
    )""")
    fingerprint = finding_fingerprint("asset:legacy", "CWE-1")
    connection.execute(
        "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
        ("legacy-finding", fingerprint, "asset:legacy", "CWE-1", "Legacy finding",
         "validated", '["legacy:evidence"]', "2026-12-21T10:00:00Z", "2026-12-21T10:02:00Z"),
    )
    connection.execute(
        "INSERT INTO lifecycle_events VALUES (?,?,?,?,?,?,?,?)",
        ("legacy-event-1", "legacy-finding", "observed", "triaged", "analyst",
         "First review", "2026-12-21T10:01:00Z", '["legacy:evidence"]'),
    )
    connection.execute(
        "INSERT INTO lifecycle_events VALUES (?,?,?,?,?,?,?,?)",
        ("legacy-event-2", "legacy-finding", "triaged", "validated", "lead",
         "Validation", "2026-12-21T10:02:00Z", '["legacy:evidence"]'),
    )
    connection.commit()
    connection.close()
    with SQLiteFindingStore(database) as store:
        version = store._connection.execute("SELECT version FROM schema_meta").fetchone()[0]
        tables = {
            row[0] for row in store._connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert version == 2
        assert {"approval_requests", "approval_events"} <= tables
        assert store.get_finding("legacy-finding").status.value == "validated"
        snapshot = store.lifecycle_snapshot("legacy-finding")
        assert snapshot.event_ids == ("legacy-event-1", "legacy-event-2")
        assert snapshot.status.value == "validated"
