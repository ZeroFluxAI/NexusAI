import sqlite3

from nexusai.audit.ledger import SQLiteAuditLedger


def test_sqlite_audit_ledger_persists_and_verifies_hash_chain():
    connection = sqlite3.connect(":memory:", isolation_level=None)
    connection.row_factory = sqlite3.Row
    ledger = SQLiteAuditLedger(connection)
    first = ledger.append(
        engagement_id="eng-1",
        event_type="job.started",
        actor="operator-1",
        correlation_id="corr-1",
        payload_digest="a" * 64,
    )
    second = ledger.record_policy_decision(
        "eng-1", "operator-1", "allowed", "b" * 64
    )

    assert second.previous_event_digest == first.event_digest
    assert ledger.verify() is True
    assert tuple(item.event_id for item in ledger.snapshot()) == (
        first.event_id, second.event_id
    )


def test_sqlite_audit_ledger_detects_tampering():
    connection = sqlite3.connect(":memory:", isolation_level=None)
    connection.row_factory = sqlite3.Row
    ledger = SQLiteAuditLedger(connection)
    ledger.append(
        engagement_id="eng-1",
        event_type="job.started",
        actor="operator-1",
        correlation_id="corr-1",
        payload_digest="a" * 64,
    )
    connection.execute(
        "UPDATE nexus_audit_events SET actor='tampered' WHERE sequence=1"
    )
    assert ledger.verify() is False


def test_sqlite_audit_ledger_rejects_invalid_payload_digest():
    connection = sqlite3.connect(":memory:", isolation_level=None)
    connection.row_factory = sqlite3.Row
    ledger = SQLiteAuditLedger(connection)
    try:
        ledger.append(
            engagement_id="eng-1",
            event_type="job.started",
            actor="operator-1",
            correlation_id="corr-1",
            payload_digest="not-a-digest",
        )
    except ValueError as exc:
        assert "SHA-256" in str(exc)
    else:
        raise AssertionError("Invalid digest was accepted.")
