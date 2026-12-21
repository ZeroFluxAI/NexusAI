import pytest

from nexusai.intelligence.lifecycle import (
    FindingLifecycleEvent,
    FindingStatus,
    finding_fingerprint,
    replay_finding_lifecycle,
)


def event(event_id, before, after, time="2026-12-21T10:00:00Z", finding="finding-1", evidence=("evidence-1",)):
    return FindingLifecycleEvent(
        event_id=event_id,
        finding_id=finding,
        from_status=before,
        to_status=after,
        actor="analyst",
        reason="Reviewed supporting evidence",
        occurred_at=time,
        evidence_ids=evidence,
    )


def test_replays_valid_lifecycle_and_preserves_append_only_provenance():
    snapshot = replay_finding_lifecycle("finding-1", (
        event("1", FindingStatus.OBSERVED, FindingStatus.TRIAGED),
        event("2", FindingStatus.TRIAGED, FindingStatus.VALIDATED, "2026-12-21T10:05:00+00:00", evidence=("evidence-2",)),
        event("3", FindingStatus.VALIDATED, FindingStatus.REMEDIATION_PLANNED, "2026-12-21T10:10:00+00:00"),
        event("4", FindingStatus.REMEDIATION_PLANNED, FindingStatus.REMEDIATED, "2026-12-21T10:15:00+00:00"),
        event("5", FindingStatus.REMEDIATED, FindingStatus.CLOSED, "2026-12-21T10:20:00+00:00"),
    ))
    assert snapshot.status is FindingStatus.CLOSED
    assert snapshot.event_ids == ("1", "2", "3", "4", "5")
    assert snapshot.evidence_ids == ("evidence-1", "evidence-2")


def test_supports_reopen_and_retriage_without_rewriting_history():
    snapshot = replay_finding_lifecycle("finding-1", (
        event("1", FindingStatus.OBSERVED, FindingStatus.TRIAGED),
        event("2", FindingStatus.TRIAGED, FindingStatus.DISMISSED, "2026-12-21T10:01:00Z"),
        event("3", FindingStatus.DISMISSED, FindingStatus.REOPENED, "2026-12-21T10:02:00Z"),
        event("4", FindingStatus.REOPENED, FindingStatus.TRIAGED, "2026-12-21T10:03:00Z"),
    ))
    assert snapshot.status is FindingStatus.TRIAGED
    assert len(snapshot.event_ids) == 4


def test_rejects_invalid_transition_and_stale_from_status():
    with pytest.raises(ValueError, match="Invalid finding lifecycle transition"):
        replay_finding_lifecycle("finding-1", (
            event("1", FindingStatus.OBSERVED, FindingStatus.CLOSED),
        ))
    with pytest.raises(ValueError, match="does not match"):
        replay_finding_lifecycle("finding-1", (
            event("1", FindingStatus.TRIAGED, FindingStatus.VALIDATED),
        ))


def test_rejects_duplicate_event_ids_wrong_finding_and_out_of_order_events():
    with pytest.raises(ValueError, match="Duplicate lifecycle"):
        replay_finding_lifecycle("finding-1", (
            event("1", FindingStatus.OBSERVED, FindingStatus.TRIAGED),
            event("1", FindingStatus.TRIAGED, FindingStatus.VALIDATED),
        ))
    with pytest.raises(ValueError, match="different finding"):
        replay_finding_lifecycle("finding-1", (
            event("1", FindingStatus.OBSERVED, FindingStatus.TRIAGED, finding="other"),
        ))
    with pytest.raises(ValueError, match="non-decreasing"):
        replay_finding_lifecycle("finding-1", (
            event("1", FindingStatus.OBSERVED, FindingStatus.TRIAGED, "2026-12-21T10:02:00Z"),
            event("2", FindingStatus.TRIAGED, FindingStatus.VALIDATED, "2026-12-21T10:01:00Z"),
        ))


def test_requires_timezone_and_evidence():
    with pytest.raises(ValueError, match="timezone"):
        event("1", FindingStatus.OBSERVED, FindingStatus.TRIAGED, "2026-12-21T10:00:00")
    with pytest.raises(ValueError, match="evidence"):
        event("1", FindingStatus.OBSERVED, FindingStatus.TRIAGED, evidence=())


def test_fingerprint_is_deterministic_and_normalizes_exact_keys():
    assert finding_fingerprint(" APP.Example ", "CVE-2026-1234") == finding_fingerprint(
        "app.example", "cve-2026-1234"
    )
    assert finding_fingerprint("app.example", "CVE-2026-1234").startswith("nexusai-finding-v1:")
