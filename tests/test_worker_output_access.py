from types import SimpleNamespace

import pytest

from nexusai.runtime.output_access import WorkerOutputAccessError, WorkerOutputAccessService


class FakeAuthorization:
    def __init__(self, job=None, error=None):
        self.job = job
        self.error = error

    def get_job(self, principal, job_id):
        if self.error:
            raise self.error
        return self.job


class FakeEngagements:
    def __init__(self, role="operator"):
        self.role = role

    def membership(self, engagement_id, subject):
        return SimpleNamespace(role=self.role)


def make_service(*, role="operator", raw=b"token=secret\nclean", redactor=None, max_bytes=1024):
    auth = FakeAuthorization(SimpleNamespace(job_id="job-1", engagement_id="eng-1"))
    engagements = FakeEngagements(role)
    return WorkerOutputAccessService(
        auth, engagements, output_loader=lambda job_id, max_bytes: raw,
        redactor=redactor or (lambda data: data.replace(b"secret", b"[REDACTED]")),
        max_bytes=max_bytes,
    )



def test_loader_receives_limit_for_bounded_storage_read():
    observed = {}

    def load(job_id, max_bytes):
        observed["job_id"] = job_id
        observed["max_bytes"] = max_bytes
        return b"safe"

    service = WorkerOutputAccessService(
        FakeAuthorization(SimpleNamespace(job_id="job-1", engagement_id="eng-1")),
        FakeEngagements(), output_loader=load, redactor=lambda value: value,
        max_bytes=16,
    )
    assert service.read(SimpleNamespace(subject="alice"), "job-1") == b"safe"
    assert observed == {"job_id": "job-1", "max_bytes": 16}

def test_output_is_redacted():
    service = make_service()
    assert service.read(SimpleNamespace(subject="alice"), "job-1") == b"token=[REDACTED]\nclean"


@pytest.mark.parametrize("role", ["viewer", "reviewer"])
def test_read_only_roles_cannot_read_output(role):
    with pytest.raises(WorkerOutputAccessError):
        make_service(role=role).read(SimpleNamespace(subject="alice"), "job-1")


def test_loader_failure_is_fail_closed():
    service = WorkerOutputAccessService(
        FakeAuthorization(SimpleNamespace(job_id="job-1", engagement_id="eng-1")),
        FakeEngagements(),
        output_loader=lambda _job_id, _max_bytes: (_ for _ in ()).throw(OSError()),
        redactor=lambda value: value,
    )
    with pytest.raises(WorkerOutputAccessError):
        service.read(SimpleNamespace(subject="alice"), "job-1")


def test_redactor_failure_is_fail_closed():
    service = make_service(redactor=lambda _: (_ for _ in ()).throw(RuntimeError()))
    with pytest.raises(WorkerOutputAccessError):
        service.read(SimpleNamespace(subject="alice"), "job-1")


def test_oversized_output_is_rejected_before_redaction():
    with pytest.raises(WorkerOutputAccessError):
        make_service(raw=b"x" * 9, max_bytes=8).read(SimpleNamespace(subject="alice"), "job-1")


def test_non_utf8_output_is_rejected():
    with pytest.raises(WorkerOutputAccessError):
        make_service(raw=bytes([255]), redactor=lambda data: data).read(SimpleNamespace(subject="alice"), "job-1")


def test_missing_job_is_not_disclosed():
    service = WorkerOutputAccessService(
        FakeAuthorization(error=KeyError("job-1")), FakeEngagements(),
        output_loader=lambda _job_id, _max_bytes: b"never", redactor=lambda value: value,
    )
    with pytest.raises(WorkerOutputAccessError):
        service.read(SimpleNamespace(subject="alice"), "job-1")


@pytest.mark.parametrize("limit", [0, -1, 4_194_305, True])
def test_invalid_limits_are_rejected(limit):
    with pytest.raises(ValueError):
        WorkerOutputAccessService(
            FakeAuthorization(), FakeEngagements(), output_loader=lambda _job_id, _max_bytes: b"",
            redactor=lambda value: value, max_bytes=limit,
        )


def test_membership_store_failure_is_fail_closed():
    class BrokenMembership(FakeEngagements):
        def membership(self, engagement_id, subject):
            raise RuntimeError("internal database detail")

    service = WorkerOutputAccessService(
        FakeAuthorization(SimpleNamespace(job_id="job-1", engagement_id="eng-1")),
        BrokenMembership(),
        output_loader=lambda _job_id, _max_bytes: b"must-not-load",
        redactor=lambda value: value,
    )
    with pytest.raises(WorkerOutputAccessError, match="not available"):
        service.read(SimpleNamespace(subject="alice"), "job-1")


def test_malformed_membership_role_is_denied():
    class MalformedMembership(FakeEngagements):
        def membership(self, engagement_id, subject):
            return SimpleNamespace(role=None)

    service = WorkerOutputAccessService(
        FakeAuthorization(SimpleNamespace(job_id="job-1", engagement_id="eng-1")),
        MalformedMembership(),
        output_loader=lambda _job_id, _max_bytes: b"must-not-load",
        redactor=lambda value: value,
    )
    with pytest.raises(WorkerOutputAccessError):
        service.read(SimpleNamespace(subject="alice"), "job-1")



def test_role_revocation_during_output_retrieval_prevents_disclosure():
    class RevokedMembership:
        calls = 0

        def membership(self, engagement_id, subject):
            self.calls += 1
            role = "operator" if self.calls == 1 else "viewer"
            return SimpleNamespace(role=role)

    engagements = RevokedMembership()
    service = WorkerOutputAccessService(
        FakeAuthorization(SimpleNamespace(job_id="job-1", engagement_id="eng-1")),
        engagements,
        output_loader=lambda _job_id, _max_bytes: b"secret-output",
        redactor=lambda value: value,
    )
    with pytest.raises(WorkerOutputAccessError):
        service.read(SimpleNamespace(subject="alice"), "job-1")
    assert engagements.calls == 2

def test_authorization_backend_failure_is_not_disclosed():
    service = WorkerOutputAccessService(
        FakeAuthorization(error=RuntimeError("sensitive database details")),
        FakeEngagements(),
        output_loader=lambda _job_id, _max_bytes: b"must-not-load",
        redactor=lambda value: value,
    )
    with pytest.raises(WorkerOutputAccessError, match="not available") as exc:
        service.read(SimpleNamespace(subject="alice"), "job-1")
    assert "sensitive database details" not in str(exc.value)
