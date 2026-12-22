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


def make_service(*, role="operator", raw=b"token=secret\\nclean", redactor=None, max_bytes=1024):
    auth = FakeAuthorization(SimpleNamespace(job_id="job-1", engagement_id="eng-1"))
    engagements = FakeEngagements(role)
    service = WorkerOutputAccessService(
        auth, engagements, output_loader=lambda job_id: raw,
        redactor=redactor or (lambda data: data.replace(b"secret", b"[REDACTED]")),
        max_bytes=max_bytes,
    )
    return service


def test_output_is_redacted():
    service = make_service()
    assert service.read(SimpleNamespace(subject="alice"), "job-1") == b"token=[REDACTED]\\nclean"


@pytest.mark.parametrize("role", ["viewer", "reviewer"])
def test_read_only_roles_cannot_read_output(role):
    with pytest.raises(WorkerOutputAccessError):
        make_service(role=role).read(SimpleNamespace(subject="alice"), "job-1")


def test_loader_failure_is_fail_closed():
    service = WorkerOutputAccessService(
        FakeAuthorization(SimpleNamespace(job_id="job-1", engagement_id="eng-1")),
        FakeEngagements(),
        output_loader=lambda _: (_ for _ in ()).throw(OSError()),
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
        make_service(raw=b"\\xff", redactor=lambda data: data).read(SimpleNamespace(subject="alice"), "job-1")


def test_missing_job_is_not_disclosed():
    service = WorkerOutputAccessService(
        FakeAuthorization(error=KeyError("job-1")), FakeEngagements(),
        output_loader=lambda _: b"never", redactor=lambda value: value,
    )
    with pytest.raises(WorkerOutputAccessError):
        service.read(SimpleNamespace(subject="alice"), "job-1")


@pytest.mark.parametrize("limit", [0, -1, 4_194_305, True])
def test_invalid_limits_are_rejected(limit):
    with pytest.raises(ValueError):
        WorkerOutputAccessService(
            FakeAuthorization(), FakeEngagements(), output_loader=lambda _: b"",
            redactor=lambda value: value, max_bytes=limit,
        )
