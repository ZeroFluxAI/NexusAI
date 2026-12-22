import io
import json
import uuid
from pathlib import Path
from subprocess import CompletedProcess

import pytest
import tarfile

from nexusai.core.models import ResourceBudget, RiskLevel
from nexusai.runtime.contracts import FilesystemMount, NetworkEgressPolicy, WorkerLaunchSpec, WorkerLimits
from nexusai.runtime.podman_supervisor import PodmanSupervisorError, PodmanWorkerSupervisor


class FakePodman:
    def __init__(self, *, rootless=True, copy_as_symlink=False):
        self.rootless = rootless
        self.copy_as_symlink = copy_as_symlink
        self.containers = {}

    def __call__(self, command, **kwargs):
        args = command[1:]
        if args[:2] == ["info", "--format"]:
            value = {"host": {"security": {"rootless": self.rootless}}}
            return CompletedProcess(command, 0, json.dumps(value), "")
        if args and args[0] == "create":
            name = args[args.index("--name") + 1]
            labels = {}
            for index, arg in enumerate(args):
                if arg == "--label":
                    key, value = args[index + 1].split("=", 1)
                    labels[key] = value
            self.containers[name] = {
                "Config": {"Labels": labels, "User": "65532:65532", "Image": args[-2]},
                "HostConfig": {
                    "NetworkMode": "none", "ReadonlyRootfs": True, "CapDrop": ["ALL"],
                    "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=67108864,uid=65532,gid=65532", "/output": "rw,noexec,nosuid,nodev,size=1048576,uid=65532,gid=65532"},
                    "PidMode": "private", "IpcMode": "private", "UTSMode": "private", "Privileged": False,
                    "Ulimits": [
                        {"Name": "fsize", "Soft": 1024 * 1024, "Hard": 1024 * 1024},
                        {"Name": "nofile", "Soft": 256, "Hard": 256},
                    ],
                    "SecurityOpt": ["no-new-privileges"], "PidsLimit": 16,
                    "Memory": 128 * 1024 * 1024, "MemorySwap": 128 * 1024 * 1024, "NanoCpus": 500_000_000,
                },
                "State": {"Running": False, "Paused": False},
            }
            return CompletedProcess(command, 0, name, "")
        if args and args[0] == "pause":
            self.containers[args[-1]]["State"]["Paused"] = True
            return CompletedProcess(command, 0, "", "")
        if args and args[0] == "cp":
            archive = io.BytesIO()
            payload = b"file-report"
            with tarfile.open(fileobj=archive, mode="w") as bundle:
                info = tarfile.TarInfo(name=args[-2].split(":", 1)[1].split("/")[-1])
                if self.copy_as_symlink:
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/etc/passwd"
                    bundle.addfile(info)
                else:
                    info.size = len(payload)
                    bundle.addfile(info, io.BytesIO(payload))
            return CompletedProcess(command, 0, archive.getvalue(), b"")
        if args and args[0] == "exec":
            return CompletedProcess(command, 0, "file-report", "")
        if args and args[0] == "inspect":
            name = args[-1]
            if name not in self.containers:
                return CompletedProcess(command, 1, "", "not found")
            return CompletedProcess(command, 0, json.dumps([self.containers[name]]), "")
        if args and args[0] == "start":
            self.containers[args[-1]]["State"]["Running"] = True
            return CompletedProcess(command, 0, "", "")
        if args and args[0] in {"stop", "kill"}:
            name = args[-1]
            if name in self.containers:
                self.containers[name]["State"]["Running"] = False
            return CompletedProcess(command, 0, "", "")
        if args and args[0] == "rm":
            self.containers.pop(args[-1], None)
            return CompletedProcess(command, 0, "", "")
        return CompletedProcess(command, 0, "", "")


class FakeProcess:
    def __init__(self, *args, **kwargs):
        self.stdout = io.BytesIO(b"synthetic scanner output")
        self.pid = 12345

    def poll(self):
        return 0

    def wait(self, timeout=None):
        return 0


def make_spec(*, network=None):
    return WorkerLaunchSpec(
        job_id=str(uuid.uuid4()),
        engagement_id=str(uuid.uuid4()),
        request_digest="a" * 64,
        adapter_id="bandit",
        adapter_version="1.0.0",
        capability_version="1",
        capability_id="bandit.scan",
        risk_level=RiskLevel.READ_ONLY,
        executable="/usr/local/bin/bandit",
        argv=("/usr/local/bin/bandit", "-r", "/workspace"),
        image_digest="sha256:" + "b" * 64,
        limits=WorkerLimits(30, 128 * 1024 * 1024, 500, 16, 1024 * 1024, 1024 * 1024),
        budget=ResourceBudget(30, 100, 1024 * 1024, 1),
        network=network or NetworkEgressPolicy(),
    )


def make_supervisor(tmp_path: Path, *, rootless=True, database_key=None, copy_as_symlink=False):
    runner = FakePodman(rootless=rootless, copy_as_symlink=copy_as_symlink)
    supervisor = PodmanWorkerSupervisor(
        tmp_path / "state.sqlite",
        supervisor_id="test-supervisor",
        signing_key=b"K" * 32,
        output_key=b"O" * 32,
        database_key=database_key,
        podman_binary="/usr/bin/podman",
        run_factory=runner,
        popen_factory=FakeProcess,
        output_directory=tmp_path / "encrypted-output",
    )
    return supervisor, runner


def test_supervisor_requires_rootless_podman(tmp_path):
    runner = FakePodman(rootless=False)
    with pytest.raises(PodmanSupervisorError, match="rootless"):
        PodmanWorkerSupervisor(
            tmp_path / "state.sqlite", supervisor_id="test",
            signing_key=b"K" * 32, output_key=b"O" * 32, podman_binary="/usr/bin/podman",
            run_factory=runner,
        )


def test_supervisor_rejects_any_network_egress_by_default(tmp_path):
    from nexusai.runtime.contracts import EgressDestination
    supervisor, _ = make_supervisor(tmp_path)
    spec = make_spec(network=NetworkEgressPolicy(
        allowed_destinations=(EgressDestination("8.8.8.8", (443,)),)
    ))
    with pytest.raises(PodmanSupervisorError, match="network-disabled"):
        supervisor.provision(spec)
    supervisor.close()


def test_rootless_worker_attestation_start_wait_and_encrypted_output(tmp_path):
    supervisor, runner = make_supervisor(tmp_path)
    spec = make_spec()
    handle = supervisor.provision(spec)
    attestation = supervisor.attest(handle, challenge="one-time-challenge")
    assert supervisor.verify_attestation(
        attestation, worker_handle=handle, challenge="one-time-challenge"
    )
    assert not supervisor.verify_attestation(
        attestation, worker_handle=handle, challenge="wrong-challenge"
    )
    assert supervisor.start(handle, spec)
    result = supervisor.wait(handle, timeout_seconds=30, execution_guard=lambda: True)
    assert result.status == "succeeded"
    assert result.output_bytes == len(b"synthetic scanner output")
    output = supervisor.read_output(handle, result.output_ref, max_bytes=1024)
    assert output == b"synthetic scanner output"
    assert handle not in runner.containers
    supervisor.close()


def test_supervisor_never_interprets_missing_container_as_stopped(tmp_path):
    supervisor, _ = make_supervisor(tmp_path)
    spec = make_spec()
    supervisor.provision(spec)
    snapshot = supervisor.inspect_job(spec.job_id)
    assert snapshot.state == "stopped"
    assert supervisor.verify_recovery_snapshot(snapshot)
    # Simulate a missing runtime record: it must become unknown, not stopped.
    row = supervisor._db.execute(
        "SELECT container_name FROM workers WHERE job_id=?", (spec.job_id,)
    ).fetchone()
    supervisor._command("rm", "--force", row["container_name"])
    snapshot = supervisor.inspect_job(spec.job_id)
    assert snapshot.state == "unknown"
    assert supervisor.verify_recovery_snapshot(snapshot)
    supervisor.close()


def test_output_reference_is_bound_to_worker_and_size_limit(tmp_path):
    supervisor, _ = make_supervisor(tmp_path)
    spec = make_spec()
    handle = supervisor.provision(spec)
    supervisor.start(handle, spec)
    result = supervisor.wait(handle, timeout_seconds=30, execution_guard=lambda: True)
    with pytest.raises(ValueError, match="maximum byte limit"):
        supervisor.read_output(handle, result.output_ref, max_bytes=1)
    with pytest.raises(KeyError):
        supervisor.read_output("nexusai-" + str(uuid.uuid4()), result.output_ref, max_bytes=1024)
    supervisor.close()



def test_output_can_be_resolved_by_durable_job_id_with_size_bound(tmp_path):
    supervisor, _ = make_supervisor(tmp_path)
    spec = make_spec()
    handle = supervisor.provision(spec)
    supervisor.start(handle, spec)
    result = supervisor.wait(handle, timeout_seconds=30, execution_guard=lambda: True)
    assert result.status == "succeeded"
    assert supervisor.read_output_for_job(spec.job_id, max_bytes=1024) == b"synthetic scanner output"
    with pytest.raises(ValueError, match="maximum byte limit"):
        supervisor.read_output_for_job(spec.job_id, max_bytes=1)
    with pytest.raises(KeyError):
        supervisor.read_output_for_job(str(uuid.uuid4()), max_bytes=1024)
    supervisor.close()


def test_supervisor_collects_report_files_into_encrypted_output(tmp_path):
    from dataclasses import replace

    supervisor, _ = make_supervisor(tmp_path)
    spec = make_spec()
    spec = replace(spec, argv=("/usr/local/bin/bandit", "-r", "/workspace", "-o", "/output/report.json"))
    handle = supervisor.provision(spec)
    assert supervisor.start(handle, spec)
    result = supervisor.wait(handle, timeout_seconds=30, execution_guard=lambda: True)
    assert result.status == "succeeded"
    output = supervisor.read_output(handle, result.output_ref, max_bytes=1024)
    assert b"synthetic scanner output" in output
    assert b"file-report" in output
    supervisor.close()


def test_supervisor_enforces_its_own_output_ceiling(tmp_path):
    from dataclasses import replace

    from nexusai.runtime.contracts import WorkerLimits

    supervisor, _ = make_supervisor(tmp_path)
    spec = make_spec()
    oversized = replace(
        spec,
        limits=WorkerLimits(30, 128 * 1024 * 1024, 500, 16, 1024 * 1024, 128 * 1024 * 1024),
        budget=replace(spec.budget, max_output_bytes=128 * 1024 * 1024),
    )
    with pytest.raises(PodmanSupervisorError, match="host resource ceiling"):
        supervisor.provision(oversized)
    supervisor.close()



def test_supervisor_refuses_writable_host_bind_mounts(tmp_path):
    from dataclasses import replace

    supervisor, _ = make_supervisor(tmp_path)
    spec = replace(
        make_spec(),
        mounts=(FilesystemMount("opaque-source-ref", "/workspace", "read_write"),),
    )
    with pytest.raises(PodmanSupervisorError, match="must be read-only"):
        supervisor.provision(spec)
    supervisor.close()


def test_supervisor_shutdown_removes_unstarted_containers(tmp_path):
    supervisor, runner = make_supervisor(tmp_path)
    spec = make_spec()
    handle = supervisor.provision(spec)
    assert handle in runner.containers
    supervisor.close()
    assert handle not in runner.containers


def test_supervisor_inventory_database_can_be_sqlcipher_encrypted(tmp_path):
    from nexusai.core.encrypted_sqlite import connect_database

    key = b"Q" * 32
    supervisor, _ = make_supervisor(tmp_path, database_key=key)
    supervisor.close()
    database = tmp_path / "state.sqlite"
    assert not database.read_bytes().startswith(b"SQLite format 3")
    connection = connect_database(database, encryption_key=key)
    assert connection.execute("SELECT count(*) FROM workers").fetchone()[0] == 0
    connection.close()



def test_recovery_snapshot_is_unknown_when_container_identity_changes(tmp_path):
    supervisor, runner = make_supervisor(tmp_path)
    spec = make_spec()
    handle = supervisor.provision(spec)
    runner.containers[handle]["Config"]["Labels"]["nexusai.spec_digest"] = "tampered"
    snapshot = supervisor.inspect_job(spec.job_id)
    assert snapshot.state == "unknown"
    assert snapshot.worker_id is None
    assert supervisor.verify_recovery_snapshot(snapshot)
    supervisor.close()



def test_supervisor_rejects_symlinked_report_artifacts(tmp_path):
    from dataclasses import replace

    supervisor, _ = make_supervisor(tmp_path, copy_as_symlink=True)
    spec = replace(
        make_spec(),
        argv=("/usr/local/bin/bandit", "-r", "/workspace", "-o", "/output/report.json"),
    )
    handle = supervisor.provision(spec)
    attestation = supervisor.attest(handle, challenge="symlink-test")
    assert supervisor.verify_attestation(
        attestation, worker_handle=handle, challenge="symlink-test"
    )
    supervisor.start(handle, spec)
    result = supervisor.wait(handle, timeout_seconds=30, execution_guard=lambda: True)
    assert result.status == "partial"
    assert result.error_code == "output_collection_failed"
    if result.output_ref:
        output = supervisor.read_output(handle, result.output_ref, max_bytes=1024)
        assert b"/etc/passwd" not in output
    supervisor.close()


def test_podman_errors_do_not_expose_stderr_host_paths_or_secrets(tmp_path):
    supervisor, _ = make_supervisor(tmp_path)
    secret_detail = "private-host-path=/srv/nexusai/secrets/provider-token"
    supervisor._run = lambda command, **kwargs: CompletedProcess(
        command, 125, "", secret_detail,
    )
    try:
        with pytest.raises(PodmanSupervisorError) as error:
            supervisor._command("inspect", "untrusted-container")
        assert secret_detail not in str(error.value)
        assert "/srv/nexusai" not in str(error.value)
    finally:
        supervisor.close()


def test_supervisor_supports_vault_managed_independent_keys(tmp_path):
    from nexusai.core.encrypted_sqlite import CallbackKeyProvider

    keys = {
        "signing": b"S" * 32,
        "output": b"O" * 32,
        "database": b"D" * 32,
    }
    provider = CallbackKeyProvider(lambda key_id: keys[key_id])
    runner = FakePodman()
    supervisor = PodmanWorkerSupervisor(
        tmp_path / "vault-state.sqlite",
        supervisor_id="vault-supervisor",
        key_provider=provider,
        signing_key_id="signing",
        output_key_id="output",
        database_key_id="database",
        podman_binary="/usr/bin/podman",
        run_factory=runner,
        popen_factory=FakeProcess,
        output_directory=tmp_path / "vault-output",
    )
    try:
        assert supervisor._database_key == keys["database"]
        assert supervisor._key == keys["signing"]
    finally:
        supervisor.close()


def test_supervisor_rejects_reused_vault_key_material(tmp_path):
    from nexusai.core.encrypted_sqlite import CallbackKeyProvider

    provider = CallbackKeyProvider(lambda key_id: b"X" * 32)
    with pytest.raises(PodmanSupervisorError, match="must be independent"):
        PodmanWorkerSupervisor(
            tmp_path / "reused-keys.sqlite",
            supervisor_id="reused-keys",
            key_provider=provider,
            signing_key_id="signing",
            output_key_id="output",
            database_key_id="database",
            podman_binary="/usr/bin/podman",
            run_factory=FakePodman(),
            popen_factory=FakeProcess,
        )


def test_production_supervisor_requires_encrypted_state_metadata():
    with pytest.raises(PodmanSupervisorError, match="SQLCipher key"):
        PodmanWorkerSupervisor(
            Path("/tmp/nexusai-production-worker-state.sqlite"),
            supervisor_id="production",
            signing_key=b"S" * 32, output_key=b"O" * 32,
        )


def test_supervisor_rejects_reused_raw_key_material(tmp_path):
    with pytest.raises(ValueError, match="must be independent"):
        PodmanWorkerSupervisor(
            tmp_path / "same-keys.sqlite", supervisor_id="same-keys",
            signing_key=b"X" * 32, output_key=b"X" * 32,
            podman_binary="/usr/bin/podman",
            run_factory=FakePodman(), popen_factory=FakeProcess,
        )
